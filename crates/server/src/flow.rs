use std::collections::{HashMap, HashSet};

use anyhow::{Result, anyhow};

use proxytool_core::dedup::{dedup_by_endpoint, is_bogus_endpoint};
use proxytool_core::model::{AppState, Node};
use proxytool_core::select::{node_matches, sort_nodes_by_delay};

use crate::ctx::Ctx;
use crate::say;
use crate::{ipinfo, sub, tester};

/// 现役节点集合：期望状态中引用的节点 + 运行态中的节点（prune 保留使用；sub remove 不受此限制）。
fn active_node_ids(st: &AppState) -> HashSet<String> {
    st.running
        .iter()
        .map(|r| r.node_id.clone())
        .chain(st.proxies.iter().filter_map(|p| p.node_id.clone()))
        .collect()
}

pub async fn sub_update(ctx: &Ctx, name: Option<String>) -> Result<()> {
    let mut refresh = ctx.refresh.lock().await;
    *refresh = Some(std::time::Instant::now());
    drop(refresh);
    merge_subscriptions(ctx, name).await
}

/// 从 SQLite `subscriptions` 逐个刷新订阅；每个订阅提交前核对 `(url, sub_epoch)`，
/// 防止在途刷新把已删除或已修改订阅的数据写回数据库。
pub async fn merge_subscriptions(ctx: &Ctx, name: Option<String>) -> Result<()> {
    let target_names: Vec<String> = {
        let st = ctx.state.read().await;
        st.subs
            .iter()
            .filter(|s| name.as_ref().is_none_or(|f| &s.name == f))
            .map(|s| s.name.clone())
            .collect()
    };
    if target_names.is_empty() {
        return Err(anyhow!(
            "无匹配订阅（请先用 proxytool sub add 添加订阅，或检查 --name）"
        ));
    }
    let mut ok_count = 0usize;
    let mut skipped_changed = 0usize;
    let mut failed: Vec<String> = Vec::new();
    for sub_name in &target_names {
        let Some((url, epoch)) = ctx.begin_sub_refresh(sub_name).await else {
            say!("订阅 {sub_name} 已不存在，跳过");
            skipped_changed += 1;
            continue;
        };
        say!("更新订阅 {sub_name}");
        let parsed = match sub::fetch_subscription(
            &url,
            &ctx.paths.data_dir,
            &ctx.allowed_git_hosts,
        )
        .await
        {
            Ok(raw) => {
                let (nodes, stats) = sub::parse_subscription_content(&raw, sub_name);
                say!(
                    "  解析 raw={} uri去重后={} ip:port去重后={}",
                    stats.raw,
                    stats.uri_unique,
                    stats.endpoint_unique
                );
                nodes
            }
            Err(e) => {
                failed.push(format!("{sub_name}: {e:#}"));
                say!("  [警告] 抓取失败，跳过（保留旧节点）: {e:#}");
                continue;
            }
        };
        if parsed.is_empty() {
            failed.push(format!("{sub_name}: 解析出 0 个节点"));
            say!("  [警告] 解析出 0 节点，跳过（保留旧节点）");
            continue;
        }
        match ctx
            .commit_sub_refresh(sub_name, &url, epoch, &parsed)
            .await?
        {
            Some(removed) => {
                ok_count += 1;
                if removed > 0 {
                    say!("  清理失效来源节点 -{removed}");
                }
            }
            None => {
                skipped_changed += 1;
                say!("  [提示] 订阅 {sub_name} 在刷新期间已被删除或修改，已丢弃本次结果");
            }
        }
    }
    if ok_count == 0 && skipped_changed == 0 {
        return Err(anyhow!(
            "全部 {} 个订阅更新失败:\n{}",
            target_names.len(),
            failed.join("\n")
        ));
    }
    let total = ctx.snapshot().await.nodes.len();
    for f in &failed {
        say!("[警告] {f}");
    }
    if failed.is_empty() {
        say!("更新完成，共 {total} 节点");
    } else {
        say!(
            "更新完成（部分失败 {}/{}），共 {total} 节点",
            failed.len(),
            target_names.len()
        );
    }
    Ok(())
}

pub async fn test(
    ctx: &Ctx,
    mode: &str,
    concurrency: usize,
    timeout: u64,
    with_ipinfo: bool,
    filter: Option<String>,
    top: usize,
) -> Result<()> {
    let session = ctx.begin_measurement_with_settings().await;
    let settings = &session.settings;
    let (subset, count) = {
        let st = ctx.state.read().await;
        if st.nodes.is_empty() {
            return Err(anyhow!("无节点，请先 sub update"));
        }
        let mut indices: Vec<usize> = (0..st.nodes.len()).collect();
        if let Some(f) = &filter {
            let re = regex::Regex::new(f).map_err(|e| anyhow!("filter regex {e}"))?;
            indices.retain(|&i| node_matches(&st.nodes[i], &re));
            if indices.is_empty() {
                return Err(anyhow!("过滤后无节点"));
            }
        }
        let subset: Vec<Node> = indices.iter().map(|&i| st.nodes[i].clone()).collect();
        (subset, indices.len())
    };
    let measure_timeout = settings.probe_timeout.max(1);
    if matches!(mode, "realping" | "hybrid") && timeout != measure_timeout {
        say!(
            "提示：共享节点真实测量统一使用 Server 级 probe_timeout={measure_timeout}s（忽略参数 timeout={timeout}s）"
        );
    }
    say!(
        "测速 mode={mode} 并发={concurrency} tcping超时={timeout}s 测量超时={measure_timeout}s 节点={count} top={top}"
    );
    let mut subset = subset;
    let work_dir = ctx.paths.singbox_dir();
    match mode {
        "tcping" => tester::test_nodes_tcping(&mut subset, concurrency, timeout).await,
        "realping" => {
            tester::test_nodes_realping(
                &mut subset,
                concurrency,
                measure_timeout,
                with_ipinfo,
                &settings.ip_api_url,
                &settings.probe_url,
                &work_dir,
            )
            .await?;
        }
        "hybrid" => {
            tester::test_nodes_tcping(&mut subset, concurrency, timeout).await;
            subset.sort_by_key(proxytool_core::select::delay_rank);
            let mut top_nodes: Vec<Node> = subset
                .iter()
                .filter(|n| n.alive)
                .take(top)
                .cloned()
                .collect();
            if top_nodes.is_empty() {
                say!("tcping 无存活，跳过 realping");
            } else {
                say!("hybrid 第二阶段 realping {} 节点", top_nodes.len());
                tester::test_nodes_realping(
                    &mut top_nodes,
                    concurrency.min(16),
                    measure_timeout,
                    with_ipinfo,
                    &settings.ip_api_url,
                    &settings.probe_url,
                    &work_dir,
                )
                .await?;
                let updates: HashMap<String, Node> =
                    top_nodes.into_iter().map(|n| (n.id.clone(), n)).collect();
                for node in &mut subset {
                    if let Some(updated) = updates.get(&node.id) {
                        *node = updated.clone();
                    }
                }
            }
        }
        _ => return Err(anyhow!("mode 仅支持 tcping/realping/hybrid")),
    }
    ctx.apply_measurement(session.epoch, &subset).await?;
    ctx.sort_nodes_memory_by_delay().await;
    let st = ctx.snapshot().await;
    let alive = st.nodes.iter().filter(|n| n.alive).count();
    say!("测速完成 存活 {alive}/{} 已按 delay 排序", st.nodes.len());
    Ok(())
}

/// prune 保留判定（纯函数，便于测试）
pub const fn keep_in_prune(n: &Node, delay_threshold: i32, drop_dead: bool, in_use: bool) -> bool {
    if in_use || n.delay_ms > delay_threshold {
        return true;
    }
    if n.last_test_at.is_none() {
        return true;
    }
    !drop_dead
}

pub async fn prune(
    ctx: &Ctx,
    delay_threshold: i32,
    keep_top: Option<usize>,
    dedup_endpoint: bool,
    invalid: bool,
    drop_dead: bool,
) -> Result<()> {
    let mut before = 0usize;
    let mut invalid_removed = 0usize;
    let mut dedup_removed = 0usize;
    let mut dead_removed = 0usize;
    let mut after = 0usize;
    ctx.replace_content(|st| {
        before = st.nodes.len();
        let in_use = active_node_ids(st);
        if invalid {
            let bi = st.nodes.len();
            st.nodes.retain(|n| !is_bogus_endpoint(&n.addr, n.port));
            invalid_removed = bi - st.nodes.len();
        }
        if dedup_endpoint {
            let (deduped, removed) = dedup_by_endpoint(std::mem::take(&mut st.nodes));
            st.nodes = deduped;
            dedup_removed = removed;
        }
        let bd = st.nodes.len();
        st.nodes
            .retain(|n| keep_in_prune(n, delay_threshold, drop_dead, in_use.contains(&n.id)));
        dead_removed = bd - st.nodes.len();
        if let Some(k) = keep_top
            && st.nodes.len() > k
        {
            sort_nodes_by_delay(&mut st.nodes);
            let (head, tail) = st.nodes.split_at(k);
            let mut kept = head.to_vec();
            kept.extend(tail.iter().filter(|n| in_use.contains(&n.id)).cloned());
            st.nodes = kept;
        }
        after = st.nodes.len();
    })
    .await?;
    if invalid && invalid_removed > 0 {
        say!("畸形节点清理 -{invalid_removed}（内网地址/端口 0）");
    }
    if dedup_endpoint && dedup_removed > 0 {
        say!("ip:port 去重 -{dedup_removed}");
    }
    if drop_dead {
        say!("失败节点清理 -{dead_removed}（--drop-dead）");
    }
    let policy = if drop_dead {
        "删失败节点"
    } else {
        "保留未测与失败节点"
    };
    say!("prune {before} -> {after} 阈值>{delay_threshold} keep_top={keep_top:?}（{policy}）");
    Ok(())
}

pub async fn ipinfo(ctx: &Ctx, concurrency: usize) -> Result<()> {
    let session = ctx.begin_measurement_with_settings().await;
    let settings = &session.settings;
    let mut nodes = ctx.snapshot().await.nodes;
    let local = ctx.local_public_ip_for(&settings.ip_api_url).await;
    ipinfo::fetch_ipinfo_for_nodes(
        &mut nodes,
        concurrency,
        &settings.ip_api_url,
        settings.probe_timeout.max(1),
        local.as_deref(),
        &ctx.paths.singbox_dir(),
    )
    .await?;
    ctx.apply_measurement(session.epoch, &nodes).await?;
    let st = ctx.snapshot().await;
    say!("ipinfo 更新完成（经临时 Probe 实例查询真实出口）");
    for n in st.nodes.iter().filter(|n| n.alive).take(20) {
        say!(
            "[{}] {}:{} -> {} {}",
            n.sub,
            n.addr,
            n.port,
            n.exit_ip.as_deref().unwrap_or("-"),
            n.cc.as_deref().unwrap_or("-")
        );
    }
    Ok(())
}

#[cfg(test)]
mod prune_tests {
    use super::keep_in_prune;
    use proxytool_core::model::{Node, NodeType};

    fn node(delay_ms: i32, tested: bool) -> Node {
        let mut n = Node::new(
            "s",
            NodeType::Vless,
            "1.1.1.1",
            443,
            "vless://u@1.1.1.1:443",
        );
        n.delay_ms = delay_ms;
        n.last_test_at = tested.then(chrono::Utc::now);
        n
    }

    #[test]
    fn test_keep_fresh_nodes_regardless_of_drop_dead() {
        for drop_dead in [false, true] {
            assert!(keep_in_prune(&node(-1, false), 0, drop_dead, false));
        }
    }

    #[test]
    fn test_keep_dead_nodes_unless_drop_dead() {
        let dead = node(-1, true);
        assert!(keep_in_prune(&dead, 0, false, false));
        assert!(!keep_in_prune(&dead, 0, true, false));
    }

    #[test]
    fn test_keep_alive_nodes_by_threshold() {
        assert!(keep_in_prune(&node(120, true), 0, true, false));
        assert!(!keep_in_prune(&node(120, true), 120, true, false));
        assert!(keep_in_prune(&node(121, true), 120, true, false));
    }

    #[test]
    fn test_keep_in_use_node_even_when_dead() {
        assert!(keep_in_prune(&node(-1, true), 0, true, true));
    }
}
