use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use anyhow::{Result, anyhow};
use proxytool_core::model::{EffectivePolicy, Node};
use proxytool_core::select::{
    country_probe_candidate, node_allowed_by_policy, node_matches, node_score, should_replace,
};

use crate::ctx::Ctx;
use crate::reconcile::{self, ReconcileError};
use crate::say;
use crate::tester;
use proxytool_protocol::rpc::{AutoParams, ProbeParams};

/// 已测节点的快照：取 subset 前 end 个，按当前内存态刷新，并剔除探测期间被删的节点。
fn probed_snapshot(nodes: &[Node], subset: &[Node], end: usize) -> Vec<Node> {
    let by_id: HashMap<&str, &Node> = nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    subset[..end.min(subset.len())]
        .iter()
        .filter_map(|n| by_id.get(n.id.as_str()).map(|x| (*x).clone()))
        .collect()
}

/// 独立 probe：小批量真实探测，全量测完取最快；只写共享节点健康。
pub async fn probe(ctx: &Ctx, p: &ProbeParams) -> Result<()> {
    if tester::singbox_bin().is_none() {
        return Err(anyhow!("未找到 sing-box，请先安装 sing-box 后再 probe"));
    }
    let session = ctx.begin_measurement_with_settings().await;
    let settings = &session.settings;
    let batch_size = p.batch_size.unwrap_or(settings.probe_batch_size).max(1);
    let timeout = settings.probe_timeout.max(1);
    let probe_url = settings.probe_url.clone();
    let max_batches = p.max_batches.unwrap_or(settings.probe_max_batches).max(1);
    let concurrency = p.concurrency.unwrap_or(settings.probe_concurrency).max(1);
    let filter_re = p
        .filter
        .as_deref()
        .map(regex::Regex::new)
        .transpose()
        .map_err(|e| anyhow!("filter regex {e}"))?;

    let mut subset: Vec<Node> = {
        let st = ctx.state.read().await;
        if st.nodes.is_empty() {
            return Err(anyhow!("无节点，请先 sub update"));
        }
        let nodes: Vec<Node> = st
            .nodes
            .iter()
            .filter(|n| filter_re.as_ref().is_none_or(|re| node_matches(n, re)))
            .cloned()
            .collect();
        if nodes.is_empty() {
            return Err(anyhow!("过滤后无节点"));
        }
        crate::recovery::prioritize(nodes)
    };
    let total = subset.len();
    let batches = tester::calc_batches(total, batch_size, Some(max_batches));
    say!(
        "probe 目标={probe_url} 超时={timeout}s 总数={total} 批次={} 每批={batch_size} 并发={concurrency}",
        batches.len()
    );
    let ip_api = settings.ip_api_url.clone();
    let local = ctx.local_public_ip_for(&ip_api).await;
    let epoch = session.epoch;
    let mut best_overall: Option<(String, f64, i32)> = None;

    for (bi, (s, e)) in batches.iter().enumerate() {
        say!("-- 批次 {}/{} [{s}..{e}) --", bi + 1, batches.len());
        let mut batch_nodes: Vec<Node> = subset[*s..*e].to_vec();
        tester::probe_batch(
            &mut batch_nodes,
            &probe_url,
            &ip_api,
            timeout,
            concurrency,
            &ctx.paths.singbox_dir(),
        )
        .await;
        for n in &mut batch_nodes {
            if n.alive
                && local.as_deref().is_some_and(|addr| {
                    n.exit_ip
                        .as_deref()
                        .is_some_and(|ip| tester::ip_eq(ip, addr))
                })
            {
                n.mark_dead();
            }
        }
        ctx.apply_measurement(epoch, &batch_nodes).await?;
        if !ctx.measurement_epoch_valid(epoch) {
            say!("测量口径已变更，中止旧 probe 批次结果排序");
            break;
        }
        for local_node in &mut subset[*s..*e] {
            if let Some(updated) = batch_nodes.iter().find(|x| x.id == local_node.id) {
                *local_node = updated.clone();
            }
        }
        let ok_in_batch = batch_nodes.iter().filter(|n| n.is_homepage_ok()).count();
        say!("   批次结果: 可用 {ok_in_batch}/{}", e - s);
        let st = ctx.state.read().await;
        let mut probed = probed_snapshot(&st.nodes, &subset, *e);
        drop(st);
        probed.retain(|n| {
            proxytool_core::select::country_allowed(n, &settings.countries)
                && !local.as_deref().is_some_and(|addr| {
                    n.exit_ip
                        .as_deref()
                        .is_some_and(|ip| tester::ip_eq(ip, addr))
                })
        });
        if let Some(b) = tester::pick_best_homepage(&probed) {
            let sc = node_score(b);
            let better = match &best_overall {
                Some((_, bsc, bd)) => {
                    sc > *bsc || ((sc - *bsc).abs() < f64::EPSILON && b.delay_ms < *bd)
                }
                None => true,
            };
            if better {
                best_overall = Some((b.id.clone(), sc, b.delay_ms));
            }
        }
    }
    ctx.sort_nodes_memory_by_delay().await;
    if let Some((best_id, _, _)) = &best_overall {
        let st = ctx.snapshot().await;
        if let Some(n) = st.nodes.iter().find(|x| &x.id == best_id) {
            say!("全量探测完成，最优节点:");
            say!(
                "可用: [{}] {} {}:{} {}ms {:.1}KB/s ip={} cc={}",
                n.sub,
                n.r#type.as_str(),
                n.addr,
                n.port,
                n.delay_ms,
                n.speed_kbps.unwrap_or(0.0),
                n.exit_ip.as_deref().unwrap_or("-"),
                n.cc.as_deref().unwrap_or("-")
            );
        }
    } else {
        say!(
            "所有批次均未找到可用节点（已测 {} 批），建议扩大 max-batches 或更换订阅/过滤条件",
            batches.len()
        );
    }
    Ok(())
}

fn proxy_measurement_candidate(n: &Node, p: &EffectivePolicy, re: Option<&regex::Regex>) -> bool {
    if let Some(subs) = &p.subscriptions
        && !subs.iter().any(|s| n.belongs_to_sub(s))
    {
        return false;
    }
    if let Some(re) = re
        && !node_matches(n, re)
    {
        return false;
    }
    country_probe_candidate(n, &p.countries)
}

async fn set_proxy_node_guarded(
    ctx: &Arc<Ctx>,
    proxy_id: &str,
    generation: u64,
    node_id: Option<&str>,
) -> Result<bool> {
    let slot = ctx.slot(proxy_id).await;
    let _change = slot.change.lock().await;
    if slot.generation() != generation {
        return Ok(false);
    }
    let exists = ctx
        .state
        .read()
        .await
        .proxies
        .iter()
        .any(|p| p.proxy_id == proxy_id);
    if !exists {
        return Ok(false);
    }
    ctx.set_proxy_node(proxy_id, node_id).await?;
    Ok(true)
}

/// 先在临时 Probe 实例上完成验收，通过后再改写节点映射并切换现役进程，不中断现有服务。
#[allow(
    clippy::too_many_arguments,
    reason = "切换候选需要携带上下文、代次、候选与回退信息"
)]
async fn try_activate_candidate(
    ctx: &Arc<Ctx>,
    proxy_id: &str,
    generation: u64,
    candidate: &Node,
    effective: &EffectivePolicy,
    settings: &proxytool_core::model::Settings,
    local: Option<&str>,
    strict_verify: bool,
    previous: Option<&str>,
) -> Result<bool> {
    let outcome = tester::verify_candidate_isolated(
        candidate,
        &effective.verify_url,
        &settings.ip_api_url,
        local,
        effective.verify_timeout_secs.max(1),
        &ctx.paths.singbox_dir(),
    )
    .await;
    if !crate::recovery::acceptance_passed(outcome.health, strict_verify) {
        say!(
            "   候选 {} 未通过 Proxy 验收（{:?}），写入内存冷却排除",
            candidate.id,
            outcome.health
        );
        return Ok(false);
    }
    if ctx.is_shutting_down() || ctx.slot(proxy_id).await.generation() != generation {
        return Ok(false);
    }
    if !set_proxy_node_guarded(ctx, proxy_id, generation, Some(&candidate.id)).await? {
        return Ok(false);
    }
    match reconcile::reconcile_proxy(ctx, proxy_id, generation, true).await {
        Ok(()) => Ok(true),
        Err(ReconcileError::Conflict(msg)) => {
            if let Some(old) = previous {
                let _ = set_proxy_node_guarded(ctx, proxy_id, generation, Some(old)).await;
            }
            Err(anyhow!(msg))
        }
        Err(e) => {
            say!("   候选 {} 对账失败：{e}", candidate.id);
            if let Some(old) = previous
                && set_proxy_node_guarded(ctx, proxy_id, generation, Some(old)).await?
            {
                let _ = reconcile::reconcile_proxy(ctx, proxy_id, generation, false).await;
            }
            Ok(false)
        }
    }
}

/// auto 流式探测：逐批做 Server 标准测量写回共享健康，用持久 Proxy 的对账与验收上线/替换。
pub async fn streaming_probe_and_serve(
    ctx: &Arc<Ctx>,
    proxy_id: &str,
    generation: u64,
    p: &AutoParams,
) -> Result<()> {
    if tester::singbox_bin().is_none() {
        return Err(anyhow!("未找到 sing-box，请先安装 sing-box 后再 probe"));
    }
    let mut session = ctx.begin_measurement_with_settings().await;
    let Some(record) = ctx
        .state
        .read()
        .await
        .proxies
        .iter()
        .find(|x| x.proxy_id == proxy_id)
        .cloned()
    else {
        return Err(anyhow!("Proxy 已被删除，停止探测"));
    };
    if !record.enabled {
        return Ok(());
    }
    let mut effective = record.policy.resolve(&session.settings);
    let filter_re = effective
        .filter
        .as_deref()
        .map(regex::Regex::new)
        .transpose()
        .map_err(|e| anyhow!("filter regex {e}"))?;
    let batch_size = p.batch_size.unwrap_or(effective.probe_batch_size).max(1);
    let max_batches = p
        .max_batches
        .unwrap_or(session.settings.probe_max_batches)
        .max(1);
    let concurrency = p
        .probe_concurrency
        .unwrap_or(effective.probe_concurrency)
        .max(1);

    let mut subset: Vec<Node> = {
        let st = ctx.state.read().await;
        if st.nodes.is_empty() {
            return Err(anyhow!("无节点，请先 sub update"));
        }
        let nodes: Vec<Node> = st
            .nodes
            .iter()
            .filter(|n| {
                proxy_measurement_candidate(n, &effective, filter_re.as_ref())
                    && !st
                        .running
                        .iter()
                        .any(|r| r.proxy_id == proxy_id && r.node_id == n.id)
            })
            .cloned()
            .collect();
        if nodes.is_empty() {
            return Err(anyhow!("Proxy 策略过滤后无候选节点"));
        }
        crate::recovery::prioritize(nodes)
    };
    let total = subset.len();
    let batches = tester::calc_batches(total, batch_size, Some(max_batches));
    say!(
        "流式探测 Proxy {proxy_id} 总数={total} 批次={} 每批={batch_size} 并发={concurrency}",
        batches.len()
    );

    let st = ctx.snapshot().await;
    let current_row = ctx.running_of(proxy_id).await;
    let mut serving_id: Option<String> = current_row.map(|r| r.node_id);
    let mut serving_score = serving_id
        .as_deref()
        .and_then(|id| st.nodes.iter().find(|n| n.id == id))
        .map_or(0.0, node_score);
    let mut local = ctx.local_public_ip_for(&session.settings.ip_api_url).await;
    let strict_verify = record.policy.verify_url.is_some();
    let mut rejected: HashSet<String> = ctx.active_cooldowns(proxy_id).await;
    let mut valid_from = 0usize;

    for (bi, (s, e)) in batches.iter().enumerate() {
        if ctx.is_shutting_down() || ctx.slot(proxy_id).await.generation() != generation {
            say!("Proxy 期望状态已更新或 Server 正在退出，停止旧探测任务");
            return Ok(());
        }
        // 每批在 write_mu 内原子获取最新配置快照与代次；口径变化时隔离旧批次结果。
        let batch_session = ctx.begin_measurement_with_settings().await;
        if batch_session.settings.probe_url != session.settings.probe_url
            || batch_session.settings.probe_timeout != session.settings.probe_timeout
        {
            say!("检测到测量口径变更，丢弃先前批次候选排序并按新口径继续探测");
            valid_from = *s;
            serving_score = 0.0;
        }
        if batch_session.settings.ip_api_url != session.settings.ip_api_url {
            local = ctx
                .local_public_ip_for(&batch_session.settings.ip_api_url)
                .await;
            valid_from = *s;
        }
        session = batch_session;
        effective = record.policy.resolve(&session.settings);
        let ratio = session.settings.replace_speed_ratio;
        let ttl = crate::recovery::cooldown_ttl(&session.settings);

        say!("-- 批次 {}/{} [{s}..{e}) --", bi + 1, batches.len());
        let mut batch_nodes: Vec<Node> = subset[*s..*e].to_vec();
        tester::probe_batch(
            &mut batch_nodes,
            &session.settings.probe_url,
            &session.settings.ip_api_url,
            session.settings.probe_timeout.max(1),
            concurrency,
            &ctx.paths.singbox_dir(),
        )
        .await;
        for n in &mut batch_nodes {
            if n.alive
                && local.as_deref().is_some_and(|addr| {
                    n.exit_ip
                        .as_deref()
                        .is_some_and(|ip| tester::ip_eq(ip, addr))
                })
            {
                n.mark_dead();
            }
        }
        ctx.apply_measurement(session.epoch, &batch_nodes).await?;
        if !ctx.measurement_epoch_valid(session.epoch) || !ctx.ip_epoch_valid(session.epoch) {
            say!("   批次测量期间口径已变更，跳过该批次候选排序与切换决策");
            valid_from = *e;
            continue;
        }
        for local_node in &mut subset[*s..*e] {
            if let Some(updated) = batch_nodes.iter().find(|x| x.id == local_node.id) {
                *local_node = updated.clone();
            }
        }
        let ok_in_batch = batch_nodes.iter().filter(|n| n.is_homepage_ok()).count();
        say!("   批次结果: 可用 {ok_in_batch}/{}", e - s);

        if ctx.slot(proxy_id).await.generation() != generation {
            return Ok(());
        }
        let st = ctx.state.read().await;
        let mut probed = probed_snapshot(
            &st.nodes,
            &subset[valid_from..],
            e.saturating_sub(valid_from),
        );
        drop(st);
        probed.retain(|n| {
            n.is_homepage_ok()
                && node_allowed_by_policy(n, &effective)
                && !rejected.contains(&n.id)
                && !local.as_deref().is_some_and(|addr| {
                    n.exit_ip
                        .as_deref()
                        .is_some_and(|ip| tester::ip_eq(ip, addr))
                })
        });
        let Some(best) = tester::pick_best_homepage(&probed).cloned() else {
            continue;
        };
        let best_score = node_score(&best);
        let should_try = match &serving_id {
            None => true,
            Some(cur) => cur != &best.id && should_replace(serving_score, best_score, ratio),
        };
        if !should_try {
            continue;
        }
        say!(
            "   [{}] {}ms {:.1}KB/s 评分{:.1} [{}] {}:{}",
            if serving_id.is_none() {
                "即时上线"
            } else {
                "替换"
            },
            best.delay_ms,
            best.speed_kbps.unwrap_or(0.0),
            best_score,
            best.sub,
            best.addr,
            best.port
        );
        let previous = serving_id.clone();
        match try_activate_candidate(
            ctx,
            proxy_id,
            generation,
            &best,
            &effective,
            &session.settings,
            local.as_deref(),
            strict_verify,
            previous.as_deref(),
        )
        .await?
        {
            true => {
                serving_id = Some(best.id.clone());
                serving_score = best_score;
                say!("   Proxy 已就绪，后续批次继续探测，更优即替换");
            }
            false => {
                rejected.insert(best.id.clone());
                ctx.mark_candidate_cooldown(proxy_id, &best.id, ttl).await;
                if let Some(old) = &previous {
                    serving_id = Some(old.clone());
                    serving_score = {
                        let st = ctx.state.read().await;
                        serving_id
                            .as_deref()
                            .and_then(|id| st.nodes.iter().find(|n| n.id == id))
                            .map_or(serving_score, node_score)
                    };
                }
            }
        }
    }

    if serving_id.is_none() {
        say!("流式探测未找到通过验收的节点，按共享健康尝试兜底启动");
        match reconcile::reconcile_proxy(ctx, proxy_id, generation, false).await {
            Ok(()) => {
                if ctx.running_of(proxy_id).await.is_some() {
                    return Ok(());
                }
            }
            Err(ReconcileError::Conflict(msg)) => return Err(anyhow!(msg)),
            Err(e) => return Err(anyhow!("{e}")),
        }
    }
    Ok(())
}

#[cfg(test)]
mod probed_snapshot_tests {
    use super::*;
    use proxytool_core::model::NodeType;

    fn node(id: &str, delay_ms: i32) -> Node {
        let mut n = Node::new(
            "sub-a",
            NodeType::Vless,
            "1.1.1.1",
            443,
            &format!("vless://u@1.1.1.1:443#{id}"),
        );
        n.id = id.to_string();
        n.alive = true;
        n.delay_ms = delay_ms;
        n
    }

    #[test]
    fn test_probed_snapshot_prefers_memory_state() {
        let subset = vec![node("a", 900), node("b", 800)];
        let nodes = vec![node("a", 100), node("b", 200)];
        let got = probed_snapshot(&nodes, &subset, 2);
        assert_eq!(
            got.iter().map(|n| n.delay_ms).collect::<Vec<_>>(),
            vec![100, 200]
        );
    }

    #[test]
    fn test_probed_snapshot_drops_deleted_nodes() {
        let subset = vec![node("a", 100), node("gone", 50), node("c", 300)];
        let nodes = vec![node("a", 100), node("c", 300)];
        let got = probed_snapshot(&nodes, &subset, 3);
        let ids: Vec<&str> = got.iter().map(|n| n.id.as_str()).collect();
        assert_eq!(ids, vec!["a", "c"]);
    }

    #[test]
    fn test_probed_snapshot_limits_to_probed_prefix() {
        let subset = vec![node("a", 100), node("b", 200), node("c", 300)];
        let nodes = vec![node("a", 100), node("b", 200), node("c", 300)];
        let got = probed_snapshot(&nodes, &subset, 2);
        let ids: Vec<&str> = got.iter().map(|n| n.id.as_str()).collect();
        assert_eq!(ids, vec!["a", "b"]);
    }

    #[test]
    fn test_probed_snapshot_empty_nodes_drops_everything() {
        let subset = vec![node("a", 100)];
        assert!(probed_snapshot(&[], &subset, 1).is_empty());
    }
}
