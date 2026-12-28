use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::ctx::Ctx;
use crate::model::{Node, RunningProxy, Settings, WatchConfig};
use crate::{flow, proxy, say, select, store, tester};

pub fn retry_delay(settings: &Settings, failures: u32) -> Duration {
    let base = settings.recover_retry_secs.max(1);
    let limit = settings.recover_max_retry_secs.max(1);
    Duration::from_secs(base.saturating_mul(1_u64 << failures.min(63)).min(limit))
}

async fn refresh(ctx: &Ctx, settings: &Settings, cfg: &WatchConfig) -> bool {
    let path = cfg.subs.clone().unwrap_or_else(store::default_subs_path);
    if cfg.skip_update || !settings.auto_update || !path.is_file() {
        return false;
    }
    let Ok(mut last) = ctx.refresh.try_lock() else {
        return false;
    };
    if last.is_some_and(|t| t.elapsed().as_secs() < settings.update_cooldown_secs) {
        return false;
    }
    *last = Some(Instant::now());
    match flow::merge_subscriptions(ctx, &path, cfg.name.clone()).await {
        Ok(()) => true,
        Err(e) => {
            say!("订阅刷新失败，保留缓存：{e:#}");
            false
        }
    }
}

pub async fn periodic_updates(ctx: Arc<Ctx>) {
    loop {
        let settings = ctx.settings().await;
        let secs = settings.update_interval_hours.max(1).saturating_mul(3600);
        tokio::time::sleep(Duration::from_secs(secs)).await;
        refresh(&ctx, &settings, &WatchConfig::default()).await;
    }
}

fn rotate_batch(nodes: &mut Vec<Node>, round: usize, size: usize) {
    if nodes.is_empty() {
        return;
    }
    let offset = round.wrapping_mul(size) % nodes.len();
    nodes.rotate_left(offset);
    nodes.truncate(size);
}

fn rank(nodes: &mut Vec<Node>, countries: &[String], local: Option<&str>) {
    nodes.retain(|n| {
        n.alive
            && select::country_allowed(n, countries)
            && n.exit_ip
                .as_deref()
                .is_some_and(|ip| local.is_none_or(|addr| !tester::ip_eq(ip, addr)))
    });
    select::sort_candidates_by_score(nodes);
}

fn improves(n: &Node, score: f64, ratio: f64) -> bool {
    n.is_homepage_ok() && select::should_replace(score, select::node_score(n), ratio)
}

/// 已知国家不匹配的跳过，未知国家也受单批预算约束。仅回写已确认出口的候选。
async fn ranked_batch(
    ctx: &Ctx,
    cfg: &WatchConfig,
    settings: &Settings,
    round: usize,
) -> anyhow::Result<Vec<Node>> {
    let filter = cfg.filter.as_deref().map(regex::Regex::new).transpose()?;
    let mut st = ctx.snapshot().await;
    st.nodes.retain(|n| {
        !st.running.iter().any(|r| r.node_id == n.id)
            && filter.as_ref().is_none_or(|re| select::node_matches(n, re))
            && select::country_probe_candidate(n, &settings.countries)
    });
    select::sort_candidates_by_score(&mut st.nodes);
    rotate_batch(&mut st.nodes, round, settings.probe_batch_size.max(1));
    if st.nodes.is_empty() {
        return Ok(st.nodes);
    }
    let (local, ()) = tokio::join!(
        ctx.local_public_ip(),
        tester::probe_batch(
            &mut st.nodes,
            &cfg.verify_url,
            &settings.ip_api_url,
            settings.probe_timeout.max(1),
            settings.probe_concurrency
        )
    );
    st.nodes.retain(|n| n.exit_ip.is_some());
    for n in &mut st.nodes {
        if let (Some(exit), Some(addr)) = (&n.exit_ip, &local)
            && tester::ip_eq(exit, addr)
        {
            n.mark_dead();
        }
    }
    if !st.nodes.is_empty() {
        ctx.upsert_nodes(&st.nodes).await?;
    }
    rank(&mut st.nodes, &settings.countries, local.as_deref());
    Ok(st.nodes)
}

/// auto 已持有同进程组的端口锁，探测期间保持原服务。
pub async fn optimize(
    ctx: &Ctx,
    cfg: &WatchConfig,
    p: &crate::rpc::AutoParams,
    score: f64,
) -> anyhow::Result<()> {
    let mut settings = ctx.settings().await;
    settings.probe_batch_size = p.batch_size.unwrap_or(settings.probe_batch_size);
    settings.probe_concurrency = p.probe_concurrency.unwrap_or(settings.probe_concurrency);
    settings.probe_timeout = p.probe_timeout.unwrap_or(settings.probe_timeout);
    for round in 0..p.max_batches.unwrap_or(1).max(1) {
        let nodes = ranked_batch(ctx, cfg, &settings, round).await?;
        for node in nodes
            .iter()
            .filter(|n| improves(n, score, settings.replace_speed_ratio))
            .take(p.retries.max(1))
        {
            if proxy::replace_live(
                ctx,
                p.port,
                &node.id,
                &cfg.verify_url,
                settings.probe_timeout,
            )
            .await?
            {
                return Ok(());
            }
        }
    }
    say!("未找到质量更好的节点，保留现役代理");
    Ok(())
}

pub async fn recover(
    ctx: &Ctx,
    port: u16,
    cfg: &WatchConfig,
    round: usize,
    expected: Option<&RunningProxy>,
) -> anyhow::Result<bool> {
    let settings = ctx.settings().await;
    let timeout = settings.probe_timeout.max(1);
    let nodes = ranked_batch(ctx, cfg, &settings, round).await?;
    if !nodes.is_empty() {
        // 探测期间用户可能已经切换或停止代理，拿到锁后再核对实例。
        let mut group = select::expand_pid_group(&ctx.state.read().await.running, &[port]);
        if group.is_empty() {
            group.push(port);
        }
        let _guard = ctx.acquire_ports(&group, "看护恢复")?;
        let st = ctx.snapshot().await;
        let current = st.running.iter().find(|r| r.port == port);
        let identity = |r: &RunningProxy| (r.pid, r.node_id.clone());
        if current.map(identity) != expected.map(identity) {
            anyhow::bail!("端口 {port} 已变化，放弃本轮恢复");
        }
        for n in nodes
            .iter()
            .filter(|n| n.is_homepage_ok() || current.is_none())
            .filter(|n| st.nodes.iter().any(|candidate| candidate.id == n.id))
            .take(crate::watch::SWITCH_MAX_TRIES)
        {
            let activated = if current.is_some() {
                proxy::replace_live(ctx, port, &n.id, &cfg.verify_url, timeout).await?
            } else {
                proxy::launch_fresh(ctx, n, port, &cfg.verify_url, timeout).await?
            };
            if activated {
                return Ok(true);
            }
        }
    }
    // 刷新后的候选留给下一轮，限制单轮探测量。
    if settings.update_on_exhausted
        && crate::ipinfo::fetch_my_ip(&settings.ip_api_url, timeout)
            .await
            .is_ok()
    {
        refresh(ctx, &settings, cfg).await;
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_is_bounded() {
        let s = Settings::default();
        assert_eq!(retry_delay(&s, 0).as_secs(), 10);
        assert_eq!(retry_delay(&s, 1).as_secs(), 20);
        assert_eq!(retry_delay(&s, u32::MAX).as_secs(), 300);
    }
}

#[cfg(test)]
mod quality_tests {
    use super::*;
    use crate::model::{Node, NodeType};

    fn candidate(id: &str, speed: Option<f64>) -> Node {
        let mut n = Node::new("s", NodeType::Vless, id, 443, id);
        n.id = id.into();
        n.alive = true;
        n.probed = true;
        n.speed_kbps = speed;
        n.delay_ms = 100;
        n.exit_ip = Some("1.2.3.4".into());
        n.cc = Some("JP".into());
        n
    }

    #[test]
    fn rank_respects_quality_country_and_local_exit() {
        let mut nodes = vec![
            candidate("保活", None),
            candidate("慢", Some(20.)),
            candidate("快", Some(90.)),
            candidate("直连", Some(300.)),
            candidate("异地", Some(400.)),
        ];
        nodes[3].exit_ip = Some("5.6.7.8".into());
        nodes[4].cc = Some("US".into());
        rank(&mut nodes, &["JP".into()], Some("5.6.7.8"));
        assert_eq!(
            nodes.iter().map(|n| n.id.as_str()).collect::<Vec<_>>(),
            ["快", "慢", "保活"]
        );
        assert!(!improves(&nodes[2], 0., 1.1));
        assert!(!improves(&nodes[1], select::node_score(&nodes[0]), 1.1));
        assert!(improves(&nodes[0], 0., 1.1));
    }

    #[test]
    fn bounded_rotation() {
        let mut nodes: Vec<_> = (0..7).map(|i| candidate(&i.to_string(), None)).collect();
        rotate_batch(&mut nodes, 2, 3);
        assert_eq!(
            nodes.iter().map(|n| n.id.as_str()).collect::<Vec<_>>(),
            ["6", "0", "1"]
        );
        rotate_batch(&mut vec![], 1, 3);
    }
}
