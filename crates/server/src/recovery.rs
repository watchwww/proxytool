use std::collections::{BTreeMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow};
use proxytool_core::model::{EffectivePolicy, Node, Settings};
use proxytool_core::select::{
    country_probe_candidate, node_allowed_by_policy, node_matches, sort_candidates_by_score,
    sort_nodes_by_delay,
};

use crate::ctx::{Ctx, ProxySlot};
use crate::reconcile::{self, ReconcileError, Target};
use crate::say;
use crate::tester::{self, Health};

/// 候选验收最多尝试数量；剩余候选留待后续恢复轮次。
pub const MAX_RECOVERY_TRIES: usize = 5;

pub fn retry_delay(settings: &Settings, failures: u32) -> Duration {
    let base = settings.recover_retry_secs.max(1);
    let limit = settings.recover_max_retry_secs.max(1);
    Duration::from_secs(base.saturating_mul(1_u64 << failures.min(63)).min(limit))
}

async fn refresh(ctx: &Ctx, settings: &Settings) -> bool {
    if !settings.auto_update || !ctx.has_subscriptions().await {
        return false;
    }
    let Ok(mut last) = ctx.refresh.try_lock() else {
        return false;
    };
    if last.is_some_and(|t| t.elapsed().as_secs() < settings.update_cooldown_secs) {
        return false;
    }
    *last = Some(Instant::now());
    match crate::flow::merge_subscriptions(ctx, None).await {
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
        if ctx.is_shutting_down() {
            return;
        }
        let settings = ctx.settings().await;
        refresh(&ctx, &settings).await;
    }
}

/// 同一订阅内按 id 稳定排序后，与其它订阅轮流抽样，避免大订阅前部占满探测名额。
fn interleave_subs(mut nodes: Vec<Node>) -> Vec<Node> {
    nodes.sort_by(|a, b| (a.sub.as_str(), a.id.as_str()).cmp(&(b.sub.as_str(), b.id.as_str())));
    let total = nodes.len();
    let mut by_sub: BTreeMap<String, VecDeque<Node>> = BTreeMap::new();
    for node in nodes {
        by_sub.entry(node.sub.clone()).or_default().push_back(node);
    }
    let mut queues: Vec<VecDeque<Node>> = by_sub.into_values().collect();
    let mut out = Vec::with_capacity(total);
    while out.len() < total {
        let mut progressed = false;
        for queue in &mut queues {
            if let Some(node) = queue.pop_front() {
                out.push(node);
                progressed = true;
            }
        }
        if !progressed {
            break;
        }
    }
    out
}

/// 候选冷却 TTL：避免同一 Proxy 在多轮恢复中重复卡在相同的失败候选上。
pub fn cooldown_ttl(settings: &Settings) -> Duration {
    Duration::from_secs(settings.recover_max_retry_secs.max(60))
}

/// 候选优先级：历史首页可用 -> 历史存活（保活型）-> 未测（跨订阅轮转）-> 最久未测的已死节点。
pub(crate) fn prioritize(nodes: Vec<Node>) -> Vec<Node> {
    let mut homepage = Vec::new();
    let mut alive = Vec::new();
    let mut untested = Vec::new();
    let mut tested = Vec::new();
    for node in nodes {
        if node.is_homepage_ok() {
            homepage.push(node);
        } else if node.alive {
            alive.push(node);
        } else if node.last_test_at.is_none() {
            untested.push(node);
        } else {
            tested.push(node);
        }
    }
    homepage.sort_by_key(|a| a.last_test_at);
    alive.sort_by(|a, b| {
        a.last_test_at.cmp(&b.last_test_at).then_with(|| {
            proxytool_core::select::delay_rank(a).cmp(&proxytool_core::select::delay_rank(b))
        })
    });
    tested.sort_by(|a, b| {
        a.last_test_at
            .cmp(&b.last_test_at)
            .then_with(|| a.id.cmp(&b.id))
    });
    let mut out = homepage;
    out.extend(alive);
    out.extend(interleave_subs(untested));
    out.extend(tested);
    out
}

/// 是否参与恢复前的 Server 标准测量：按 Proxy 的订阅/国家/filter 预筛，但保留国家未知的节点。
fn measurement_candidate(n: &Node, p: &EffectivePolicy, re: Option<&regex::Regex>) -> bool {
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

/// 从节点库按 Proxy 策略选取可验收候选（共享健康存活、策略允许、非本机出口、排除本次失败集）。
pub fn ordered_candidates(
    nodes: &[Node],
    p: &EffectivePolicy,
    excluded: &HashSet<String>,
    local_ip: Option<&str>,
) -> Vec<Node> {
    let mut out: Vec<Node> = nodes
        .iter()
        .filter(|n| {
            n.alive
                && !excluded.contains(&n.id)
                && node_allowed_by_policy(n, p)
                && !local_ip.is_some_and(|local| {
                    n.exit_ip
                        .as_deref()
                        .is_some_and(|ip| tester::ip_eq(ip, local))
                })
        })
        .cloned()
        .collect();
    match p.strategy.as_str() {
        "least-latency" => sort_nodes_by_delay(&mut out),
        "random" => {
            use rand::seq::SliceRandom;
            out.shuffle(&mut rand::rng());
        }
        _ => sort_candidates_by_score(&mut out),
    }
    out
}

/// Proxy 验收通过判据：
/// - 显式配置了 `verify_url`（`strict_verify=true`）时，仅 `Health::Ok` 通过，403/429 触发换候选（不标死共享节点）；
/// - 继承默认 `probe_url` 时保留宽松语义，允许 403/429 保活。
pub const fn acceptance_passed(health: Health, strict_verify: bool) -> bool {
    match health {
        Health::Ok => true,
        Health::TargetRefused => !strict_verify,
        _ => false,
    }
}

/// Server 标准测量一批候选节点并写回共享健康；原子绑定配置快照与测量代次。
async fn measure_batch(ctx: &Ctx, effective: &EffectivePolicy) -> Result<Vec<Node>> {
    let session = ctx.begin_measurement_with_settings().await;
    let settings = &session.settings;
    let filter_re = effective
        .filter
        .as_deref()
        .map(regex::Regex::new)
        .transpose()
        .map_err(|e| anyhow!("filter 正则非法：{e}"))?;
    let st = ctx.snapshot().await;
    let active: HashSet<String> = st.running.iter().map(|r| r.node_id.clone()).collect();
    let mut nodes: Vec<Node> = st
        .nodes
        .iter()
        .filter(|n| measurement_candidate(n, effective, filter_re.as_ref()))
        .filter(|n| !active.contains(&n.id))
        .cloned()
        .collect();
    nodes = prioritize(nodes);
    nodes.truncate(effective.probe_batch_size.max(1));
    if nodes.is_empty() {
        return Ok(nodes);
    }
    let local = ctx.local_public_ip_for(&settings.ip_api_url).await;
    tester::probe_batch(
        &mut nodes,
        &settings.probe_url,
        &settings.ip_api_url,
        settings.probe_timeout.max(1),
        effective.probe_concurrency.max(1),
        &ctx.paths.singbox_dir(),
    )
    .await;
    for n in &mut nodes {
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
    ctx.apply_measurement(session.epoch, &nodes).await?;
    Ok(nodes)
}

async fn set_target_node(
    ctx: &Arc<Ctx>,
    slot: &ProxySlot,
    generation: u64,
    target: &Target,
    node_id: Option<&str>,
) -> Result<bool> {
    let _change = slot.change.lock().await;
    if slot.generation() != generation {
        return Ok(false);
    }
    match target {
        Target::Persistent(p) => ctx.set_proxy_node(&p.proxy_id, node_id).await?,
        Target::Ephemeral(e) => {
            if ctx.ephemeral_get(&e.proxy_id).await.is_none() {
                return Ok(false);
            }
            ctx.ephemeral_update_node(&e.proxy_id, node_id.map(ToString::to_string))
                .await;
        }
    }
    Ok(true)
}

/// 先在临时 Probe 实例上完成验收，通过后才切换期望 node_id 与现役进程，避免试错中断服务。
#[allow(
    clippy::too_many_arguments,
    reason = "恢复候选需要携带上下文、代次、候选与基线信息"
)]
async fn try_candidate(
    ctx: &Arc<Ctx>,
    slot: &ProxySlot,
    generation: u64,
    target: &Target,
    candidate: &Node,
    effective: &EffectivePolicy,
    settings: &Settings,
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
    if !acceptance_passed(outcome.health, strict_verify) {
        say!(
            "恢复：候选 {} 未通过 Proxy {} 验收（{:?}），写入内存冷却排除（不写共享 nodes）",
            candidate.id,
            target.proxy_id(),
            outcome.health
        );
        return Ok(false);
    }
    if slot.generation() != generation || ctx.is_shutting_down() {
        return Ok(false);
    }
    if !set_target_node(ctx, slot, generation, target, Some(&candidate.id)).await? {
        return Ok(false);
    }
    match reconcile::reconcile_proxy(ctx, target.proxy_id(), generation, true).await {
        Ok(()) => {
            say!(
                "恢复：Proxy {} 切换节点 {} 验收通过（{}:{}）",
                target.proxy_id(),
                candidate.id,
                candidate.addr,
                candidate.port
            );
            Ok(true)
        }
        Err(ReconcileError::Conflict(msg)) => {
            if let Some(orig) = previous {
                let _ = set_target_node(ctx, slot, generation, target, Some(orig)).await;
            }
            Err(anyhow!(msg))
        }
        Err(e) => {
            say!("恢复：候选 {} 切换对账失败：{e}", candidate.id);
            if let Some(orig) = previous
                && set_target_node(ctx, slot, generation, target, Some(orig)).await?
            {
                let _ = reconcile::reconcile_proxy(ctx, target.proxy_id(), generation, false).await;
            }
            Ok(false)
        }
    }
}

/// 看护恢复：先做 Server 标准测量写共享健康，再用临时 Probe 实例按 Proxy 策略逐个验收；
/// 验收失败记录到内存级 `(proxy_id, node_id)` 冷却排除集，绝不改写共享 nodes。
pub async fn recover(ctx: &Arc<Ctx>, proxy_id: &str) -> Result<bool> {
    let Some(target) = reconcile::load_target(ctx, proxy_id).await else {
        return Ok(false);
    };
    if !target.enabled() {
        return Ok(false);
    }
    if tester::singbox_bin().is_none() {
        return Err(anyhow!("未找到 sing-box，无法执行恢复测量"));
    }
    let settings = ctx.settings().await;
    let effective = target.policy().resolve(&settings);
    let strict_verify = target.policy().verify_url.is_some();
    let ttl = cooldown_ttl(&settings);
    let slot = ctx.slot(proxy_id).await;
    let generation = slot.generation();

    measure_batch(ctx, &effective).await?;
    if slot.generation() != generation || ctx.is_shutting_down() {
        return Ok(false);
    }

    let st = ctx.snapshot().await;
    let local = ctx.local_public_ip().await;
    let original = target.node_id();
    let mut excluded = ctx.active_cooldowns(proxy_id).await;
    if let Some(current) = &original {
        excluded.insert(current.clone());
    }
    let candidates: Vec<Node> =
        ordered_candidates(&st.nodes, &effective, &excluded, local.as_deref())
            .into_iter()
            .take(MAX_RECOVERY_TRIES)
            .collect();

    for candidate in &candidates {
        if slot.generation() != generation || ctx.is_shutting_down() {
            return Ok(false);
        }
        match try_candidate(
            ctx,
            &slot,
            generation,
            &target,
            candidate,
            &effective,
            &settings,
            local.as_deref(),
            strict_verify,
            original.as_deref(),
        )
        .await
        {
            Ok(true) => return Ok(true),
            Ok(false) => {
                ctx.mark_candidate_cooldown(proxy_id, &candidate.id, ttl)
                    .await;
            }
            Err(e) => return Err(e),
        }
    }

    if settings.update_on_exhausted && candidates.is_empty() {
        refresh(ctx, &settings).await;
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proxytool_core::model::NodeType;

    #[test]
    fn retry_is_bounded() {
        let s = Settings::default();
        assert_eq!(retry_delay(&s, 0).as_secs(), 10);
        assert_eq!(retry_delay(&s, 1).as_secs(), 20);
        assert_eq!(retry_delay(&s, u32::MAX).as_secs(), 300);
    }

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
    fn ordered_candidates_respects_quality_policy_local_exit_and_exclusion() {
        let p = EffectivePolicy {
            subscriptions: None,
            countries: vec!["JP".into()],
            listen_addr: "127.0.0.1".into(),
            filter: None,
            strategy: "score".into(),
            watch_interval_secs: 30,
            watch_timeout_secs: 10,
            watch_fail_threshold: 2,
            watch_cooldown_secs: 60,
            verify_url: "https://example.com".into(),
            verify_timeout_secs: 10,
            probe_concurrency: 5,
            probe_batch_size: 20,
        };
        let mut nodes = vec![
            candidate("保活", None),
            candidate("慢", Some(20.)),
            candidate("快", Some(90.)),
            candidate("直连", Some(300.)),
            candidate("异地", Some(400.)),
            candidate("排除", Some(999.)),
        ];
        nodes[3].exit_ip = Some("5.6.7.8".into());
        nodes[4].cc = Some("US".into());
        let excluded: HashSet<String> = std::iter::once("排除".to_string()).collect();
        let got = ordered_candidates(&nodes, &p, &excluded, Some("5.6.7.8"));
        assert_eq!(
            got.iter().map(|n| n.id.as_str()).collect::<Vec<_>>(),
            ["快", "慢", "保活"]
        );
    }

    #[test]
    fn prioritize_homepage_alive_before_untested_and_dead() {
        let mut old_home = candidate("home-old", Some(20.));
        old_home.last_test_at = Some(chrono::Utc::now() - chrono::Duration::hours(2));
        let mut new_home = candidate("home-new", Some(30.));
        new_home.last_test_at = Some(chrono::Utc::now() - chrono::Duration::hours(1));
        let mut alive = candidate("alive", None);
        alive.last_test_at = Some(chrono::Utc::now() - chrono::Duration::hours(3));
        let mut dead = candidate("dead", None);
        dead.mark_dead();
        dead.last_test_at = Some(chrono::Utc::now() - chrono::Duration::hours(4));
        let mut untested = candidate("untested", None);
        untested.alive = false;
        untested.probed = false;
        untested.last_test_at = None;
        let ordered = prioritize(vec![dead, untested, alive, new_home, old_home]);
        assert_eq!(
            ordered.iter().map(|n| n.id.as_str()).collect::<Vec<_>>(),
            ["home-old", "home-new", "alive", "untested", "dead"]
        );
    }

    #[test]
    fn interleave_subs_is_fair_and_stable() {
        let mk = |sub: &str, id: &str| {
            let mut n = candidate(id, None);
            n.sub = sub.into();
            n.id = id.into();
            n
        };
        let ordered = interleave_subs(vec![
            mk("b", "b1"),
            mk("a", "a1"),
            mk("c", "c1"),
            mk("a", "a2"),
            mk("c", "c2"),
            mk("c", "c3"),
        ]);
        assert_eq!(
            ordered.iter().map(|n| n.id.as_str()).collect::<Vec<_>>(),
            ["a1", "b1", "c1", "a2", "c2", "c3"]
        );
    }

    #[test]
    fn acceptance_pass_respects_strict_verify_flag() {
        assert!(acceptance_passed(Health::Ok, false));
        assert!(acceptance_passed(Health::Ok, true));
        assert!(acceptance_passed(Health::TargetRefused, false));
        assert!(!acceptance_passed(Health::TargetRefused, true));
        assert!(!acceptance_passed(Health::Degraded, false));
        assert!(!acceptance_passed(Health::InstanceDown, true));
        assert!(!acceptance_passed(
            Health::Dead(tester::DeadCause::ExitUnreachable),
            false
        ));
    }

    #[test]
    fn ordered_candidates_advances_past_cooled_down_nodes() {
        let p = EffectivePolicy {
            subscriptions: None,
            countries: vec![],
            listen_addr: "127.0.0.1".into(),
            filter: None,
            strategy: "score".into(),
            watch_interval_secs: 30,
            watch_timeout_secs: 10,
            watch_fail_threshold: 2,
            watch_cooldown_secs: 60,
            verify_url: "https://example.com".into(),
            verify_timeout_secs: 10,
            probe_concurrency: 5,
            probe_batch_size: 20,
        };
        let nodes: Vec<Node> = (1..=7)
            .map(|i| candidate(&format!("n{i}"), Some(100.0 - f64::from(i))))
            .collect();
        let cooled: HashSet<String> = (1..=5).map(|i| format!("n{i}")).collect();
        let next = ordered_candidates(&nodes, &p, &cooled, None);
        assert_eq!(
            next.iter().map(|n| n.id.as_str()).collect::<Vec<_>>(),
            ["n6", "n7"]
        );
    }
}
