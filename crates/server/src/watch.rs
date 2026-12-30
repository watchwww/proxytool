use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use proxytool_core::config_gen::probe_port;
use proxytool_core::model::WatchStatus;
use proxytool_core::select::{PolicyVerdict, cc_allowed, evaluate_node_policy};

use crate::ctx::{Ctx, WatchEntry};
use crate::launch::{self, RowProbe};
use crate::reconcile::{self, UnknownPolicy};
use crate::say;
use crate::tester::{self, Health};

/// 按 proxy_id 启动看护；同一 Proxy 已有看护时不重复启动。
pub async fn start_watch(ctx: &Arc<Ctx>, proxy_id: &str) {
    let mut watches = ctx.watches.lock().await;
    if let Some(entry) = watches.get(proxy_id)
        && !entry.stop.is_closed()
    {
        return;
    }
    if watches.contains_key(proxy_id) {
        watches.remove(proxy_id);
    }
    let id = ctx.watch_seq.fetch_add(1, Ordering::Relaxed) + 1;
    let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
    let wake = Arc::new(tokio::sync::Notify::new());
    let recheck = Arc::new(std::sync::atomic::AtomicBool::new(false));
    watches.insert(
        proxy_id.to_string(),
        WatchEntry {
            id,
            stop: stop_tx,
            wake: wake.clone(),
            recheck: recheck.clone(),
        },
    );
    drop(watches);

    let c = ctx.clone();
    let pid = proxy_id.to_string();
    tokio::spawn(async move {
        supervise(c.clone(), pid.clone(), id, &mut stop_rx, &wake, &recheck).await;
        let mut ws = c.watches.lock().await;
        if ws.get(&pid).is_some_and(|e| e.id == id) {
            ws.remove(&pid);
        }
    });
}

/// 唤醒指定 Proxy 正在休眠的看护循环，使新看护间隔/配置立即生效。
pub async fn wake_watch(ctx: &Ctx, proxy_id: &str) {
    if let Some(entry) = ctx.watches.lock().await.get(proxy_id) {
        entry.wake.notify_one();
    }
}

/// 立即请求看护循环执行一次验收重测（用于测量失效后的 `Unknown` 现役节点）。
pub async fn request_recheck(ctx: &Ctx, proxy_id: &str) {
    if let Some(entry) = ctx.watches.lock().await.get(proxy_id) {
        entry.recheck.store(true, Ordering::SeqCst);
        entry.wake.notify_one();
    }
}

/// 停止某 Proxy 的看护并清除内存看护状态；不写数据库。
pub async fn stop_watch(ctx: &Ctx, proxy_id: &str) {
    let entry = ctx.watches.lock().await.remove(proxy_id);
    if let Some(e) = entry {
        let _ = e.stop.send(true);
    }
    ctx.clear_watch_status(proxy_id).await;
}

async fn is_current_watch(ctx: &Ctx, proxy_id: &str, watch_id: u64) -> bool {
    ctx.watches
        .lock()
        .await
        .get(proxy_id)
        .is_some_and(|e| e.id == watch_id)
}

async fn sleep_or_event(
    rx: &mut tokio::sync::watch::Receiver<bool>,
    wake: &tokio::sync::Notify,
    dur: Duration,
) -> Option<bool> {
    if *rx.borrow() {
        return None;
    }
    tokio::select! {
        _ = tokio::time::sleep(dur) => (!*rx.borrow()).then_some(false),
        _ = wake.notified() => (!*rx.borrow()).then_some(true),
        _ = rx.changed() => None,
    }
}

async fn push_watch_status(ctx: &Ctx, proxy_id: &str, ok: bool, fail_count: usize) {
    ctx.set_watch_status(
        proxy_id,
        WatchStatus {
            last_ok: Some(ok),
            last_check: Some(chrono::Utc::now()),
            fail_count,
        },
    )
    .await;
}

struct WatchLoopState {
    failures: u32,
    misses: usize,
    last_recover: Option<Instant>,
}

async fn handle_unhealthy(
    ctx: &Arc<Ctx>,
    proxy_id: &str,
    settings: &proxytool_core::model::Settings,
    effective: &proxytool_core::model::EffectivePolicy,
    reason: &str,
    state: &mut WatchLoopState,
) {
    state.misses += 1;
    say!(
        "看护：Proxy {proxy_id} {reason}，连续失败 {} 次",
        state.misses
    );
    push_watch_status(ctx, proxy_id, false, state.misses).await;
    let cooldown = state
        .last_recover
        .is_some_and(|t| t.elapsed().as_secs() < effective.watch_cooldown_secs);
    if state.misses < effective.watch_fail_threshold.max(1) || cooldown || !settings.auto_recover {
        return;
    }
    match crate::recovery::recover(ctx, proxy_id).await {
        Ok(true) => {
            state.failures = 0;
            state.misses = 0;
            state.last_recover = Some(Instant::now());
            push_watch_status(ctx, proxy_id, true, 0).await;
        }
        Ok(false) => {
            state.failures = state.failures.max(1);
            push_watch_status(ctx, proxy_id, false, state.misses).await;
        }
        Err(e) => {
            say!("看护：Proxy {proxy_id} 恢复失败：{e:#}");
            state.failures = state.failures.saturating_add(1);
            push_watch_status(ctx, proxy_id, false, state.misses).await;
        }
    }
}

/// 看护主循环：健康检查只做 Proxy 验收，不写共享节点健康；失败达阈值后触发恢复。
async fn supervise(
    ctx: Arc<Ctx>,
    proxy_id: String,
    watch_id: u64,
    stop: &mut tokio::sync::watch::Receiver<bool>,
    wake: &tokio::sync::Notify,
    recheck: &std::sync::atomic::AtomicBool,
) {
    let mut state = WatchLoopState {
        failures: 0,
        misses: 0,
        last_recover: None,
    };

    loop {
        let settings = ctx.settings().await;
        let Some(target) = reconcile::load_target(&ctx, &proxy_id).await else {
            return;
        };
        if !target.enabled() {
            return;
        }
        let effective = target.policy().resolve(&settings);
        let delay = if state.failures > 0 {
            crate::recovery::retry_delay(&settings, state.failures - 1)
        } else {
            Duration::from_secs(effective.watch_interval_secs.max(1))
        };
        let Some(woken) = sleep_or_event(stop, wake, delay).await else {
            return;
        };
        if !is_current_watch(&ctx, &proxy_id, watch_id).await {
            return;
        }
        // 普通 wake 只重算间隔；若明确请求 recheck（如测量失效）则立即执行验收。
        if woken && !recheck.swap(false, Ordering::SeqCst) {
            continue;
        }
        if ctx.is_shutting_down() {
            return;
        }
        let settings = ctx.settings().await;
        let Some(target) = reconcile::load_target(&ctx, &proxy_id).await else {
            return;
        };
        if !target.enabled() {
            return;
        }
        let effective = target.policy().resolve(&settings);

        let running = ctx.running_of(&proxy_id).await;
        let Some(row) = running.as_ref() else {
            if !settings.auto_recover {
                return;
            }
            let slot = ctx.slot(&proxy_id).await;
            let generation = slot.generation();
            match reconcile::reconcile_proxy(&ctx, &proxy_id, generation, false).await {
                Ok(()) => {
                    state.failures = 0;
                    state.misses = 0;
                    if ctx.running_of(&proxy_id).await.is_some() {
                        push_watch_status(&ctx, &proxy_id, true, 0).await;
                    }
                    continue;
                }
                Err(e) => {
                    say!("看护：Proxy {proxy_id} 启动失败：{e}");
                    state.failures = state.failures.saturating_add(1);
                    continue;
                }
            }
        };

        let health = match launch::inspect_row(row, &ctx.deployment) {
            RowProbe::Dead => {
                say!("看护：Proxy {proxy_id} 进程已退出，优先用原节点重启");
                let slot = ctx.slot(&proxy_id).await;
                let generation = slot.generation();
                match reconcile::reconcile_proxy(&ctx, &proxy_id, generation, false).await {
                    Ok(()) => {
                        state.failures = 0;
                        state.misses = 0;
                    }
                    Err(reconcile::ReconcileError::NoCandidate(_)) => {
                        // 虽然没有存活节点，仍尝试一次 Server 测量发现新候选
                        if let Err(e) = crate::recovery::recover(&ctx, &proxy_id).await {
                            say!("看护：Proxy {proxy_id} 恢复失败：{e}");
                            state.failures = state.failures.saturating_add(1);
                        }
                    }
                    Err(e) => {
                        say!("看护：Proxy {proxy_id} 重启失败：{e}");
                        state.failures = state.failures.saturating_add(1);
                    }
                }
                continue;
            }
            RowProbe::Unconfirmed(obs) => {
                say!(
                    "看护：Proxy {proxy_id} 运行进程 pid={} 身份无法确认，等待人工处理",
                    obs.pid
                );
                state.failures = state.failures.saturating_add(1);
                push_watch_status(&ctx, &proxy_id, false, state.misses).await;
                continue;
            }
            RowProbe::Confirmed(_) => {
                // 三态评估：明确违规（或节点丢失）优先于未知并立即对账；
                // `Unknown` 不提前停机，但必须在下方验收中验证出口国家（verify_url 2xx 不能替代）。
                let verdict = {
                    let st = ctx.state.read().await;
                    st.nodes
                        .iter()
                        .find(|n| n.id == row.node_id)
                        .map(|n| evaluate_node_policy(n, &effective))
                };
                if verdict.is_none() || verdict == Some(PolicyVerdict::Denied) {
                    say!(
                        "看护：Proxy {proxy_id} 当前节点 {} {}，立即触发对账",
                        row.node_id,
                        if verdict.is_none() {
                            "已失去授权订阅来源"
                        } else {
                            "违反有效策略"
                        }
                    );
                    let slot = ctx.slot(&proxy_id).await;
                    let generation = slot.generation();
                    match reconcile::reconcile_proxy_with_policy(
                        &ctx,
                        &proxy_id,
                        generation,
                        false,
                        UnknownPolicy::DenyUnverified,
                    )
                    .await
                    {
                        Ok(()) => {
                            state.failures = 0;
                            state.misses = 0;
                        }
                        Err(e) => {
                            say!("看护：Proxy {proxy_id} 策略对账失败：{e}");
                            state.failures = state.failures.saturating_add(1);
                            push_watch_status(&ctx, &proxy_id, false, state.misses).await;
                        }
                    }
                    continue;
                }
                let Ok(probe) = probe_port(row.port) else {
                    say!(
                        "看护：Proxy {proxy_id} 业务端口 {} 无法派生探测端口",
                        row.port
                    );
                    state.failures = state.failures.saturating_add(1);
                    continue;
                };
                let local = ctx.local_public_ip_for(&settings.ip_api_url).await;
                let outcome = tester::accept_proxy(
                    probe,
                    &effective.verify_url,
                    &settings.ip_api_url,
                    local.as_deref(),
                    effective.watch_timeout_secs.max(1),
                )
                .await;
                if !effective.countries.is_empty() {
                    match &outcome.stats {
                        Some(stats) if cc_allowed(Some(&stats.cc), &effective.countries) => {}
                        Some(_) => {
                            say!("看护：Proxy {proxy_id} 重测确认出口国家违规，立即对账停止或替换");
                            let slot = ctx.slot(&proxy_id).await;
                            let generation = slot.generation();
                            if let Err(e) = reconcile::reconcile_proxy_with_policy(
                                &ctx,
                                &proxy_id,
                                generation,
                                false,
                                UnknownPolicy::DenyUnverified,
                            )
                            .await
                            {
                                say!("看护：Proxy {proxy_id} 违规对账失败：{e}");
                                state.failures = state.failures.saturating_add(1);
                                push_watch_status(&ctx, &proxy_id, false, state.misses).await;
                            }
                            continue;
                        }
                        None => {
                            // verify_url 验收成功不得替代国家约束验证；连续达到阈值仍无法验证时先尝试恢复，
                            // 若未恢复成功则停止现役 Proxy，禁止无限期绕过国家约束。
                            handle_unhealthy(
                                &ctx,
                                &proxy_id,
                                &settings,
                                &effective,
                                "无法验证出口国家是否符合策略",
                                &mut state,
                            )
                            .await;
                            if state.misses >= effective.watch_fail_threshold.max(1) {
                                say!(
                                    "看护：Proxy {proxy_id} 连续 {} 次无法验证出口国家且未恢复，停止现役进程",
                                    state.misses
                                );
                                let slot = ctx.slot(&proxy_id).await;
                                let generation = slot.generation();
                                if let Err(e) = reconcile::reconcile_proxy_with_policy(
                                    &ctx,
                                    &proxy_id,
                                    generation,
                                    false,
                                    UnknownPolicy::DenyUnverified,
                                )
                                .await
                                {
                                    say!("看护：Proxy {proxy_id} 国家未验证停机对账失败：{e}");
                                    state.failures = state.failures.saturating_add(1);
                                    push_watch_status(&ctx, &proxy_id, false, state.misses).await;
                                }
                            }
                            continue;
                        }
                    }
                }
                outcome.health
            }
        };

        // 健康检查期间状态可能被用户更新或停止，确认代次/看护仍有效再继续
        if !is_current_watch(&ctx, &proxy_id, watch_id).await || ctx.is_shutting_down() {
            return;
        }
        let strict_verify = target.policy().verify_url.is_some();
        if crate::recovery::acceptance_passed(health, strict_verify) {
            state.failures = 0;
            state.misses = 0;
            push_watch_status(&ctx, &proxy_id, true, 0).await;
            continue;
        }
        match health {
            Health::Ok => unreachable!("acceptance_passed 对 Health::Ok 恒为 true"),
            Health::TargetRefused => {
                handle_unhealthy(
                    &ctx,
                    &proxy_id,
                    &settings,
                    &effective,
                    "验收目标拒绝该出口（403/429，不标死共享节点）",
                    &mut state,
                )
                .await;
            }
            Health::Uncertain(cause) => {
                say!(
                    "看护：Proxy {proxy_id} 判据失效（{}），本轮不做判定",
                    cause.describe()
                );
            }
            Health::InstanceDown => {
                say!("看护：Proxy {proxy_id} 探针通道不可用，尝试重建实例");
                let slot = ctx.slot(&proxy_id).await;
                let generation = slot.generation();
                if let Err(e) = reconcile::reconcile_proxy(&ctx, &proxy_id, generation, true).await
                {
                    say!("看护：Proxy {proxy_id} 重建失败：{e}");
                }
                state.failures = state.failures.saturating_add(1);
                push_watch_status(&ctx, &proxy_id, false, state.misses).await;
            }
            Health::Dead(cause) => {
                handle_unhealthy(
                    &ctx,
                    &proxy_id,
                    &settings,
                    &effective,
                    cause.describe(),
                    &mut state,
                )
                .await;
            }
            Health::Degraded => {
                handle_unhealthy(
                    &ctx,
                    &proxy_id,
                    &settings,
                    &effective,
                    "出口可用但目标质量不足",
                    &mut state,
                )
                .await;
            }
        }
    }
}
