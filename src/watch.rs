use anyhow::Result;
use std::sync::Arc;

use crate::ctx::Ctx;
use crate::model::{WatchConfig, WatchStatus, watch_key, watch_status_key};
use crate::proxy::{relaunch_from_running, stop_running_processes};
use crate::recovery;
use crate::run;
use crate::say;
use crate::tester::Health;

/// 手动切换单次最多尝试的候选节点数
pub const SWITCH_MAX_TRIES: usize = 5;

/// 启动/确保某端口的看护任务，并写 meta 便于 serve 重启恢复
pub async fn start_watch(ctx: &Arc<Ctx>, port: u16, cfg: WatchConfig) -> Result<()> {
    register(ctx, port, cfg, None).await
}

type Ready = tokio::sync::oneshot::Sender<()>;

async fn register(ctx: &Arc<Ctx>, port: u16, cfg: WatchConfig, ready: Option<Ready>) -> Result<()> {
    let mut watches = ctx.watches.lock().await;
    if watches.get(&port).is_some_and(|h| !h.is_finished()) {
        if ready.is_some() {
            anyhow::bail!("端口 {port} 已由看护接管");
        }
        return Ok(());
    }
    ctx.set_meta(&watch_key(port), Some(serde_json::to_string(&cfg)?))
        .await?;
    watches.insert(port, tokio::spawn(supervise(ctx.clone(), port, cfg, ready)));
    Ok(())
}

/// 停止某端口的看护任务并清 meta（配置与状态双 key）
pub async fn stop_watch(ctx: &Ctx, port: u16) -> Result<()> {
    let mut watches = ctx.watches.lock().await;
    if let Some(h) = watches.remove(&port) {
        h.abort();
        let _ = h.await;
    }
    ctx.set_meta(&watch_key(port), None).await?;
    ctx.set_meta(&watch_status_key(port), None).await
}

/// 进程退出会被加载器清除运行行，恢复依据是用户保留的看护配置。
pub async fn adopt_running(ctx: &Arc<Ctx>) {
    let st = ctx.snapshot().await;
    for (key, json) in &st.meta {
        let Some(port) = key
            .strip_prefix("watch:")
            .and_then(|s| s.parse::<u16>().ok())
        else {
            continue;
        };
        match serde_json::from_str::<WatchConfig>(json) {
            Ok(cfg) => {
                if let Err(e) = start_watch(ctx, port, cfg).await {
                    say!("端口 {port} 看护恢复失败：{e}");
                }
            }
            Err(e) => say!("端口 {port} 看护配置无效：{e}"),
        }
    }
}

/// 看护状态回写独立 key（status 展示用；失败不影响看护主流程）
async fn push_watch_status(ctx: &Ctx, port: u16, ok: bool, fails: usize) {
    let s = WatchStatus {
        last_ok: Some(ok),
        last_check: Some(chrono::Utc::now()),
        fail_count: fails,
    };
    let json = serde_json::to_string(&s).unwrap_or_default();
    if let Err(e) = ctx.set_meta(&watch_status_key(port), Some(json)).await {
        say!("看护：状态写回失败 port={port}: {e:#}");
    }
}

/// 快速启动失败后由看护接管，调用方等待实际就绪。主动停止会关闭通知通道。
pub async fn recover_start(ctx: &Arc<Ctx>, port: u16, cfg: WatchConfig) -> Result<()> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    register(ctx, port, cfg, Some(tx)).await?;
    rx.await
        .map_err(|_| anyhow::anyhow!("端口 {port} 恢复已停止"))
}

async fn supervise(ctx: Arc<Ctx>, port: u16, cfg: WatchConfig, mut ready: Option<Ready>) {
    let mut failures = 0u32;
    let mut misses = 0usize;
    let mut last_switch: Option<std::time::Instant> = None;
    loop {
        let settings = ctx.settings().await;
        if failures > 0 {
            tokio::time::sleep(recovery::retry_delay(&settings, failures - 1)).await;
        } else if ready.is_none() {
            tokio::time::sleep(std::time::Duration::from_secs(
                settings.watch_interval_secs.max(5),
            ))
            .await;
        }
        let running = ctx
            .state
            .read()
            .await
            .running
            .iter()
            .find(|r| r.port == port)
            .cloned();
        if let Some(row) = &running {
            let health = if run::is_pid_alive(row.pid) {
                ctx.health_of(port, &cfg.verify_url, settings.watch_timeout_secs.max(5))
                    .await
            } else {
                Health::InstanceDown
            };
            if !ctx
                .state
                .read()
                .await
                .running
                .iter()
                .any(|r| r.port == port && r.pid == row.pid && r.node_id == row.node_id)
            {
                misses = 0;
                failures = 0;
                continue;
            }
            match health {
                Health::Ok | Health::TargetRefused => {
                    if let Some(tx) = ready.take() {
                        let _ = tx.send(());
                    }
                    failures = 0;
                    misses = 0;
                    push_watch_status(&ctx, port, true, 0).await;
                    continue;
                }
                Health::Uncertain(cause) => {
                    say!("看护：判据失效（{}），本轮不做判定", cause.describe());
                    continue;
                }
                Health::InstanceDown => {
                    // 进程退出不受切换冷却限制，先用原节点恢复整组。
                    if (failures == 0 || !run::is_pid_alive(row.pid))
                        && restart_instance(&ctx, port).await.is_ok()
                    {
                        continue;
                    }
                }
                Health::Dead(_) | Health::Degraded => {
                    misses += 1;
                    let reason = if let Health::Dead(cause) = health {
                        cause.describe()
                    } else {
                        "出口可用，目标质量不足"
                    };
                    say!("看护：{reason}，连续失败 {misses} 次");
                    push_watch_status(&ctx, port, false, misses).await;
                    if misses < settings.watch_fail_threshold.max(1)
                        || last_switch
                            .is_some_and(|t| t.elapsed().as_secs() < settings.watch_cooldown_secs)
                    {
                        continue;
                    }
                    if matches!(health, Health::Dead(_)) {
                        let _ = ctx.mark_dead(&row.node_id).await;
                    }
                }
            }
        } else if !settings.auto_recover {
            return;
        }
        match recovery::recover(&ctx, port, &cfg, running.as_ref()).await {
            Ok(true) => {
                failures = 0;
                misses = 0;
                last_switch = Some(std::time::Instant::now());
                let st = ctx.state.read().await;
                let ok = st
                    .running
                    .iter()
                    .find(|r| r.port == port)
                    .and_then(|r| st.nodes.iter().find(|n| n.id == r.node_id))
                    .is_some_and(crate::model::Node::is_homepage_ok);
                drop(st);
                push_watch_status(&ctx, port, ok, usize::from(!ok)).await;
                if let Some(tx) = ready.take() {
                    let _ = tx.send(());
                }
            }
            Ok(false) => {
                // 本轮已探测并推进到下一批节点，保持短间隔继续扫描；只有实际错误才指数退避。
                failures = failures.max(1);
                push_watch_status(&ctx, port, false, misses).await;
            }
            Err(e) => {
                say!("端口 {port} 恢复失败：{e:#}");
                failures = failures.saturating_add(1);
                push_watch_status(&ctx, port, false, misses).await;
            }
        }
    }
}

async fn restart_instance(ctx: &Ctx, port: u16) -> Result<()> {
    let st = ctx.snapshot().await;
    let group = crate::select::expand_pid_group(&st.running, &[port]);
    let _guard = ctx.acquire_ports(&group, "看护重启")?;
    if st
        .running
        .iter()
        .any(|r| r.port == port && run::is_pid_alive(r.pid))
    {
        stop_running_processes(&st, &group).await;
    }
    relaunch_from_running(ctx, &group).await
}
