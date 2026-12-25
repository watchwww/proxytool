use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::ctx::Ctx;
use crate::model::{Settings, WatchConfig};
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

/// 仅在候选通过临时端口验证后才锁定业务端口，探测期间允许主动停止。
async fn activate(
    ctx: &Ctx,
    port: u16,
    cfg: &WatchConfig,
    id: &str,
    timeout: u64,
) -> anyhow::Result<bool> {
    let st = ctx.snapshot().await;
    let Some(node) = st.nodes.iter().find(|n| n.id == id) else {
        return Ok(false);
    };
    let group = select::expand_pid_group(&st.running, &[port]);
    if group.is_empty() {
        let _guard = ctx.acquire_ports(&[port], "恢复代理")?;
        proxy::launch_fresh(ctx, node, port, &cfg.verify_url, timeout).await
    } else {
        let _guard = ctx.acquire_ports(&group, "看护切换")?;
        proxy::replace_live(ctx, port, id, &cfg.verify_url, timeout).await
    }
}

pub async fn recover(
    ctx: &Ctx,
    port: u16,
    cfg: &WatchConfig,
    round: usize,
) -> anyhow::Result<bool> {
    let settings = ctx.settings().await;
    let filter = cfg.filter.as_deref().map(regex::Regex::new).transpose()?;
    for pass in 0..2 {
        if pass == 1 && (!settings.update_on_exhausted || !refresh(ctx, &settings, cfg).await) {
            break;
        }
        let mut st = ctx.snapshot().await;
        let current = st.running.iter().find(|r| r.port == port);
        st.nodes.retain(|n| {
            current.is_none_or(|r| r.node_id != n.id)
                && filter.as_ref().is_none_or(|re| select::node_matches(n, re))
        });
        if st.nodes.is_empty() {
            continue;
        }
        select::sort_candidates_by_score(&mut st.nodes);
        let size = settings.probe_batch_size.max(1).min(st.nodes.len());
        let offset = if pass == 0 {
            round.wrapping_mul(size) % st.nodes.len()
        } else {
            0
        };
        st.nodes.rotate_left(offset);
        st.nodes.truncate(size);
        let local = ctx.local_public_ip().await;
        let timeout = settings.probe_timeout.max(1);
        for batch in st.nodes.chunks(settings.probe_concurrency.max(1)) {
            // 按完成顺序接收，首个合格出口立即上线，其余临时进程自行收尾。
            let (tx, mut rx) = tokio::sync::mpsc::channel(batch.len());
            for node in batch {
                let tx = tx.clone();
                let node = node.clone();
                let url = cfg.verify_url.clone();
                let api = settings.ip_api_url.clone();
                tokio::spawn(async move {
                    let result = tester::probe_single_node(&node, &url, &api, timeout).await;
                    if let Some(ip) = result.ip {
                        let _ = tx.send((node.id, ip)).await;
                    }
                });
            }
            drop(tx);
            while let Some((id, ip)) = rx.recv().await {
                if local
                    .as_deref()
                    .is_some_and(|addr| tester::ip_eq(&ip, addr))
                {
                    continue;
                }
                if activate(ctx, port, cfg, &id, timeout).await? {
                    return Ok(true);
                }
            }
        }
        // 本机也无法访问出口探针时，不能断言订阅过期。
        if crate::ipinfo::fetch_my_ip(&settings.ip_api_url, timeout)
            .await
            .is_err()
        {
            say!("直连出口探针不可用，保留节点状态，等待网络恢复");
            break;
        }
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
