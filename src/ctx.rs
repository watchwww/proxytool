use anyhow::{Result, anyhow};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, RwLock};

use crate::db::DbOp;
use crate::model::{AppState, Node, RunningProxy, Settings};
use crate::{config_gen, joblog, store, tester};

/// 端口互斥：同端口同时只能被一个任务操作（auto/run/stop/switch/看护切换），防并发互相拆台
/// 值记持有者：冲突时报出是谁在占，否则"正被其他任务操作"无法排障
/// std Mutex 足够（只做 `HashMap` 插删，不跨 await 持有）
#[derive(Debug, Default)]
pub struct PortLocks {
    set: std::sync::Mutex<HashMap<u16, String>>,
}

/// 持有即加锁，Drop 即释放（同步 Drop，不碰 async）
pub struct PortGuard<'a> {
    ports: Vec<u16>,
    set: &'a std::sync::Mutex<HashMap<u16, String>>,
}

impl PortLocks {
    #[allow(
        clippy::significant_drop_tightening,
        reason = "MutexGuard 需持有到 PortGuard 构建完成"
    )]
    pub fn acquire(&self, ports: &[u16], owner: &str) -> Result<PortGuard<'_>> {
        // 探针端口与业务端口同属一个 sing-box 实例，必须一起锁：否则别的任务能抢走探针通道
        let ports: Vec<u16> = ports
            .iter()
            .flat_map(|p| [*p, config_gen::probe_port(*p)])
            .collect();
        let mut s = self.set.lock().map_err(|_| anyhow!("端口锁中毒"))?;
        if let Some((p, who)) = ports.iter().find_map(|p| s.get_key_value(p)) {
            return Err(anyhow!("端口 {p} 正被任务「{who}」操作，稍后重试"));
        }
        for p in &ports {
            s.insert(*p, owner.to_string());
        }
        Ok(PortGuard {
            ports,
            set: &self.set,
        })
    }
}

impl Drop for PortGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut s) = self.set.lock() {
            for p in &self.ports {
                s.remove(p);
            }
        }
    }
}

/// 本机公网 IP 缓存有效期：太短会频繁直连查询，太长会在换网后让判据过期
const LOCAL_IP_TTL: Duration = Duration::from_secs(600);

/// server 运行时上下文：内存态为真源，持久化经单写者线程串行落盘
pub struct Ctx {
    pub state: Arc<RwLock<AppState>>,
    pub db: crate::db::DbHandle,
    pub jobs: Arc<Mutex<HashMap<u64, JobInfo>>>,
    pub job_seq: AtomicU64,
    pub watches: Arc<Mutex<HashMap<u16, tokio::task::JoinHandle<()>>>>,
    pub refresh: Mutex<Option<Instant>>,
    pub port_locks: PortLocks,
    /// 本机公网 IP 基线缓存（直连获取）：用于识别"出口 == 本机"的假节点
    pub local_ip: Mutex<Option<(String, Instant)>>,
    /// 写串行化：内存换入与 DB 落盘同序，读快照走 `RwLock` 读锁全程不阻塞
    pub(crate) write_mu: Mutex<()>,
}

pub struct JobInfo {
    pub log: PathBuf,
    pub kind: String,
    pub running: bool,
    pub ok: Option<bool>,
    pub error: Option<String>,
    pub handle: Option<tokio::task::JoinHandle<()>>,
}

impl Ctx {
    pub async fn snapshot(&self) -> AppState {
        self.state.read().await.clone()
    }

    /// 只读配置：避免为取一个 Settings 而全量 clone AppState（5k 节点约 1MB）
    pub async fn settings(&self) -> Settings {
        self.state.read().await.settings.clone()
    }

    /// 本机公网 IP 基线（直连对照），带 TTL 缓存
    /// 取不到时返回 None：调用方必须降级为"不做本机比对"，绝不能因缺基线就判节点死
    pub async fn local_public_ip(&self) -> Option<String> {
        // 读锁不跨 await：先取快照，再决定是否刷新
        let cached = self.local_ip.lock().await.clone();
        if let Some((ip, at)) = cached
            && at.elapsed() < LOCAL_IP_TTL
        {
            return Some(ip);
        }
        let api = self.settings().await.ip_api_url;
        let fresh = crate::ipinfo::fetch_my_ip(&api, crate::tester::IPINFO_TIMEOUT_SECS)
            .await
            .ok()
            .map(|(ip, _)| ip);
        let mut slot = self.local_ip.lock().await;
        match fresh {
            Some(ip) => {
                *slot = Some((ip.clone(), Instant::now()));
                Some(ip)
            }
            // 刷新失败沿用旧值：宁可判据过期，也别因一次查询抖动就失去基线
            None => slot.as_ref().map(|(ip, _)| ip.clone()),
        }
    }

    /// 经探针通道判定端口当前实例的健康——所有"这节点还能不能用"的路径**只走这一处**。
    /// 探针端口、`ip_api_url`、本机 IP 基线都在内部取齐：调用方各自组装参数迟早会漏一项，
    /// 造出"看护说在线、切换说已死"的自相残杀
    pub async fn health_of(&self, port: u16, target: &str, timeout: u64) -> tester::Health {
        let serving = self
            .state
            .read()
            .await
            .running
            .iter()
            .find(|r| r.port == port)
            .cloned();
        let settings = self.settings().await;
        let local_ip = self.local_public_ip().await;
        let outcome = tester::health_via_proxy(
            config_gen::probe_port(port),
            target,
            &settings.ip_api_url,
            local_ip.as_deref(),
            timeout,
        )
        .await;
        if let (Some(row), Some(stats)) = (serving, outcome.stats)
            && let Err(e) = self.record_health_stats(&row, stats).await
        {
            crate::say!("端口 {port} 探测结果写入失败：{e:#}");
        }
        outcome.health
    }

    /// 只更新发起探测时的实例。切换期间返回的旧数据不能覆盖新节点。
    async fn record_health_stats(
        &self,
        row: &RunningProxy,
        stats: tester::HealthStats,
    ) -> Result<()> {
        let _w = self.write_mu.lock().await;
        let mut node = {
            let st = self.state.read().await;
            if !st
                .running
                .iter()
                .any(|r| r.port == row.port && r.pid == row.pid && r.node_id == row.node_id)
            {
                return Ok(());
            }
            let Some(n) = st.nodes.iter().find(|n| n.id == row.node_id) else {
                return Ok(());
            };
            n.clone()
        };
        node.alive = true;
        node.probed = true;
        node.delay_ms = stats.delay_ms;
        node.speed_kbps = stats.speed_kbps;
        node.exit_ip = Some(stats.exit_ip);
        node.cc = Some(stats.cc);
        node.last_test_at = Some(chrono::Utc::now());
        self.db.exec(DbOp::UpsertNodes(vec![node.clone()])).await?;
        if let Some(slot) = self
            .state
            .write()
            .await
            .nodes
            .iter_mut()
            .find(|n| n.id == node.id)
        {
            *slot = node;
        }
        Ok(())
    }

    /// 占住端口（ guard 存活期间有效；同一任务内不可重入，auto 调 stop 走 `stop_inner` 直调）
    pub fn acquire_ports(&self, ports: &[u16], owner: &str) -> Result<PortGuard<'_>> {
        self.port_locks.acquire(ports, owner)
    }

    /// 全量替换式变更：内存算好新状态 -> DB 落盘 -> 短暂写锁换入
    /// 状态读锁只在首尾瞬间持有，DB 等待期间读快照不阻塞；`write_mu` 保证内存与 DB 同序
    /// 代价是每次变更全量 clone AppState（5k 节点约 1MB、亚毫秒级，可读性优先；
    /// 节点上万后再考虑 Arc 结构共享）
    pub async fn replace_all(&self, f: impl FnOnce(&mut AppState)) -> Result<()> {
        let _w = self.write_mu.lock().await;
        let mut next = self.state.read().await.clone();
        f(&mut next);
        self.db
            .exec(DbOp::ReplaceAll(Box::new(next.clone())))
            .await?;
        *self.state.write().await = next;
        Ok(())
    }

    pub async fn upsert_nodes(&self, nodes: &[Node]) -> Result<()> {
        let _w = self.write_mu.lock().await;
        let mut next = self.state.read().await.clone();
        // 探测与订阅刷新可并行，旧快照不能重新插入刚淘汰的节点。
        let updates: HashMap<_, _> = nodes.iter().map(|n| (&n.id, n)).collect();
        let mut changed = Vec::new();
        for slot in &mut next.nodes {
            if let Some(n) = updates.get(&slot.id) {
                slot.clone_from(n);
                changed.push(slot.clone());
            }
        }
        self.db.exec(DbOp::UpsertNodes(changed)).await?;
        *self.state.write().await = next;
        Ok(())
    }

    pub async fn mark_dead(&self, id: &str) -> Result<()> {
        let _w = self.write_mu.lock().await;
        let mut next = self.state.read().await.clone();
        if let Some(n) = next.nodes.iter_mut().find(|x| x.id == id) {
            n.mark_dead();
        }
        self.db.exec(DbOp::MarkDead(id.to_string())).await?;
        *self.state.write().await = next;
        Ok(())
    }

    pub async fn put_running(&self, entries: Vec<RunningProxy>) -> Result<()> {
        let _w = self.write_mu.lock().await;
        let mut next = self.state.read().await.clone();
        let ports: HashSet<u16> = entries.iter().map(|e| e.port).collect();
        if entries
            .iter()
            .any(|r| !next.nodes.iter().any(|n| n.id == r.node_id))
        {
            return Err(anyhow!("待启动节点已被订阅刷新移除"));
        }
        next.running.retain(|r| !ports.contains(&r.port));
        next.running.extend(entries.iter().cloned());
        // 单条 DbOp 原子落盘：失败则内存整体不换入，不残留半批
        self.db.exec(DbOp::SetRunnings(entries)).await?;
        *self.state.write().await = next;
        Ok(())
    }

    pub async fn remove_running(&self, ports: &[u16]) -> Result<()> {
        let _w = self.write_mu.lock().await;
        let mut next = self.state.read().await.clone();
        next.running.retain(|r| !ports.contains(&r.port));
        self.db.exec(DbOp::RemoveRunnings(ports.to_vec())).await?;
        *self.state.write().await = next;
        Ok(())
    }

    pub async fn set_running_node(&self, port: u16, id: &str) -> Result<()> {
        let _w = self.write_mu.lock().await;
        let mut next = self.state.read().await.clone();
        if let Some(r) = next.running.iter_mut().find(|r| r.port == port) {
            r.node_id = id.to_string();
        }
        self.db
            .exec(DbOp::SetRunningNode(port, id.to_string()))
            .await?;
        *self.state.write().await = next;
        Ok(())
    }

    pub async fn set_meta(&self, key: &str, value: Option<String>) -> Result<()> {
        let _w = self.write_mu.lock().await;
        let mut next = self.state.read().await.clone();
        match &value {
            Some(v) => {
                next.meta.insert(key.to_string(), v.clone());
            }
            None => {
                next.meta.remove(key);
            }
        }
        self.db.exec(DbOp::SetMeta(key.to_string(), value)).await?;
        *self.state.write().await = next;
        Ok(())
    }
}

/// 端口操作有独立的互斥锁和日志，允许与耗时的批量任务并行。
fn port_job(kind: &str) -> bool {
    matches!(kind, "run" | "stop")
}

pub async fn spawn_job<F>(ctx: std::sync::Arc<Ctx>, kind: &str, fut: F) -> Result<(u64, PathBuf)>
where
    F: std::future::Future<Output = Result<()>> + Send + 'static,
{
    let id = ctx.job_seq.fetch_add(1, Ordering::Relaxed) + 1;
    let log = if port_job(kind) {
        store::job_log_path().with_file_name(format!("{kind}-{id}.log"))
    } else {
        store::job_log_path()
    };
    {
        let mut jobs = ctx.jobs.lock().await;
        if !port_job(kind)
            && let Some((id, job)) = jobs.iter().find(|(_, j)| j.running && !port_job(&j.kind))
        {
            return Err(anyhow!(
                "已有批量任务 {}#{id} 正在运行，请稍后重试",
                job.kind
            ));
        }
        jobs.insert(
            id,
            JobInfo {
                log: log.clone(),
                kind: kind.to_string(),
                running: true,
                ok: None,
                error: None,
                handle: None,
            },
        );
    }
    let jctx = ctx.clone();
    let klog = log.clone();
    let handle = tokio::spawn(async move {
        let r = joblog::scope(klog.clone(), fut).await;
        let mut jobs = jctx.jobs.lock().await;
        if let Some(j) = jobs.get_mut(&id) {
            j.running = false;
            match r {
                Ok(()) => j.ok = Some(true),
                Err(e) => {
                    j.ok = Some(false);
                    j.error = Some(format!("{e:#}"));
                }
            }
        }
        drop(jobs);
    });
    if let Some(j) = ctx.jobs.lock().await.get_mut(&id) {
        j.handle = Some(handle);
    }
    Ok((id, log))
}

#[cfg(test)]
mod port_lock_tests {
    use super::*;

    #[test]
    fn test_port_lock_exclusive() {
        let l = PortLocks::default();
        let _g = l.acquire(&[10808], "auto").unwrap();
        let e = l
            .acquire(&[10808], "stop")
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(e.contains("auto"), "冲突应报出持有者: {e}");
        assert!(l.acquire(&[10809, 10808], "stop").is_err());
        // 不相交端口不受影响（guard 立即释放）
        assert!(l.acquire(&[10809], "stop").is_ok());
    }

    #[test]
    fn test_port_lock_released_on_drop() {
        let l = PortLocks::default();
        {
            let _g = l.acquire(&[10808], "auto").unwrap();
        }
        assert!(l.acquire(&[10808], "stop").is_ok());
    }
}
