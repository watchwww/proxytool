use anyhow::{Result, anyhow};
use rusqlite::Connection;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, Notify, RwLock, watch};

use proxytool_core::deployment::Paths;
use proxytool_core::model::{
    AppState, Node, ProxyPolicy, ProxyRecord, RunningProxy, Settings, SettingsPatch,
    SubscriptionRecord, WatchStatus,
};
use proxytool_core::policy::{
    SettingsDiff, apply_settings_patch, reset_settings_fields, validate_settings,
    validate_subscription_name, validate_subscription_url,
};
use proxytool_core::store::{self, InvalidateScope};

/// 本机公网 IP 缓存有效期：太短会频繁直连查询，太长会在换网后让判据过期
const LOCAL_IP_TTL: Duration = Duration::from_secs(600);

/// 状态变更后等待本次对账完成的上限；超时返回 Pending，对账在后台继续。
pub const RECONCILE_WAIT: Duration = Duration::from_secs(20);

/// 每个 proxy_id 的串行化与代次：状态变更与对账互斥，旧代次结果不得落盘。
#[derive(Debug, Default)]
pub struct ProxySlot {
    pub change: Mutex<()>,
    pub reconcile: Mutex<()>,
    pub generation: AtomicU64,
}

impl ProxySlot {
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::SeqCst)
    }
}

/// 临时 Proxy（仅存在于 Server 内存，不跨重启恢复）。
#[derive(Debug, Clone)]
pub struct EphemeralProxy {
    pub proxy_id: String,
    pub port: u16,
    pub policy: ProxyPolicy,
    pub node_id: Option<String>,
}

pub struct WatchEntry {
    pub id: u64,
    pub stop: watch::Sender<bool>,
    pub wake: Arc<Notify>,
    pub recheck: Arc<AtomicBool>,
}

pub struct JobInfo {
    pub log: PathBuf,
    pub kind: String,
    pub running: bool,
    pub ok: Option<bool>,
    pub error: Option<String>,
    pub handle: Option<tokio::task::JoinHandle<()>>,
}

/// 测量会话：在 `write_mu` 内原子绑定的配置快照与代次。
#[derive(Debug, Clone)]
pub struct MeasurementSession {
    pub epoch: u64,
    pub settings: Settings,
}

/// Server 运行时上下文：SQLite 为唯一配置与状态真源，所有写入经 write_mu 串行。
pub struct Ctx {
    pub paths: Paths,
    pub deployment: String,
    pub allowed_git_hosts: Vec<String>,
    pub state: Arc<RwLock<AppState>>,
    pub db: std::sync::Mutex<Connection>,
    pub write_mu: Mutex<()>,
    /// 期望状态校验与提交的全局串行锁（同 Server 内端口/命名唯一性需要原子判定）
    pub mutation_mu: Mutex<()>,
    pub jobs: Arc<std::sync::Mutex<HashMap<u64, JobInfo>>>,
    pub job_seq: AtomicU64,
    pub slots: Mutex<HashMap<String, Arc<ProxySlot>>>,
    pub ephemerals: Mutex<HashMap<String, EphemeralProxy>>,
    pub watches: Mutex<HashMap<String, WatchEntry>>,
    pub watch_seq: AtomicU64,
    pub watch_status: Mutex<HashMap<String, WatchStatus>>,
    pub shutting_down: AtomicBool,
    pub refresh: Mutex<Option<Instant>>,
    /// (ip_api_url, public_ip, fetched_at) 按查询地址绑定缓存
    pub local_ip: Mutex<Option<(String, String, Instant)>>,
    pub measure_seq: AtomicU64,
    pub min_valid_measure_epoch: AtomicU64,
    pub min_valid_ip_epoch: AtomicU64,
    pub measure_epochs: Mutex<HashMap<String, u64>>,
    pub sub_epoch_seq: AtomicU64,
    pub sub_epochs: Mutex<HashMap<String, u64>>,
    /// 内存级 Proxy 候选验收失败冷却表：(proxy_id, node_id) -> 冷却截止时刻（不落盘、不写共享 nodes）
    pub candidate_cooldowns: Mutex<HashMap<(String, String), Instant>>,
    orphan_done_tx: watch::Sender<bool>,
    orphan_done_rx: watch::Receiver<bool>,
}

fn allowed_git_hosts_from_env() -> Vec<String> {
    std::env::var("PROXYTOOL_ALLOWED_GIT_HOSTS")
        .ok()
        .map(|raw| {
            raw.split(',')
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

impl Ctx {
    /// 打开 SQLite 单一配置/状态库，加载 settings、订阅、期望状态与运行态。
    pub fn open(paths: Paths) -> Result<Arc<Self>> {
        Self::open_with_git_hosts(paths, allowed_git_hosts_from_env())
    }

    pub fn open_with_git_hosts(paths: Paths, allowed_git_hosts: Vec<String>) -> Result<Arc<Self>> {
        proxytool_core::deployment::ensure_private_dir(&paths.data_dir)?;
        proxytool_core::deployment::ensure_private_dir(&paths.logs_dir())?;
        proxytool_core::deployment::ensure_private_dir(&paths.singbox_dir())?;
        proxytool_core::deployment::tighten_private_tree(&paths.logs_dir())?;
        proxytool_core::deployment::tighten_private_tree(&paths.singbox_dir())?;
        proxytool_core::deployment::tighten_private_tree(&paths.data_dir.join("git-cache"))?;
        let conn = store::open_db_at(&paths.db_path())?;
        let state = store::load_state_from_conn(&conn)?;
        validate_settings(&state.settings)
            .map_err(|e| anyhow!("数据库 settings 校验失败，拒绝启动：{e:#}"))?;
        let deployment = paths.deployment.clone();
        let (orphan_done_tx, orphan_done_rx) = watch::channel(false);
        Ok(Arc::new(Self {
            paths,
            deployment,
            allowed_git_hosts,
            state: Arc::new(RwLock::new(state)),
            db: std::sync::Mutex::new(conn),
            write_mu: Mutex::new(()),
            mutation_mu: Mutex::new(()),
            jobs: Arc::new(std::sync::Mutex::new(HashMap::new())),
            job_seq: AtomicU64::new(0),
            slots: Mutex::new(HashMap::new()),
            ephemerals: Mutex::new(HashMap::new()),
            watches: Mutex::new(HashMap::new()),
            watch_seq: AtomicU64::new(0),
            watch_status: Mutex::new(HashMap::new()),
            shutting_down: AtomicBool::new(false),
            refresh: Mutex::new(None),
            local_ip: Mutex::new(None),
            measure_seq: AtomicU64::new(0),
            min_valid_measure_epoch: AtomicU64::new(0),
            min_valid_ip_epoch: AtomicU64::new(0),
            measure_epochs: Mutex::new(HashMap::new()),
            sub_epoch_seq: AtomicU64::new(0),
            sub_epochs: Mutex::new(HashMap::new()),
            candidate_cooldowns: Mutex::new(HashMap::new()),
            orphan_done_tx,
            orphan_done_rx,
        }))
    }

    pub fn mark_orphans_cleaned(&self) {
        let _ = self.orphan_done_tx.send(true);
    }

    /// 新 Proxy 绑定端口前等待启动期残留回收完成，避免与释放中的旧端口冲突。
    pub async fn wait_orphans_cleaned(&self) {
        let mut rx = self.orphan_done_rx.clone();
        while !*rx.borrow() {
            if self.is_shutting_down() || rx.changed().await.is_err() {
                return;
            }
        }
    }

    pub async fn slot(&self, proxy_id: &str) -> Arc<ProxySlot> {
        let mut slots = self.slots.lock().await;
        slots
            .entry(proxy_id.to_string())
            .or_insert_with(|| Arc::new(ProxySlot::default()))
            .clone()
    }

    pub async fn snapshot(&self) -> AppState {
        self.state.read().await.clone()
    }

    pub async fn settings(&self) -> Settings {
        self.state.read().await.settings.clone()
    }

    pub async fn has_subscriptions(&self) -> bool {
        !self.state.read().await.subs.is_empty()
    }

    fn with_db<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        let conn = self.db.lock().expect("db lock poisoned");
        f(&conn)
    }

    /// 在 `write_mu` 与单 SQLite 事务内提交新 Settings 并执行受影响口径的测量失效；
    /// 事务失败时内存 settings 与有效测量代次均不发生变更。
    async fn commit_settings_locked(
        &self,
        next: Settings,
        diff: SettingsDiff,
    ) -> Result<(Settings, SettingsDiff)> {
        self.with_db(|conn| {
            store::in_txn(conn, || {
                store::save_settings_conn(conn, &next)?;
                if diff.invalidate_measure {
                    store::invalidate_measurements_conn(conn, InvalidateScope::MeasureAndIp)?;
                } else if diff.invalidate_ip {
                    store::invalidate_measurements_conn(conn, InvalidateScope::IpOnly)?;
                }
                Ok(())
            })
        })?;
        if diff.invalidate_measure {
            let watermark = self.measure_seq.fetch_add(1, Ordering::SeqCst) + 1;
            self.min_valid_measure_epoch
                .store(watermark, Ordering::SeqCst);
            self.min_valid_ip_epoch.store(watermark, Ordering::SeqCst);
            self.measure_epochs.lock().await.clear();
            *self.local_ip.lock().await = None;
        } else if diff.invalidate_ip {
            let watermark = self.measure_seq.fetch_add(1, Ordering::SeqCst) + 1;
            self.min_valid_ip_epoch.store(watermark, Ordering::SeqCst);
            // 仅清 ip_api_url 缓存；旧出口查询将因 watermark 被拒。
            *self.local_ip.lock().await = None;
        }
        let mut st = self.state.write().await;
        if diff.invalidate_measure {
            for n in &mut st.nodes {
                n.invalidate_measurement();
            }
        } else if diff.invalidate_ip {
            for n in &mut st.nodes {
                n.invalidate_exit_info();
            }
        }
        st.settings = next.clone();
        Ok((next, diff))
    }

    pub async fn update_settings(&self, patch: &SettingsPatch) -> Result<(Settings, SettingsDiff)> {
        let _w = self.write_mu.lock().await;
        let current = self.state.read().await.settings.clone();
        let (next, diff) = apply_settings_patch(&current, patch)?;
        self.commit_settings_locked(next, diff).await
    }

    pub async fn reset_settings(&self, fields: &[String]) -> Result<(Settings, SettingsDiff)> {
        let _w = self.write_mu.lock().await;
        let current = self.state.read().await.settings.clone();
        let (next, diff) = reset_settings_fields(&current, fields)?;
        self.commit_settings_locked(next, diff).await
    }

    /// 新增或更新订阅源并推进其代次（使在途旧刷新无法回写）。
    pub async fn upsert_subscription(
        &self,
        name: &str,
        url: &str,
    ) -> Result<(SubscriptionRecord, bool)> {
        validate_subscription_name(name)?;
        validate_subscription_url(url, &self.allowed_git_hosts)?;
        let _w = self.write_mu.lock().await;
        let now = chrono::Utc::now();
        let (rec, existed) = {
            let st = self.state.read().await;
            if let Some(old) = st.subs.iter().find(|s| s.name == name) {
                (
                    SubscriptionRecord {
                        name: name.to_string(),
                        url: url.trim().to_string(),
                        updated_at: old.updated_at,
                        created_at: old.created_at,
                    },
                    true,
                )
            } else {
                (
                    SubscriptionRecord {
                        name: name.to_string(),
                        url: url.trim().to_string(),
                        updated_at: None,
                        created_at: now,
                    },
                    false,
                )
            }
        };
        self.with_db(|conn| store::upsert_subscription_conn(conn, &rec))?;
        let epoch = self.sub_epoch_seq.fetch_add(1, Ordering::SeqCst) + 1;
        self.sub_epochs.lock().await.insert(name.to_string(), epoch);
        let mut st = self.state.write().await;
        if let Some(slot) = st.subs.iter_mut().find(|s| s.name == name) {
            *slot = rec.clone();
        } else {
            st.subs.push(rec.clone());
            st.subs.sort_by(|a, b| a.name.cmp(&b.name));
        }
        Ok((rec, existed))
    }

    /// 删除订阅及其独占节点（保留共享节点与剩余来源），返回 (被删除节点 ID, 原 URL)。
    pub async fn remove_subscription(&self, name: &str) -> Result<(Vec<String>, Option<String>)> {
        let _w = self.write_mu.lock().await;
        let old_url = self
            .state
            .read()
            .await
            .subs
            .iter()
            .find(|s| s.name == name)
            .map(|s| s.url.clone());
        let deleted_nodes = self.with_db(|conn| store::delete_subscription_conn(conn, name))?;
        // 推进代次确保在途刷新无法在删除后重新写入该订阅数据。
        let epoch = self.sub_epoch_seq.fetch_add(1, Ordering::SeqCst) + 1;
        self.sub_epochs.lock().await.insert(name.to_string(), epoch);
        let reloaded = self.with_db(store::load_state_from_conn)?;
        let alive_ids: HashSet<String> = reloaded.nodes.iter().map(|n| n.id.clone()).collect();
        self.measure_epochs
            .lock()
            .await
            .retain(|id, _| alive_ids.contains(id));
        let mut st = self.state.write().await;
        st.subs = reloaded.subs;
        st.nodes = reloaded.nodes;
        Ok((deleted_nodes, old_url))
    }

    /// 开始刷新某个订阅，返回 (url, sub_epoch) 用于提交前核对一致性。
    pub async fn begin_sub_refresh(&self, name: &str) -> Option<(String, u64)> {
        let _w = self.write_mu.lock().await;
        let url = self
            .state
            .read()
            .await
            .subs
            .iter()
            .find(|s| s.name == name)
            .map(|s| s.url.clone())?;
        let epoch = self.sub_epochs.lock().await.get(name).copied().unwrap_or(0);
        Some((url, epoch))
    }

    /// 提交订阅刷新结果；若订阅已删除或 URL/代次已变则丢弃本次写入并返回 Ok(None)。
    pub async fn commit_sub_refresh(
        &self,
        name: &str,
        expected_url: &str,
        expected_epoch: u64,
        incoming: &[Node],
    ) -> Result<Option<usize>> {
        let _w = self.write_mu.lock().await;
        let still_valid = {
            let st = self.state.read().await;
            let cur_epoch = self.sub_epochs.lock().await.get(name).copied().unwrap_or(0);
            cur_epoch == expected_epoch
                && st
                    .subs
                    .iter()
                    .any(|s| s.name == name && s.url == expected_url)
        };
        if !still_valid {
            return Ok(None);
        }
        let now = chrono::Utc::now();
        let removed =
            self.with_db(|conn| store::apply_subscription_nodes_conn(conn, name, incoming, now))?;
        let reloaded = self.with_db(store::load_state_from_conn)?;
        let alive_ids: HashSet<String> = reloaded.nodes.iter().map(|n| n.id.clone()).collect();
        self.measure_epochs
            .lock()
            .await
            .retain(|id, _| alive_ids.contains(id));
        let mut st = self.state.write().await;
        st.subs = reloaded.subs;
        st.nodes = reloaded.nodes;
        Ok(Some(removed))
    }

    /// 本机公网 IP 基线（直连对照），按 `api_url` 缓存，防止 `ip_api_url` 切换后复用旧基线。
    pub async fn local_public_ip_for(&self, api_url: &str) -> Option<String> {
        let cached = self.local_ip.lock().await.clone();
        if let Some((cached_api, ip, at)) = cached
            && cached_api == api_url
            && at.elapsed() < LOCAL_IP_TTL
        {
            return Some(ip);
        }
        let fresh = crate::ipinfo::fetch_my_ip(api_url, crate::tester::IPINFO_TIMEOUT_SECS)
            .await
            .ok()
            .map(|(ip, _)| ip);
        let mut slot = self.local_ip.lock().await;
        match fresh {
            Some(ip) => {
                // 仅当当前 settings 仍使用同一 api_url 时更新共享缓存，避免旧口径覆写新缓存。
                if self.state.read().await.settings.ip_api_url == api_url {
                    *slot = Some((api_url.to_string(), ip.clone(), Instant::now()));
                }
                Some(ip)
            }
            None => slot
                .as_ref()
                .filter(|(cached_api, _, _)| cached_api == api_url)
                .map(|(_, ip, _)| ip.clone()),
        }
    }

    pub async fn local_public_ip(&self) -> Option<String> {
        let api = self.settings().await.ip_api_url;
        self.local_public_ip_for(&api).await
    }

    /// 全量替换式内容变更（prune 使用）：DB 落盘后再换入内存，并裁剪已删除节点的测量代次。
    pub async fn replace_content(&self, f: impl FnOnce(&mut AppState)) -> Result<()> {
        let _w = self.write_mu.lock().await;
        let mut next = self.state.read().await.clone();
        f(&mut next);
        self.with_db(|conn| store::save_content_to_conn(conn, &next))?;
        let alive_ids: HashSet<String> = next.nodes.iter().map(|n| n.id.clone()).collect();
        self.measure_epochs
            .lock()
            .await
            .retain(|id, _| alive_ids.contains(id));
        *self.state.write().await = next;
        Ok(())
    }

    /// 在 `write_mu` 内原子读取测量口径快照并分配代次，防止旧配置任务获取新有效代次。
    pub async fn begin_measurement_with_settings(&self) -> MeasurementSession {
        let _w = self.write_mu.lock().await;
        let settings = self.state.read().await.settings.clone();
        let epoch = self.measure_seq.fetch_add(1, Ordering::SeqCst) + 1;
        MeasurementSession { epoch, settings }
    }

    pub fn measurement_epoch_valid(&self, epoch: u64) -> bool {
        epoch >= self.min_valid_measure_epoch.load(Ordering::SeqCst)
    }

    pub fn ip_epoch_valid(&self, epoch: u64) -> bool {
        epoch >= self.min_valid_ip_epoch.load(Ordering::SeqCst)
    }

    /// 原子写入测量结果：检查口径水印与节点代次，防止旧口径/旧代次覆盖或插回已删节点。
    pub async fn apply_measurement(&self, epoch: u64, nodes: &[Node]) -> Result<()> {
        if nodes.is_empty() {
            return Ok(());
        }
        let _w = self.write_mu.lock().await;
        let min_measure = self.min_valid_measure_epoch.load(Ordering::SeqCst);
        let min_ip = self.min_valid_ip_epoch.load(Ordering::SeqCst);
        if epoch < min_measure {
            return Ok(());
        }
        let allow_ip = epoch >= min_ip;
        let mut st = self.state.read().await.clone();
        let updates: HashMap<&str, &Node> = nodes.iter().map(|n| (n.id.as_str(), n)).collect();
        let mut accepted_ids = Vec::new();
        let mut changed = Vec::new();
        {
            let epochs = self.measure_epochs.lock().await;
            for slot in &mut st.nodes {
                let Some(n) = updates.get(slot.id.as_str()) else {
                    continue;
                };
                let last = epochs.get(&slot.id).copied().unwrap_or(0);
                if epoch < last {
                    continue;
                }
                accepted_ids.push(slot.id.clone());
                let next_exit_ip = if allow_ip {
                    n.exit_ip.clone()
                } else {
                    slot.exit_ip.clone()
                };
                let next_cc = if allow_ip {
                    n.cc.clone()
                } else {
                    slot.cc.clone()
                };
                if slot.alive != n.alive
                    || slot.delay_ms != n.delay_ms
                    || slot.speed_kbps != n.speed_kbps
                    || slot.exit_ip != next_exit_ip
                    || slot.cc != next_cc
                    || slot.last_test_at != n.last_test_at
                    || slot.probed != n.probed
                {
                    slot.alive = n.alive;
                    slot.delay_ms = n.delay_ms;
                    slot.speed_kbps = n.speed_kbps;
                    slot.exit_ip = next_exit_ip;
                    slot.cc = next_cc;
                    slot.last_test_at = n.last_test_at;
                    slot.probed = n.probed;
                    changed.push(slot.clone());
                }
            }
        }
        if accepted_ids.is_empty() {
            return Ok(());
        }
        if !changed.is_empty() {
            self.with_db(|conn| store::upsert_nodes_conn(conn, &changed))?;
            *self.state.write().await = st;
        }
        let mut epochs = self.measure_epochs.lock().await;
        for id in accepted_ids {
            let entry = epochs.entry(id).or_insert(0);
            if epoch > *entry {
                *entry = epoch;
            }
        }
        Ok(())
    }

    /// 仅在内存中按延迟排序节点（展示顺序不是持久语义）。
    pub async fn sort_nodes_memory_by_delay(&self) {
        let _w = self.write_mu.lock().await;
        let mut st = self.state.write().await;
        proxytool_core::select::sort_nodes_by_delay(&mut st.nodes);
    }

    pub async fn upsert_proxy(&self, p: &ProxyRecord) -> Result<()> {
        let _w = self.write_mu.lock().await;
        self.with_db(|conn| store::upsert_proxy_conn(conn, p))?;
        let mut st = self.state.write().await;
        if let Some(slot) = st.proxies.iter_mut().find(|x| x.proxy_id == p.proxy_id) {
            *slot = p.clone();
        } else {
            st.proxies.push(p.clone());
        }
        Ok(())
    }

    pub async fn delete_proxy(&self, proxy_id: &str) -> Result<()> {
        let _w = self.write_mu.lock().await;
        self.with_db(|conn| store::delete_proxy_conn(conn, proxy_id))?;
        self.state
            .write()
            .await
            .proxies
            .retain(|p| p.proxy_id != proxy_id);
        Ok(())
    }

    pub async fn set_proxy_enabled(&self, proxy_id: &str, enabled: bool) -> Result<()> {
        let _w = self.write_mu.lock().await;
        self.with_db(|conn| store::set_proxy_enabled_conn(conn, proxy_id, enabled))?;
        let mut st = self.state.write().await;
        if let Some(p) = st.proxies.iter_mut().find(|p| p.proxy_id == proxy_id) {
            p.enabled = enabled;
            p.updated_at = chrono::Utc::now();
        }
        Ok(())
    }

    pub async fn set_proxy_node(&self, proxy_id: &str, node_id: Option<&str>) -> Result<()> {
        let _w = self.write_mu.lock().await;
        self.with_db(|conn| store::set_proxy_node_conn(conn, proxy_id, node_id))?;
        let mut st = self.state.write().await;
        if let Some(p) = st.proxies.iter_mut().find(|p| p.proxy_id == proxy_id) {
            p.node_id = node_id.map(ToString::to_string);
            p.updated_at = chrono::Utc::now();
        }
        Ok(())
    }

    /// 写入运行态记录；`proxy_id` 主键、`port` 唯一由 DB 约束保证。
    pub async fn set_running(&self, r: &RunningProxy) -> Result<()> {
        let _w = self.write_mu.lock().await;
        self.with_db(|conn| store::set_running_conn(conn, r))?;
        let mut st = self.state.write().await;
        if let Some(slot) = st.running.iter_mut().find(|x| x.proxy_id == r.proxy_id) {
            *slot = r.clone();
        } else {
            st.running.push(r.clone());
        }
        Ok(())
    }

    pub async fn remove_running(&self, proxy_id: &str) -> Result<()> {
        let _w = self.write_mu.lock().await;
        self.with_db(|conn| store::remove_running_conn(conn, proxy_id))?;
        self.state
            .write()
            .await
            .running
            .retain(|r| r.proxy_id != proxy_id);
        Ok(())
    }

    pub async fn running_of(&self, proxy_id: &str) -> Option<RunningProxy> {
        self.state
            .read()
            .await
            .running
            .iter()
            .find(|r| r.proxy_id == proxy_id)
            .cloned()
    }

    pub async fn ephemeral_add(&self, e: EphemeralProxy) {
        self.ephemerals.lock().await.insert(e.proxy_id.clone(), e);
    }

    pub async fn ephemeral_remove(&self, proxy_id: &str) -> Option<EphemeralProxy> {
        self.ephemerals.lock().await.remove(proxy_id)
    }

    pub async fn ephemeral_get(&self, proxy_id: &str) -> Option<EphemeralProxy> {
        self.ephemerals.lock().await.get(proxy_id).cloned()
    }

    pub async fn ephemeral_update_node(&self, proxy_id: &str, node_id: Option<String>) {
        if let Some(e) = self.ephemerals.lock().await.get_mut(proxy_id) {
            e.node_id = node_id;
        }
    }

    pub async fn ephemeral_list(&self) -> Vec<EphemeralProxy> {
        self.ephemerals.lock().await.values().cloned().collect()
    }

    pub async fn set_watch_status(&self, proxy_id: &str, status: WatchStatus) {
        self.watch_status
            .lock()
            .await
            .insert(proxy_id.to_string(), status);
    }

    pub async fn watch_status_of(&self, proxy_id: &str) -> Option<WatchStatus> {
        self.watch_status.lock().await.get(proxy_id).cloned()
    }

    pub async fn clear_watch_status(&self, proxy_id: &str) {
        self.watch_status.lock().await.remove(proxy_id);
    }

    pub async fn mark_candidate_cooldown(&self, proxy_id: &str, node_id: &str, ttl: Duration) {
        let until = Instant::now() + ttl;
        let mut map = self.candidate_cooldowns.lock().await;
        map.retain(|_, exp| *exp > Instant::now());
        map.insert((proxy_id.to_string(), node_id.to_string()), until);
    }

    pub async fn active_cooldowns(&self, proxy_id: &str) -> HashSet<String> {
        let now = Instant::now();
        let mut map = self.candidate_cooldowns.lock().await;
        map.retain(|_, exp| *exp > now);
        map.keys()
            .filter(|(pid, _)| pid == proxy_id)
            .map(|(_, nid)| nid.clone())
            .collect()
    }

    pub async fn clear_proxy_cooldowns(&self, proxy_id: &str) {
        self.candidate_cooldowns
            .lock()
            .await
            .retain(|(pid, _), _| pid != proxy_id);
    }

    pub fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::SeqCst)
    }

    pub fn begin_shutdown(&self) {
        self.shutting_down.store(true, Ordering::SeqCst);
    }
}

struct JobGuard {
    ctx: Arc<Ctx>,
    id: u64,
    finished: bool,
}

impl Drop for JobGuard {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        let mut jobs = self.ctx.jobs.lock().expect("jobs lock poisoned");
        if let Some(j) = jobs.get_mut(&self.id)
            && j.running
        {
            j.running = false;
            j.ok = Some(false);
            j.error
                .get_or_insert_with(|| "任务异常中止（panic 或被取消）".to_string());
        }
    }
}

/// 后台 job 统一入口：同一时刻只允许一个批量 job；通过 Drop 守卫确保 panic/abort 后清理运行态。
pub async fn spawn_job<F>(ctx: Arc<Ctx>, kind: &str, fut: F) -> Result<(u64, PathBuf)>
where
    F: std::future::Future<Output = Result<()>> + Send + 'static,
{
    let id = ctx.job_seq.fetch_add(1, Ordering::Relaxed) + 1;
    let log = ctx.paths.logs_dir().join(format!("job-{id}-{kind}.log"));
    {
        let mut jobs = ctx.jobs.lock().expect("jobs lock poisoned");
        if let Some((id, job)) = jobs.iter().find(|(_, j)| j.running) {
            return Err(anyhow!("已有任务 {}#{} 正在运行，请稍后重试", job.kind, id));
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
        let mut guard = JobGuard {
            ctx: jctx.clone(),
            id,
            finished: false,
        };
        let r = crate::joblog::scope(klog.clone(), fut).await;
        guard.finished = true;
        let mut jobs = jctx.jobs.lock().expect("jobs lock poisoned");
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
    });
    if let Some(j) = ctx.jobs.lock().expect("jobs lock poisoned").get_mut(&id) {
        j.handle = Some(handle);
    }
    Ok((id, log))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proxytool_core::model::NodeType;

    fn test_ctx(tag: &str) -> Arc<Ctx> {
        let root = std::env::temp_dir().join(format!(
            "proxytool-ctx-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let paths = Paths::under_root(&root, "main").unwrap();
        Ctx::open_with_git_hosts(paths, vec![]).unwrap()
    }

    #[tokio::test]
    async fn apply_measurement_rejects_older_epoch_and_keeps_deleted_out() {
        let ctx = test_ctx("epoch");
        let n = Node::new(
            "s",
            NodeType::Vless,
            "1.1.1.1",
            443,
            "vless://u@1.1.1.1:443",
        );
        ctx.replace_content(|st| st.nodes = vec![n.clone()])
            .await
            .unwrap();

        let e1 = ctx.begin_measurement_with_settings().await.epoch;
        let e2 = ctx.begin_measurement_with_settings().await.epoch;
        let mut newer = n.clone();
        newer.alive = true;
        newer.delay_ms = 50;
        let mut older = n.clone();
        older.alive = true;
        older.delay_ms = 999;

        ctx.apply_measurement(e2, &[newer]).await.unwrap();
        ctx.apply_measurement(e1, &[older]).await.unwrap();
        assert_eq!(ctx.snapshot().await.nodes[0].delay_ms, 50);

        ctx.replace_content(|st| st.nodes.clear()).await.unwrap();
        let e3 = ctx.begin_measurement_with_settings().await.epoch;
        ctx.apply_measurement(e3, &[n]).await.unwrap();
        assert!(ctx.snapshot().await.nodes.is_empty());
    }

    #[tokio::test]
    async fn settings_change_invalidates_criteria_and_blocks_inflight_writes() {
        let ctx = test_ctx("criteria");
        let mut n = Node::new(
            "s",
            NodeType::Vless,
            "1.1.1.1",
            443,
            "vless://u@1.1.1.1:443",
        );
        n.alive = true;
        n.delay_ms = 80;
        n.speed_kbps = Some(40.0);
        n.exit_ip = Some("9.9.9.9".into());
        n.cc = Some("JP".into());
        n.probed = true;
        n.last_test_at = Some(chrono::Utc::now());
        ctx.replace_content(|st| st.nodes = vec![n.clone()])
            .await
            .unwrap();

        let inflight_ip = ctx.begin_measurement_with_settings().await;
        assert!(ctx.ip_epoch_valid(inflight_ip.epoch));
        let (_, diff) = ctx
            .update_settings(&SettingsPatch {
                ip_api_url: Some("https://ip2.example/json".into()),
                ..SettingsPatch::default()
            })
            .await
            .unwrap();
        assert!(diff.invalidate_ip);
        assert!(!ctx.ip_epoch_valid(inflight_ip.epoch));
        assert_eq!(ctx.snapshot().await.nodes[0].exit_ip, None);
        assert!(ctx.snapshot().await.nodes[0].alive);

        // 旧口径 ip_api_url 的在途写入不得还原旧出口 IP/国家码
        ctx.apply_measurement(inflight_ip.epoch, std::slice::from_ref(&n))
            .await
            .unwrap();
        assert_eq!(ctx.snapshot().await.nodes[0].exit_ip, None);
        assert_eq!(ctx.snapshot().await.nodes[0].cc, None);

        let inflight_probe = ctx.begin_measurement_with_settings().await;
        assert_eq!(
            inflight_probe.settings.ip_api_url,
            "https://ip2.example/json"
        );
        let (_, diff) = ctx
            .update_settings(&SettingsPatch {
                probe_url: Some("https://probe2.example/".into()),
                ..SettingsPatch::default()
            })
            .await
            .unwrap();
        assert!(diff.invalidate_measure);
        assert!(!ctx.measurement_epoch_valid(inflight_probe.epoch));
        assert!(ctx.snapshot().await.nodes[0].is_unknown());

        // 旧口径 probe_url 的在途结果不得写回（F201）
        ctx.apply_measurement(inflight_probe.epoch, &[n])
            .await
            .unwrap();
        assert!(ctx.snapshot().await.nodes[0].is_unknown());
    }

    #[tokio::test]
    async fn open_rejects_invalid_settings_in_sqlite() {
        let root = std::env::temp_dir().join(format!(
            "proxytool-ctx-badcfg-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let paths = Paths::under_root(&root, "main").unwrap();
        let conn = store::open_db_at(&paths.db_path()).unwrap();
        conn.execute("UPDATE settings SET probe_timeout = 0 WHERE id = 1", [])
            .unwrap();
        drop(conn);
        let err = Ctx::open_with_git_hosts(paths, vec![])
            .err()
            .expect("启动加载非法 settings 必须失败")
            .to_string();
        assert!(err.contains("settings 校验失败"), "意外错误：{err}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn settings_transaction_failure_leaves_db_and_memory_unchanged() {
        let ctx = test_ctx("txn-fail");
        let mut n = Node::new(
            "s",
            NodeType::Vless,
            "1.1.1.1",
            443,
            "vless://u@1.1.1.1:443",
        );
        n.alive = true;
        n.delay_ms = 55;
        n.last_test_at = Some(chrono::Utc::now());
        ctx.replace_content(|st| st.nodes = vec![n.clone()])
            .await
            .unwrap();
        let before_settings = ctx.settings().await;
        let before_min = ctx.min_valid_measure_epoch.load(Ordering::SeqCst);

        // 注入失效语句失败触发器，模拟 save_settings_conn 成功但 invalidate_measurements_conn 失败（F202）
        ctx.with_db(|conn| {
            conn.execute_batch(
                "CREATE TRIGGER fail_invalidate BEFORE UPDATE ON nodes
                 BEGIN SELECT RAISE(ABORT, 'injected invalidate failure'); END;",
            )?;
            Ok(())
        })
        .unwrap();

        let err = ctx
            .update_settings(&SettingsPatch {
                probe_url: Some("https://broken.example/".into()),
                ..SettingsPatch::default()
            })
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("injected invalidate failure"),
            "意外错误：{err}"
        );

        // DB、内存 settings、有效代次与节点状态都必须回滚保持一致
        assert_eq!(ctx.settings().await.probe_url, before_settings.probe_url);
        assert_eq!(
            ctx.min_valid_measure_epoch.load(Ordering::SeqCst),
            before_min
        );
        assert!(ctx.snapshot().await.nodes[0].alive);
        assert_eq!(ctx.snapshot().await.nodes[0].delay_ms, 55);
        let persisted = store::load_state_at(&ctx.paths.db_path()).unwrap();
        assert_eq!(persisted.settings.probe_url, before_settings.probe_url);
        assert!(persisted.nodes[0].alive);
        assert_eq!(persisted.nodes[0].delay_ms, 55);
    }

    #[tokio::test]
    async fn deleted_and_recreated_subscription_blocks_inflight_refresh() {
        let ctx = test_ctx("sub-race");
        let url = "https://example.com/s1";
        ctx.upsert_subscription("s1", url).await.unwrap();
        let (got_url, epoch) = ctx.begin_sub_refresh("s1").await.unwrap();
        ctx.remove_subscription("s1").await.unwrap();
        // 删除后立即以同名同 URL 重建，验证不会发生 ABA（F203）
        ctx.upsert_subscription("s1", url).await.unwrap();

        let n = Node::new(
            "s1",
            NodeType::Vless,
            "1.1.1.1",
            443,
            "vless://u@1.1.1.1:443",
        );
        let committed = ctx
            .commit_sub_refresh("s1", &got_url, epoch, &[n])
            .await
            .unwrap();
        assert_eq!(committed, None, "删后重建同名同 URL 订阅仍必须拒绝旧刷新");
        assert_eq!(ctx.snapshot().await.subs.len(), 1);
        assert!(ctx.snapshot().await.nodes.is_empty());
    }

    #[tokio::test]
    async fn spawn_job_clears_running_flag_on_panic() {
        let ctx = test_ctx("job-panic");
        let (id, _) = spawn_job(ctx.clone(), "panic", async move {
            panic!("模拟任务 panic");
        })
        .await
        .unwrap();
        let handle = ctx
            .jobs
            .lock()
            .expect("jobs lock poisoned")
            .get_mut(&id)
            .unwrap()
            .handle
            .take()
            .unwrap();
        assert!(handle.await.is_err());
        let (running, ok, err) = {
            let jobs = ctx.jobs.lock().expect("jobs lock poisoned");
            let j = jobs.get(&id).unwrap();
            (j.running, j.ok, j.error.clone())
        };
        assert!(!running);
        assert_eq!(ok, Some(false));
        assert!(err.unwrap_or_default().contains("panic"));

        let (id2, _) = spawn_job(ctx.clone(), "after", async { Ok(()) })
            .await
            .unwrap();
        let h2 = ctx
            .jobs
            .lock()
            .expect("jobs lock poisoned")
            .get_mut(&id2)
            .unwrap()
            .handle
            .take()
            .unwrap();
        h2.await.unwrap();
        assert_eq!(
            ctx.jobs
                .lock()
                .expect("jobs lock poisoned")
                .get(&id2)
                .unwrap()
                .ok,
            Some(true)
        );
    }

    #[tokio::test]
    async fn concurrent_apply_measurement_keeps_highest_epoch() {
        let ctx = test_ctx("epoch-race");
        let base = Node::new(
            "s",
            NodeType::Vless,
            "1.1.1.1",
            443,
            "vless://u@1.1.1.1:443",
        );
        ctx.replace_content(|st| st.nodes = vec![base.clone()])
            .await
            .unwrap();

        let mut epochs = Vec::with_capacity(20);
        for _ in 0..20 {
            epochs.push(ctx.begin_measurement_with_settings().await.epoch);
        }
        let max_epoch = *epochs.last().unwrap();
        let mut handles = Vec::new();
        for epoch in epochs.into_iter().rev() {
            let c = ctx.clone();
            let mut n = base.clone();
            n.alive = true;
            n.delay_ms = i32::try_from(epoch).unwrap();
            handles.push(tokio::spawn(async move {
                c.apply_measurement(epoch, &[n]).await.unwrap();
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
        assert_eq!(
            ctx.snapshot().await.nodes[0].delay_ms,
            i32::try_from(max_epoch).unwrap()
        );
        let persisted = store::load_state_at(&ctx.paths.db_path()).unwrap();
        assert_eq!(
            persisted.nodes[0].delay_ms,
            i32::try_from(max_epoch).unwrap()
        );
    }

    #[tokio::test]
    async fn candidate_cooldown_is_scoped_and_expires() {
        let ctx = test_ctx("cooldown");
        ctx.mark_candidate_cooldown("p-a", "n-1", Duration::from_secs(60))
            .await;
        assert!(ctx.active_cooldowns("p-a").await.contains("n-1"));
        assert!(!ctx.active_cooldowns("p-b").await.contains("n-1"));

        ctx.mark_candidate_cooldown("p-a", "n-2", Duration::from_millis(20))
            .await;
        tokio::time::sleep(Duration::from_millis(40)).await;
        let active = ctx.active_cooldowns("p-a").await;
        assert!(active.contains("n-1"));
        assert!(!active.contains("n-2"));

        ctx.clear_proxy_cooldowns("p-a").await;
        assert!(ctx.active_cooldowns("p-a").await.is_empty());
    }
}
