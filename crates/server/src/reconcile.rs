use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::Path;
use std::sync::Arc;

use proxytool_core::config_gen::{config_digest, generate_proxy_config};
use proxytool_core::model::{Node, ProxyKind, ProxyPolicy, ProxyRecord, RunningProxy};
use proxytool_core::process::{
    identity_confirmed, process_start_time, scan_deployment_singbox, terminate_confirmed,
};
use proxytool_core::ready::socks5_greeting_addr;
use proxytool_core::select::{PolicyVerdict, evaluate_node_policy, select_node_for_policy};

use crate::ctx::{Ctx, EphemeralProxy, ProxySlot};
use crate::launch::{self, RowProbe};
use crate::say;

/// 对账遇到策略证据缺失（`Unknown`）时的处置策略：
/// - 测量失效/普通对账：暂时保留现役进程并触发重测；
/// - 主动修改国家约束或确认违规：拒绝保留未证实满足约束的现役进程。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnknownPolicy {
    TolerateActive,
    DenyUnverified,
}

/// 对账失败分类：无候选可触发 Server 测量，冲突须人工处理，其余按普通失败上报。
#[derive(Debug)]
pub enum ReconcileError {
    NoCandidate(String),
    Conflict(String),
    Other(anyhow::Error),
}

impl fmt::Display for ReconcileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoCandidate(msg) | Self::Conflict(msg) => f.write_str(msg),
            Self::Other(e) => write!(f, "{e:#}"),
        }
    }
}

impl std::error::Error for ReconcileError {}

impl From<anyhow::Error> for ReconcileError {
    fn from(e: anyhow::Error) -> Self {
        Self::Other(e)
    }
}

impl ReconcileError {
    fn from_launch(e: anyhow::Error) -> Self {
        let msg = format!("{e:#}");
        if msg.contains("端口冲突") || msg.contains("身份无法确认") || msg.contains("拒绝终止")
        {
            Self::Conflict(msg)
        } else {
            Self::Other(e)
        }
    }
}

/// 对账目标：持久 Proxy 来自 SQLite 期望状态，临时 Proxy 来自内存。
#[derive(Debug, Clone)]
pub enum Target {
    Persistent(ProxyRecord),
    Ephemeral(EphemeralProxy),
}

impl Target {
    pub fn proxy_id(&self) -> &str {
        match self {
            Self::Persistent(p) => &p.proxy_id,
            Self::Ephemeral(e) => &e.proxy_id,
        }
    }

    pub fn port(&self) -> u16 {
        match self {
            Self::Persistent(p) => p.port,
            Self::Ephemeral(e) => e.port,
        }
    }

    pub fn policy(&self) -> &ProxyPolicy {
        match self {
            Self::Persistent(p) => &p.policy,
            Self::Ephemeral(e) => &e.policy,
        }
    }

    pub fn node_id(&self) -> Option<String> {
        match self {
            Self::Persistent(p) => p.node_id.clone(),
            Self::Ephemeral(e) => e.node_id.clone(),
        }
    }

    pub fn enabled(&self) -> bool {
        match self {
            Self::Persistent(p) => p.enabled,
            // 临时 Proxy 在内存登记即表示期望运行；stop 会将其移除
            Self::Ephemeral(_) => true,
        }
    }

    pub fn kind(&self) -> ProxyKind {
        match self {
            Self::Persistent(_) => ProxyKind::Persistent,
            Self::Ephemeral(_) => ProxyKind::Ephemeral,
        }
    }
}

pub async fn load_target(ctx: &Ctx, proxy_id: &str) -> Option<Target> {
    let st = ctx.state.read().await;
    if let Some(p) = st.proxies.iter().find(|p| p.proxy_id == proxy_id) {
        return Some(Target::Persistent(p.clone()));
    }
    drop(st);
    ctx.ephemeral_get(proxy_id).await.map(Target::Ephemeral)
}

/// 在不持有写锁的前提下选节点：
/// - 现役节点 `Denied`：禁止保留；
/// - 现役节点 `Allowed`：保留；
/// - 现役节点 `Unknown`：仅在 `TolerateActive` 下暂时保留并标记需要重测；
/// - 新候选：一律只从 `Allowed` 中选取。
fn pick_node(
    nodes: &[Node],
    target: &Target,
    effective: &proxytool_core::model::EffectivePolicy,
    running: Option<&RunningProxy>,
    unknown_policy: UnknownPolicy,
) -> Result<(Node, bool), ReconcileError> {
    let has_live_process = running
        .is_some_and(|r| r.pid != 0 && process_start_time(r.pid) == Some(r.process_start_time));
    if let Some(cur) = target
        .node_id()
        .and_then(|id| nodes.iter().find(|n| n.id == id))
    {
        match evaluate_node_policy(cur, effective) {
            PolicyVerdict::Allowed if cur.alive || has_live_process => {
                return Ok((cur.clone(), false));
            }
            PolicyVerdict::Unknown
                if has_live_process && unknown_policy == UnknownPolicy::TolerateActive =>
            {
                return Ok((cur.clone(), true));
            }
            PolicyVerdict::Denied | PolicyVerdict::Unknown | PolicyVerdict::Allowed => {}
        }
    }
    select_node_for_policy(nodes, effective)
        .map(|n| (n, false))
        .ok_or_else(|| {
            ReconcileError::NoCandidate(format!(
                "Proxy {} 没有符合策略的可用节点（等待测量/恢复）",
                target.proxy_id()
            ))
        })
}

async fn guarded_set_node(
    ctx: &Arc<Ctx>,
    slot: &ProxySlot,
    generation: u64,
    target: &Target,
    node_id: &str,
) -> Result<bool, ReconcileError> {
    let _change = slot.change.lock().await;
    if slot.generation() != generation {
        return Ok(false);
    }
    match target {
        Target::Persistent(p) => ctx.set_proxy_node(&p.proxy_id, Some(node_id)).await?,
        Target::Ephemeral(e) => {
            if ctx.ephemeral_get(&e.proxy_id).await.is_none() {
                return Ok(false);
            }
            ctx.ephemeral_update_node(&e.proxy_id, Some(node_id.to_string()))
                .await;
        }
    }
    Ok(true)
}

/// 启动期待回收的残留清单：必须在绑定 Socket/发出 READY=1 之前采集，
/// 避免异步清理误杀 Ready 之后新启动的 Proxy 进程。
#[derive(Debug, Default)]
pub struct OrphanSnapshot {
    pub processes: Vec<proxytool_core::process::ObservedProcess>,
    pub stale_rows: Vec<RunningProxy>,
}

/// 快速采集启动期残留候选（纯读 /proc 与内存，不阻塞等待进程退出）。
pub async fn collect_orphans(ctx: &Ctx) -> OrphanSnapshot {
    let st = ctx.state.read().await.clone();
    let enabled_persistent: HashSet<String> = st
        .proxies
        .iter()
        .filter(|p| p.enabled)
        .map(|p| p.proxy_id.clone())
        .collect();
    let rows_by_id: HashMap<&str, &RunningProxy> = st
        .running
        .iter()
        .map(|r| (r.proxy_id.as_str(), r))
        .collect();
    let mut processes = Vec::new();
    for obs in scan_deployment_singbox(&ctx.deployment) {
        let Some(owner) = obs.proxy_id.clone() else {
            say!(
                "发现缺少 PROXYTOOL_PROXY_ID 的部署进程 pid={}，身份无法确认，跳过清理",
                obs.pid
            );
            continue;
        };
        if let Some(row) = rows_by_id.get(owner.as_str())
            && enabled_persistent.contains(&owner)
            && identity_confirmed(row, &obs, &ctx.deployment)
        {
            // 交由该持久 Proxy 的正常对账验证监听状态并接管或重建
            continue;
        }
        processes.push(obs);
    }
    let stale_rows: Vec<RunningProxy> = st
        .running
        .into_iter()
        .filter(|row| {
            let persistent_enabled = st
                .proxies
                .iter()
                .find(|p| p.proxy_id == row.proxy_id)
                .is_some_and(|p| p.enabled);
            !(row.kind == ProxyKind::Persistent && persistent_enabled)
        })
        .collect();
    OrphanSnapshot {
        processes,
        stale_rows,
    }
}

/// 执行启动期残留回收：仅处理快照中记录的 `(pid, start_time)`，并在终止前二次核对当前状态。
pub async fn execute_orphan_cleanup(ctx: &Arc<Ctx>, snapshot: OrphanSnapshot) {
    let mut handled = HashSet::new();
    for obs in snapshot.processes {
        // 二次核对：若该进程（同 pid + start_time）现已成为受管运行态则绝不误杀。
        let protected = {
            let st = ctx.state.read().await;
            st.running.iter().any(|r| {
                r.pid == obs.pid
                    && r.process_start_time == obs.start_time
                    && identity_confirmed(r, &obs, &ctx.deployment)
                    && st
                        .proxies
                        .iter()
                        .any(|p| p.proxy_id == r.proxy_id && p.enabled)
            })
        };
        if protected {
            continue;
        }
        if handled.insert((obs.pid, obs.start_time)) {
            say!(
                "回收非期望 sing-box 残留 pid={} proxy={}",
                obs.pid,
                obs.proxy_id.as_deref().unwrap_or("?")
            );
            terminate_confirmed(obs.pid, obs.start_time);
            if let Some(cfg) = obs.config_path.as_deref() {
                let _ = std::fs::remove_file(Path::new(cfg));
            }
        }
    }

    for row in &snapshot.stale_rows {
        let current = ctx.running_of(&row.proxy_id).await;
        if current
            .as_ref()
            .is_some_and(|r| r.pid != row.pid || r.process_start_time != row.process_start_time)
        {
            // 该 proxy_id 已有更新代次的新进程，跳过旧快照行。
            continue;
        }
        if handled.contains(&(row.pid, row.process_start_time)) {
            if current.is_some() {
                let _ = ctx.remove_running(&row.proxy_id).await;
            }
            if !row.config_path.is_empty() {
                let _ = std::fs::remove_file(&row.config_path);
            }
            continue;
        }
        match launch::inspect_row(row, &ctx.deployment) {
            RowProbe::Dead => {
                if current.is_some() {
                    let _ = ctx.remove_running(&row.proxy_id).await;
                }
                if !row.config_path.is_empty() {
                    let _ = std::fs::remove_file(&row.config_path);
                }
            }
            RowProbe::Confirmed(obs) => {
                if handled.insert((obs.pid, obs.start_time)) {
                    say!("回收非期望 sing-box pid={} proxy={}", obs.pid, row.proxy_id);
                    terminate_confirmed(obs.pid, obs.start_time);
                    if !row.config_path.is_empty() {
                        let _ = std::fs::remove_file(&row.config_path);
                    }
                }
                if current.is_some() {
                    let _ = ctx.remove_running(&row.proxy_id).await;
                }
            }
            RowProbe::Unconfirmed(obs) => {
                say!(
                    "running 行 {} 对应进程 pid={} 身份无法确认，保留等待人工处理",
                    row.proxy_id,
                    obs.pid
                );
            }
        }
    }
    ctx.mark_orphans_cleaned();
}

async fn stop_absent_target(ctx: &Arc<Ctx>, proxy_id: &str) -> Result<(), ReconcileError> {
    crate::watch::stop_watch(ctx, proxy_id).await;
    let row = ctx
        .state
        .read()
        .await
        .running
        .iter()
        .find(|r| r.proxy_id == proxy_id)
        .cloned();
    if let Some(row) = row {
        launch::stop_row(ctx, &row)
            .await
            .map_err(ReconcileError::from_launch)?;
    }
    Ok(())
}

/// 按 proxy_id 串行对账一次。generation 不匹配表示已有更新期望，旧代次不得落盘或动进程。
pub async fn reconcile_proxy(
    ctx: &Arc<Ctx>,
    proxy_id: &str,
    generation: u64,
    force: bool,
) -> Result<(), ReconcileError> {
    reconcile_proxy_with_policy(
        ctx,
        proxy_id,
        generation,
        force,
        UnknownPolicy::TolerateActive,
    )
    .await
}

pub async fn reconcile_proxy_with_policy(
    ctx: &Arc<Ctx>,
    proxy_id: &str,
    generation: u64,
    force: bool,
    unknown_policy: UnknownPolicy,
) -> Result<(), ReconcileError> {
    if ctx.is_shutting_down() {
        return Ok(());
    }
    let slot = ctx.slot(proxy_id).await;
    let _guard = slot.reconcile.lock().await;
    if slot.generation() != generation {
        return Ok(());
    }
    let Some(target) = load_target(ctx, proxy_id).await else {
        return stop_absent_target(ctx, proxy_id).await;
    };
    if !target.enabled() {
        return stop_absent_target(ctx, proxy_id).await;
    }

    let settings = ctx.settings().await;
    let effective = target.policy().resolve(&settings);
    let st = ctx.state.read().await.clone();
    let running = st.running.iter().find(|r| r.proxy_id == proxy_id).cloned();
    let (node, needs_recheck) = match pick_node(
        &st.nodes,
        &target,
        &effective,
        running.as_ref(),
        unknown_policy,
    ) {
        Ok(pair) => pair,
        Err(ReconcileError::NoCandidate(msg)) => {
            if let Some(row) = running {
                let verdict = st
                    .nodes
                    .iter()
                    .find(|n| n.id == row.node_id)
                    .map(|n| evaluate_node_policy(n, &effective));
                let tolerate_unknown = verdict == Some(PolicyVerdict::Unknown)
                    && unknown_policy == UnknownPolicy::TolerateActive;
                if tolerate_unknown {
                    say!(
                        "Proxy {proxy_id} 现役节点 {} 策略证据暂时缺失（Unknown），保留并触发重测",
                        row.node_id
                    );
                    crate::watch::start_watch(ctx, proxy_id).await;
                    crate::watch::request_recheck(ctx, proxy_id).await;
                } else if verdict != Some(PolicyVerdict::Allowed) {
                    if slot.generation() != generation || ctx.is_shutting_down() {
                        return Ok(());
                    }
                    say!(
                        "Proxy {proxy_id} 当前运行节点 {} 策略不满足（{verdict:?}）且无替代候选，停止现役进程",
                        row.node_id
                    );
                    launch::stop_row(ctx, &row)
                        .await
                        .map_err(ReconcileError::from_launch)?;
                }
            }
            return Err(ReconcileError::NoCandidate(msg));
        }
        Err(e) => return Err(e),
    };

    if target.node_id().as_deref() != Some(node.id.as_str())
        && !guarded_set_node(ctx, &slot, generation, &target, &node.id).await?
    {
        return Ok(());
    }
    if slot.generation() != generation {
        return Ok(());
    }

    let desired = generate_proxy_config(
        &node,
        target.port(),
        &effective.listen_addr,
        settings.effective_include(),
    )
    .map_err(ReconcileError::Other)?;
    let desired_digest = config_digest(&desired);

    if let Some(row) = running {
        match launch::inspect_row(&row, &ctx.deployment) {
            RowProbe::Dead => {
                if slot.generation() != generation {
                    return Ok(());
                }
                ctx.remove_running(proxy_id).await?;
                if !row.config_path.is_empty() {
                    let _ = std::fs::remove_file(&row.config_path);
                }
            }
            RowProbe::Confirmed(obs) => {
                let same = !force
                    && row.kind == target.kind()
                    && row.port == target.port()
                    && row.node_id == node.id
                    && row.config_digest == desired_digest
                    && obs.config_digest.as_deref() == Some(desired_digest.as_str());
                if same && socks5_greeting_addr(&effective.listen_addr, row.port, 500).await {
                    crate::watch::start_watch(ctx, proxy_id).await;
                    if needs_recheck {
                        crate::watch::request_recheck(ctx, proxy_id).await;
                    }
                    return Ok(());
                }
                if same {
                    say!(
                        "Proxy {proxy_id} 进程 pid={} 身份与摘要匹配但端口 {} 未通过本地 SOCKS 握手，拒绝接管并重启",
                        obs.pid,
                        row.port
                    );
                }
                if slot.generation() != generation || ctx.is_shutting_down() {
                    return Ok(());
                }
                crate::watch::stop_watch(ctx, proxy_id).await;
                say!(
                    "Proxy {proxy_id} 配置或运行状态变化，清理已确认身份的旧进程 pid={}",
                    obs.pid
                );
                if !terminate_confirmed(obs.pid, obs.start_time) {
                    return Err(ReconcileError::Other(anyhow::anyhow!(
                        "终止旧进程 pid={} 超时",
                        obs.pid
                    )));
                }
                launch::wait_ports_free(target.port(), std::time::Duration::from_secs(2)).await;
                ctx.remove_running(proxy_id).await?;
                if !row.config_path.is_empty() {
                    let _ = std::fs::remove_file(&row.config_path);
                }
            }
            RowProbe::Unconfirmed(obs) => {
                return Err(ReconcileError::Conflict(format!(
                    "Proxy {proxy_id} 端口 {} 上的进程 pid={} 身份无法确认，拒绝终止；请人工处理冲突",
                    target.port(),
                    obs.pid
                )));
            }
        }
    }

    if slot.generation() != generation || ctx.is_shutting_down() {
        return Ok(());
    }
    ctx.wait_orphans_cleaned().await;
    if slot.generation() != generation || ctx.is_shutting_down() {
        return Ok(());
    }
    launch::ensure_ports_free(target.port()).map_err(ReconcileError::from_launch)?;
    let spawned = launch::spawn_proxy(
        ctx,
        proxy_id,
        &node,
        target.port(),
        &effective.listen_addr,
        &settings,
    )
    .await
    .map_err(ReconcileError::from_launch)?;

    // 旧代次在启动期间被新期望取代：清理本次刚启动且已确认身份的进程，绝不写 running。
    // 与代次递增共用 slot.change 锁，确保旧代次不会在新期望提交后写入 running。
    let row = {
        let _change = slot.change.lock().await;
        if slot.generation() != generation || ctx.is_shutting_down() {
            drop(_change);
            terminate_confirmed(spawned.pid, spawned.process_start_time);
            let _ = std::fs::remove_file(&spawned.config_path);
            return Ok(());
        }
        let row = RunningProxy {
            proxy_id: proxy_id.to_string(),
            port: target.port(),
            node_id: node.id,
            pid: spawned.pid,
            process_start_time: spawned.process_start_time,
            config_path: spawned.config_path.to_string_lossy().into_owned(),
            config_digest: spawned.config_digest,
            log_path: spawned.log_path.to_string_lossy().into_owned(),
            kind: target.kind(),
            started_at: Some(chrono::Utc::now()),
        };
        if let Err(e) = ctx.set_running(&row).await {
            drop(_change);
            terminate_confirmed(spawned.pid, spawned.process_start_time);
            let _ = std::fs::remove_file(&spawned.config_path);
            return Err(ReconcileError::Other(e));
        }
        row
    };
    let _ = row;
    crate::watch::start_watch(ctx, proxy_id).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proxytool_core::deployment::Paths;
    use proxytool_core::model::{NodeType, Settings};
    use proxytool_core::policy::{new_proxy_id, new_proxy_record};
    use proxytool_core::process::pid_alive;
    use std::io::Write;
    use std::process::{Child, Command, Stdio};
    use std::time::Duration;

    fn test_ctx(tag: &str) -> Arc<Ctx> {
        let root = std::env::temp_dir().join(format!(
            "proxytool-reconcile-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        // 使用彼此独立的部署名，避免并发测试扫描 /proc 时互删对方假进程。
        let deployment = format!("t-{tag}");
        let paths = Paths::under_root(&root, &deployment).unwrap();
        Ctx::open_with_git_hosts(paths, vec![]).unwrap()
    }

    fn free_pair_port() -> u16 {
        for _ in 0..64 {
            let Ok(l) = std::net::TcpListener::bind(("127.0.0.1", 0)) else {
                continue;
            };
            let port = l.local_addr().unwrap().port();
            drop(l);
            if port > 1000 && port <= proxytool_core::policy::MAX_PROXY_PORT {
                let probe = port + proxytool_core::policy::PROBE_PORT_OFFSET;
                if std::net::TcpListener::bind(("127.0.0.1", probe)).is_ok() {
                    return port;
                }
            }
        }
        panic!("找不到可用的测试端口对");
    }

    /// 启动携带 sing-box 命令行特征与部署/Proxy 环境变量的受控假进程。
    /// `listen_socks` 为 Some(port) 时在回环端口提供真实 SOCKS5 无认证握手。
    fn spawn_fake_singbox(
        dir: &Path,
        deployment: &str,
        proxy_id: &str,
        cfg_path: &Path,
        listen_socks: Option<u16>,
    ) -> (Child, u64) {
        let script = match listen_socks {
            Some(port) => format!(
                "import socket\ns = socket.socket()\ns.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\ns.bind(('127.0.0.1', {port}))\ns.listen(16)\nwhile True:\n    c, _ = s.accept()\n    d = c.recv(3)\n    if d == b'\\x05\\x01\\x00':\n        c.sendall(b'\\x05\\x00')\n    c.close()\n"
            ),
            None => "import time\ntime.sleep(60)\n".to_string(),
        };
        let script_path = dir.join(format!("fake-{proxy_id}.py"));
        std::fs::write(&script_path, script).unwrap();
        let mut child = Command::new("python3")
            .args([
                &*script_path.to_string_lossy(),
                "sing-box",
                "run",
                "-c",
                &cfg_path.to_string_lossy(),
            ])
            .env("PROXYTOOL_DEPLOYMENT", deployment)
            .env("PROXYTOOL_PROXY_ID", proxy_id)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id();
        let start = process_start_time(pid).unwrap();
        if let Some(port) = listen_socks {
            for _ in 0..50 {
                if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        if let Ok(Some(_)) = child.try_wait() {
            panic!("假 sing-box 进程过早退出");
        }
        (child, start)
    }

    fn write_cfg(ctx: &Ctx, name: &str, node: &Node, port: u16) -> (std::path::PathBuf, String) {
        let settings = Settings::default();
        let cfg = generate_proxy_config(
            node,
            port,
            &settings.listen_addr,
            settings.effective_include(),
        )
        .unwrap();
        let digest = config_digest(&cfg);
        let path = ctx.paths.singbox_dir().join(format!("{name}.json"));
        let mut f = std::fs::File::create(&path).unwrap();
        f.write_all(serde_json::to_string(&cfg).unwrap().as_bytes())
            .unwrap();
        (path, digest)
    }

    #[tokio::test]
    async fn orphan_cleanup_never_kills_proxy_spawned_after_snapshot() {
        let ctx = test_ctx("orphan-race");
        let port_old = free_pair_port();
        let port_new = free_pair_port();
        let node = Node::new(
            "s",
            NodeType::Vless,
            "1.1.1.1",
            443,
            "vless://u@1.1.1.1:443",
        );
        let (old_cfg, _) = write_cfg(&ctx, "old-orphan", &node, port_old);
        let (new_cfg, _) = write_cfg(&ctx, "new-after", &node, port_new);

        let (mut old_child, old_start) = spawn_fake_singbox(
            &ctx.paths.singbox_dir(),
            &ctx.deployment,
            "p-old-orphan",
            &old_cfg,
            None,
        );
        let old_pid = old_child.id();

        // 在 READY=1 前采集只读快照
        let snapshot = collect_orphans(&ctx).await;

        // 模拟 READY=1 后新启动的 Proxy（不在 snapshot 内）
        let (mut new_child, new_start) = spawn_fake_singbox(
            &ctx.paths.singbox_dir(),
            &ctx.deployment,
            "p-new-live",
            &new_cfg,
            None,
        );
        let new_pid = new_child.id();

        execute_orphan_cleanup(&ctx, snapshot).await;
        let _ = old_child.wait();
        assert!(!pid_alive(old_pid, old_start), "启动前残留进程应被回收");
        assert!(
            pid_alive(new_pid, new_start),
            "Ready 后新启动的 Proxy 不得被异步残留清理误杀"
        );
        let _ = new_child.kill();
        let _ = new_child.wait();
    }

    #[tokio::test]
    async fn crash_recovery_takes_over_persistent_and_reaps_ephemeral() {
        let ctx = test_ctx("takeover");
        let port_p = free_pair_port();
        let port_e = free_pair_port();
        let mut node = Node::new(
            "s",
            NodeType::Vless,
            "1.1.1.1",
            443,
            "vless://u@1.1.1.1:443",
        );
        node.alive = true;
        node.delay_ms = 50;
        node.cc = Some("JP".into());
        ctx.replace_content(|st| st.nodes = vec![node.clone()])
            .await
            .unwrap();

        let p = new_proxy_record(
            new_proxy_id(),
            "default".into(),
            port_p,
            true,
            Some(node.id.clone()),
            ProxyPolicy::default(),
            chrono::Utc::now(),
        )
        .unwrap();
        ctx.upsert_proxy(&p).await.unwrap();

        let (p_cfg, p_digest) = write_cfg(&ctx, &p.proxy_id, &node, port_p);
        let (mut p_child, p_start) = spawn_fake_singbox(
            &ctx.paths.singbox_dir(),
            &ctx.deployment,
            &p.proxy_id,
            &p_cfg,
            Some(port_p),
        );
        let p_pid = p_child.id();
        ctx.set_running(&RunningProxy {
            proxy_id: p.proxy_id.clone(),
            port: port_p,
            node_id: node.id.clone(),
            pid: p_pid,
            process_start_time: p_start,
            config_path: p_cfg.to_string_lossy().into_owned(),
            config_digest: p_digest,
            log_path: String::new(),
            kind: ProxyKind::Persistent,
            started_at: None,
        })
        .await
        .unwrap();

        let ephem_id = format!("ephemeral-{port_e}");
        let (e_cfg, e_digest) = write_cfg(&ctx, &ephem_id, &node, port_e);
        let (mut e_child, e_start) = spawn_fake_singbox(
            &ctx.paths.singbox_dir(),
            &ctx.deployment,
            &ephem_id,
            &e_cfg,
            Some(port_e),
        );
        let e_pid = e_child.id();
        ctx.set_running(&RunningProxy {
            proxy_id: ephem_id.clone(),
            port: port_e,
            node_id: node.id.clone(),
            pid: e_pid,
            process_start_time: e_start,
            config_path: e_cfg.to_string_lossy().into_owned(),
            config_digest: e_digest,
            log_path: String::new(),
            kind: ProxyKind::Ephemeral,
            started_at: None,
        })
        .await
        .unwrap();

        let snapshot = collect_orphans(&ctx).await;
        execute_orphan_cleanup(&ctx, snapshot).await;
        let _ = e_child.wait();
        assert!(!pid_alive(e_pid, e_start), "崩溃遗留的临时 Proxy 应被回收");
        assert!(ctx.running_of(&ephem_id).await.is_none());

        let generation = ctx.slot(&p.proxy_id).await.generation();
        reconcile_proxy(&ctx, &p.proxy_id, generation, false)
            .await
            .unwrap();
        assert!(pid_alive(p_pid, p_start), "持久 Proxy 应原 PID 无中断接管");
        crate::watch::stop_watch(&ctx, &p.proxy_id).await;
        let _ = p_child.kill();
        let _ = p_child.wait();
    }

    #[tokio::test]
    async fn takeover_rejects_unlistening_process_even_with_matching_digest() {
        let ctx = test_ctx("unlistening");
        let port = free_pair_port();
        let mut node = Node::new(
            "s",
            NodeType::Vless,
            "1.1.1.1",
            443,
            "vless://u@1.1.1.1:443",
        );
        node.alive = true;
        ctx.replace_content(|st| st.nodes = vec![node.clone()])
            .await
            .unwrap();

        let p = new_proxy_record(
            new_proxy_id(),
            "default".into(),
            port,
            true,
            Some(node.id.clone()),
            ProxyPolicy::default(),
            chrono::Utc::now(),
        )
        .unwrap();
        ctx.upsert_proxy(&p).await.unwrap();
        let (cfg, digest) = write_cfg(&ctx, &p.proxy_id, &node, port);
        // 不监听 port：身份与摘要一致但未实际监听
        let (mut child, start) = spawn_fake_singbox(
            &ctx.paths.singbox_dir(),
            &ctx.deployment,
            &p.proxy_id,
            &cfg,
            None,
        );
        let pid = child.id();
        ctx.set_running(&RunningProxy {
            proxy_id: p.proxy_id.clone(),
            port,
            node_id: node.id.clone(),
            pid,
            process_start_time: start,
            config_path: cfg.to_string_lossy().into_owned(),
            config_digest: digest,
            log_path: String::new(),
            kind: ProxyKind::Persistent,
            started_at: None,
        })
        .await
        .unwrap();
        ctx.mark_orphans_cleaned();

        let generation = ctx.slot(&p.proxy_id).await.generation();
        // 未监听旧进程必须被拒绝接管并终止，而不是沿用旧 PID。
        let _ = reconcile_proxy(&ctx, &p.proxy_id, generation, false).await;
        assert!(!pid_alive(pid, start), "未监听端口的旧进程不得被接管");
        if let Some(new_row) = ctx.running_of(&p.proxy_id).await {
            assert_ne!(
                (new_row.pid, new_row.process_start_time),
                (pid, start),
                "不得继续保留未监听的旧运行态"
            );
            let _ = launch::stop_row(&ctx, &new_row).await;
        }
        let _ = child.wait();
        assert!(ctx.running_of(&p.proxy_id).await.is_none());
    }

    #[tokio::test]
    async fn policy_change_stops_violating_process_when_no_candidate_matches() {
        let ctx = test_ctx("policy-stop");
        let port = free_pair_port();
        let mut jp_node = Node::new(
            "s",
            NodeType::Vless,
            "1.1.1.1",
            443,
            "vless://u@1.1.1.1:443",
        );
        jp_node.alive = true;
        jp_node.cc = Some("JP".into());
        ctx.replace_content(|st| st.nodes = vec![jp_node.clone()])
            .await
            .unwrap();

        let policy = ProxyPolicy {
            countries: Some(vec!["US".into()]),
            ..ProxyPolicy::default()
        };
        let p = new_proxy_record(
            new_proxy_id(),
            "us-only".into(),
            port,
            true,
            Some(jp_node.id.clone()),
            policy,
            chrono::Utc::now(),
        )
        .unwrap();
        ctx.upsert_proxy(&p).await.unwrap();
        let (cfg, digest) = write_cfg(&ctx, &p.proxy_id, &jp_node, port);
        let (mut child, start) = spawn_fake_singbox(
            &ctx.paths.singbox_dir(),
            &ctx.deployment,
            &p.proxy_id,
            &cfg,
            Some(port),
        );
        let pid = child.id();
        ctx.set_running(&RunningProxy {
            proxy_id: p.proxy_id.clone(),
            port,
            node_id: jp_node.id.clone(),
            pid,
            process_start_time: start,
            config_path: cfg.to_string_lossy().into_owned(),
            config_digest: digest,
            log_path: String::new(),
            kind: ProxyKind::Persistent,
            started_at: None,
        })
        .await
        .unwrap();

        let generation = ctx.slot(&p.proxy_id).await.generation();
        let err = reconcile_proxy(&ctx, &p.proxy_id, generation, false)
            .await
            .unwrap_err();
        assert!(matches!(err, ReconcileError::NoCandidate(_)));
        let _ = child.wait();
        assert!(!pid_alive(pid, start), "策略违规的旧进程必须停止");
        assert!(ctx.running_of(&p.proxy_id).await.is_none());
    }

    #[tokio::test]
    async fn unknown_measurement_keeps_active_node_but_denied_beats_unknown() {
        let ctx = test_ctx("unknown-vs-denied");
        let port = free_pair_port();
        // 订阅合法但国家未知（模拟测量失效）
        let mut unknown_node = Node::new(
            "allowed",
            NodeType::Vless,
            "1.1.1.1",
            443,
            "vless://u@1.1.1.1:443",
        );
        unknown_node.invalidate_measurement();
        ctx.replace_content(|st| st.nodes = vec![unknown_node.clone()])
            .await
            .unwrap();

        let p = new_proxy_record(
            new_proxy_id(),
            "jp-keep".into(),
            port,
            true,
            Some(unknown_node.id.clone()),
            ProxyPolicy {
                subscriptions: Some(vec!["allowed".into()]),
                countries: Some(vec!["JP".into()]),
                ..ProxyPolicy::default()
            },
            chrono::Utc::now(),
        )
        .unwrap();
        ctx.upsert_proxy(&p).await.unwrap();
        let (cfg, digest) = write_cfg(&ctx, &p.proxy_id, &unknown_node, port);
        let (mut child, start) = spawn_fake_singbox(
            &ctx.paths.singbox_dir(),
            &ctx.deployment,
            &p.proxy_id,
            &cfg,
            Some(port),
        );
        let pid = child.id();
        ctx.set_running(&RunningProxy {
            proxy_id: p.proxy_id.clone(),
            port,
            node_id: unknown_node.id.clone(),
            pid,
            process_start_time: start,
            config_path: cfg.to_string_lossy().into_owned(),
            config_digest: digest,
            log_path: String::new(),
            kind: ProxyKind::Persistent,
            started_at: None,
        })
        .await
        .unwrap();
        let generation = ctx.slot(&p.proxy_id).await.generation();

        // F205：仅因测量失效而未知时，TolerateActive 必须保留现役进程并登记看护
        reconcile_proxy_with_policy(
            &ctx,
            &p.proxy_id,
            generation,
            false,
            UnknownPolicy::TolerateActive,
        )
        .await
        .unwrap();
        assert!(pid_alive(pid, start), "测量未知不得误停现役节点");
        assert!(ctx.running_of(&p.proxy_id).await.is_some());

        // F206：国家未知但订阅已违规时（Denied 优先于 Unknown），即使 TolerateActive 也必须停止
        let mut denied_node = unknown_node.clone();
        denied_node.sub = "other".into();
        denied_node.sources = vec!["other".into()];
        ctx.replace_content(|st| st.nodes = vec![denied_node])
            .await
            .unwrap();
        let err = reconcile_proxy_with_policy(
            &ctx,
            &p.proxy_id,
            generation,
            false,
            UnknownPolicy::TolerateActive,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, ReconcileError::NoCandidate(_)));
        let _ = child.wait();
        assert!(!pid_alive(pid, start), "明确策略违规必须优先于未知并停机");
        assert!(ctx.running_of(&p.proxy_id).await.is_none());
        crate::watch::stop_watch(&ctx, &p.proxy_id).await;
    }

    #[tokio::test]
    async fn active_country_change_stops_unverified_unknown_node() {
        let ctx = test_ctx("country-strict");
        let port = free_pair_port();
        let mut unknown_node = Node::new(
            "allowed",
            NodeType::Vless,
            "1.1.1.1",
            443,
            "vless://u@1.1.1.1:443",
        );
        unknown_node.invalidate_measurement();
        ctx.replace_content(|st| st.nodes = vec![unknown_node.clone()])
            .await
            .unwrap();

        let p = new_proxy_record(
            new_proxy_id(),
            "jp-new".into(),
            port,
            true,
            Some(unknown_node.id.clone()),
            ProxyPolicy {
                countries: Some(vec!["JP".into()]),
                ..ProxyPolicy::default()
            },
            chrono::Utc::now(),
        )
        .unwrap();
        ctx.upsert_proxy(&p).await.unwrap();
        let (cfg, digest) = write_cfg(&ctx, &p.proxy_id, &unknown_node, port);
        let (mut child, start) = spawn_fake_singbox(
            &ctx.paths.singbox_dir(),
            &ctx.deployment,
            &p.proxy_id,
            &cfg,
            Some(port),
        );
        let pid = child.id();
        ctx.set_running(&RunningProxy {
            proxy_id: p.proxy_id.clone(),
            port,
            node_id: unknown_node.id.clone(),
            pid,
            process_start_time: start,
            config_path: cfg.to_string_lossy().into_owned(),
            config_digest: digest,
            log_path: String::new(),
            kind: ProxyKind::Persistent,
            started_at: None,
        })
        .await
        .unwrap();
        let generation = ctx.slot(&p.proxy_id).await.generation();

        // 主动修改国家约束时（DenyUnverified），无法证实满足约束的现役节点必须停止
        let err = reconcile_proxy_with_policy(
            &ctx,
            &p.proxy_id,
            generation,
            false,
            UnknownPolicy::DenyUnverified,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, ReconcileError::NoCandidate(_)));
        let _ = child.wait();
        assert!(!pid_alive(pid, start), "新国家约束下未证实节点不得继续运行");
        assert!(ctx.running_of(&p.proxy_id).await.is_none());
    }
}
