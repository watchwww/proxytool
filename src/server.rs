use anyhow::{Result, anyhow};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch as tokio_watch;

use crate::cmd;
use crate::ctx::{self, Ctx};
use crate::flow;
use crate::model::WatchConfig;
use crate::probe;
use crate::rpc::{self, JobIdArgs, Req, Resp, WatchArgs, WatchStopArgs};
use crate::store;
use crate::watch;

/// proxytool serve 入口：默认后台分叉（立即返回），--foreground 前台调试，--stop 停止
pub async fn serve(foreground: bool, stop: bool, _subs: Option<String>) -> Result<()> {
    if stop {
        return stop_server().await;
    }
    if !foreground && store::managed_mode() {
        return Err(anyhow!(
            "proxytool 由 systemd 托管（proxytool-server.service），禁止自动拉起后台 server；请使用 systemctl status/start proxytool-server.service"
        ));
    }
    if foreground {
        return run_foreground().await;
    }
    spawn_detached()
}

/// server.stop 直连（不自动拉起）
async fn stop_server() -> Result<()> {
    match client_call("server.stop", Value::Null).await {
        Ok(r) if r.ok => {
            println!("server 已停止");
            Ok(())
        }
        Ok(r) => Err(anyhow!(
            r.error.unwrap_or_else(|| "server.stop 失败".into())
        )),
        Err(_) => Err(anyhow!("server 未运行（socket 不存在或无响应）")),
    }
}

async fn client_call(cmd: &str, args: Value) -> Result<Resp> {
    crate::client::call_direct(cmd, args).await
}

/// 后台分叉 serve：独立进程组，输出进 serve-*.log（serve 默认路径与 CLI 自动拉起共用）
pub fn spawn_detached() -> Result<()> {
    use std::os::unix::process::CommandExt;
    let exe = std::env::current_exe()?;
    let dir = store::data_dir();
    std::fs::create_dir_all(&dir).ok();
    // 固定名 + truncate：serve 日志始终只有一个，重启即清空（否则 client 从 0 增量读会回显旧内容）
    let log = store::serve_log_path();
    let f = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&log)?;
    let fe = f.try_clone()?;
    let child = std::process::Command::new(exe)
        .args(["serve", "--foreground"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::from(f))
        .stderr(std::process::Stdio::from(fe))
        .process_group(0)
        .spawn()
        .map_err(|e| anyhow!("后台启动 serve 失败: {e}"))?;
    println!(
        "serve 已后台启动 pid={} 日志={}（tail -f 跟踪）",
        child.id(),
        log.display()
    );
    Ok(())
}

/// 从 /etc/group 查找组 gid（托管服务仅需本地系统组）
fn group_gid(name: &str) -> Option<u32> {
    let text = std::fs::read_to_string("/etc/group").ok()?;
    text.lines().find_map(|line| {
        let mut it = line.split(':');
        let group_name = it.next()?;
        let _passwd = it.next()?;
        let gid = it.next()?;
        (group_name == name)
            .then(|| gid.parse::<u32>().ok())
            .flatten()
    })
}

/// 托管模式下把 socket 设为 0660 并改属客户端访问组（目录由 systemd RuntimeDirectory 提供）
fn apply_socket_permissions(path: &std::path::Path) -> Result<()> {
    let Some(group) = std::env::var_os("PROXYTOOL_SOCKET_GROUP") else {
        return Ok(());
    };
    let group = group.to_string_lossy();
    let group = group.trim();
    if group.is_empty() {
        return Ok(());
    }
    let gid = group_gid(group).ok_or_else(|| anyhow!("找不到 socket 访问组：{group}"))?;
    std::os::unix::fs::chown(path, None, Some(gid))?;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    Ok(())
}

async fn bind_socket() -> Result<UnixListener> {
    let path = store::socket_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if path.exists() {
        if UnixStream::connect(&path).await.is_ok() {
            return Err(anyhow!("server 已在运行（socket {}）", path.display()));
        }
        // socket 残留但无响应：清掉重建
        let _ = std::fs::remove_file(&path);
    }
    let listener = UnixListener::bind(&path)?;
    apply_socket_permissions(&path)?;
    Ok(listener)
}

/// 只读 RPC 返回的状态剥离节点凭证（凭证仅在显式 export 时经 export.get 返回）
fn sanitize_state(mut st: crate::model::AppState) -> crate::model::AppState {
    for node in &mut st.nodes {
        node.cred.clear();
    }
    st
}

/// 读取 job 日志增量片段（路径仅来自 ctx.jobs 内部登记，不接受客户端任意路径）
fn read_job_log(
    path: &std::path::Path,
    offset: u64,
    limit: usize,
) -> std::io::Result<(String, u64, bool)> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = std::fs::File::open(path)?;
    let len = file.metadata()?.len();
    let start = offset.min(len);
    file.seek(SeekFrom::Start(start))?;
    let limit = limit.clamp(1, 1024 * 1024);
    let to_read = (len - start).min(limit as u64);
    let mut buf = vec![0u8; usize::try_from(to_read).unwrap_or(0)];
    file.read_exact(&mut buf)?;
    let next = start + to_read;
    Ok((String::from_utf8_lossy(&buf).into_owned(), next, next < len))
}

async fn run_foreground() -> Result<()> {
    // 托管标记存在时，server 只能以标记指定的服务用户运行，防止普通用户通过自定义路径启动第二业务所有者
    if store::managed_mode()
        && let Some(user) = store::managed_service_user()
    {
        let expected =
            store::user_uid(&user).ok_or_else(|| anyhow!("托管标记用户不存在：{user}"))?;
        let actual = store::effective_uid().ok_or_else(|| anyhow!("无法读取当前进程 UID"))?;
        if actual != expected {
            return Err(anyhow!(
                "托管模式下 server 只能以 {user}(uid={expected}) 运行，当前有效 uid={actual}"
            ));
        }
    }
    let (shutdown_tx, mut shutdown_rx) = tokio_watch::channel(false);
    let listener = bind_socket().await?;
    // 先由主线程完成 DB 初始化（journal_mode/schema），writer 线程再开连接，避免并发 PRAGMA 竞争
    let mut st = store::load_state()?;
    st.settings = crate::config::load_or_create()?;
    // 启动期回收孤儿：单实例保证下无其他活 server，此时本进程尚无子进程；
    // 跳过 running 表存活 pid（交给下方 adopt_running 重新接管），只杀无主 sing-box 孤儿
    let live_pids: std::collections::HashSet<u32> = st
        .running
        .iter()
        .filter(|r| r.pid != 0 && crate::run::is_pid_alive(r.pid))
        .map(|r| r.pid)
        .collect();
    crate::run::reap_stray_singboxes(&store::data_dir(), &live_pids);
    let db = crate::db::spawn_writer()?;
    let ctx = Arc::new(Ctx {
        state: Arc::new(tokio::sync::RwLock::new(st)),
        db,
        jobs: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
        job_seq: std::sync::atomic::AtomicU64::new(0),
        watches: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
        refresh: tokio::sync::Mutex::new(None),
        port_locks: ctx::PortLocks::default(),
        local_ip: tokio::sync::Mutex::new(None),
        write_mu: tokio::sync::Mutex::new(()),
    });
    // re-adopt：running 存活条目按 meta watch 配置恢复看护
    watch::adopt_running(&ctx).await;
    let updates = tokio::spawn(crate::recovery::periodic_updates(ctx.clone()));
    ctx.set_meta("server.pid", Some(std::process::id().to_string()))
        .await?;
    println!(
        "serve 已就绪 socket={} pid={}（所有写命令经此单写者执行）",
        store::socket_path().display(),
        std::process::id()
    );
    let ctx_acc = ctx.clone();
    let tx_acc = shutdown_tx.clone();
    let accept_loop = async move {
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    let c = ctx_acc.clone();
                    let tx = tx_acc.clone();
                    tokio::spawn(handle_conn(c, tx, stream));
                }
                Err(e) => eprintln!("accept 失败: {e}"),
            }
        }
    };
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("注册 SIGTERM 失败");
    let mut sighup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        .expect("注册 SIGHUP 失败");
    tokio::select! {
        _ = accept_loop => {}
        _ = tokio::signal::ctrl_c() => {}
        _ = sigterm.recv() => { eprintln!("serve 收到 SIGTERM"); }
        _ = sighup.recv() => { eprintln!("serve 收到 SIGHUP：当前语义等同停机（reload 未支持）"); }
        _ = shutdown_rx.changed() => {}
    }
    updates.abort();
    teardown(ctx).await;
    Ok(())
}

/// 响应之后执行的副作用
#[derive(PartialEq)]
enum Action {
    Shutdown,
}

async fn handle_conn(ctx: Arc<Ctx>, shutdown: tokio_watch::Sender<bool>, stream: UnixStream) {
    let (rd, mut wr) = stream.into_split();
    let mut lines = BufReader::new(rd).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        let (resp, action) = match serde_json::from_str::<Req>(&line) {
            Ok(req) => Box::pin(dispatch(&ctx, &req)).await,
            Err(e) => (Resp::err(format!("请求解析失败: {e}")), None),
        };
        let mut out = serde_json::to_string(&resp)
            .unwrap_or_else(|_| r#"{"ok":false,"error":"resp 序列化失败"}"#.to_string());
        out.push('\n');
        if wr.write_all(out.as_bytes()).await.is_err() {
            break;
        }
        if action == Some(Action::Shutdown) {
            let _ = shutdown.send(true);
            break;
        }
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "RPC 路由分发，每种命令一个 match arm，拆分增加跳转成本"
)]
async fn dispatch(ctx: &Arc<Ctx>, req: &Req) -> (Resp, Option<Action>) {
    match req.cmd.as_str() {
        "ping" => (Resp::ok(serde_json::json!({"pong": true})), None),
        "server.stop" => (Resp::ok(Value::Null), Some(Action::Shutdown)),
        "state.get" => match serde_json::to_value(sanitize_state(ctx.snapshot().await)) {
            Ok(v) => (Resp::ok(v), None),
            Err(e) => (Resp::err(format!("状态序列化失败: {e}")), None),
        },
        "export.get" => match serde_json::to_value(ctx.snapshot().await.nodes) {
            Ok(v) => (Resp::ok(v), None),
            Err(e) => (Resp::err(format!("节点序列化失败: {e}")), None),
        },
        "settings.get" => match serde_json::to_value(ctx.settings().await) {
            Ok(v) => (Resp::ok(v), None),
            Err(e) => (Resp::err(format!("配置序列化失败: {e}")), None),
        },
        "sub.list" => {
            let Ok(p) = serde_json::from_value::<rpc::SubsListParams>(req.args.clone()) else {
                return (Resp::err("参数解析失败"), None);
            };
            let path = match store::resolve_subs_arg(p.subs) {
                Ok(path) => path,
                Err(e) => return (Resp::err(format!("{e:#}")), None),
            };
            match store::load_subs_config(&path) {
                Ok(subs) => {
                    let st = ctx.snapshot().await;
                    let list: Vec<Value> = subs
                        .into_iter()
                        .map(|(name, url)| {
                            let updated_at = st
                                .subs
                                .iter()
                                .find(|s| s.name == name)
                                .and_then(|s| s.updated_at);
                            serde_json::json!({
                                "name": name,
                                "url": url,
                                "updated_at": updated_at,
                            })
                        })
                        .collect();
                    (Resp::ok(Value::Array(list)), None)
                }
                Err(e) => (Resp::err(format!("读取订阅清单失败: {e:#}")), None),
            }
        }
        "job.log" => {
            let Ok(a) = serde_json::from_value::<rpc::JobLogArgs>(req.args.clone()) else {
                return (Resp::err("job_id 缺失"), None);
            };
            let (log, running) = {
                let jobs = ctx.jobs.lock().await;
                match jobs.get(&a.job_id) {
                    Some(j) => (j.log.clone(), j.running),
                    None => return (Resp::err(format!("job {} 不存在", a.job_id)), None),
                }
            };
            let limit = if a.limit == 0 { 65536 } else { a.limit };
            match read_job_log(&log, a.offset, limit) {
                Ok((content, next_offset, more)) => (
                    Resp::ok(serde_json::json!({
                        "content": content,
                        "next_offset": next_offset,
                        "more": more,
                        "finished": !running,
                    })),
                    None,
                ),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (
                    Resp::ok(serde_json::json!({
                        "content": "",
                        "next_offset": a.offset,
                        "more": false,
                        "finished": !running,
                    })),
                    None,
                ),
                Err(e) => (Resp::err(format!("读取 job 日志失败: {e}")), None),
            }
        }
        "job.status" => {
            let Ok(a) = serde_json::from_value::<JobIdArgs>(req.args.clone()) else {
                return (Resp::err("job_id 缺失"), None);
            };
            let jobs = ctx.jobs.lock().await;
            jobs.get(&a.job_id).map_or_else(
                || (Resp::err(format!("job {} 不存在", a.job_id)), None),
                |j| {
                    (
                        Resp::ok(serde_json::json!({
                            "running": j.running,
                            "ok": j.ok,
                            "error": j.error,
                            "log": j.log,
                        })),
                        None,
                    )
                },
            )
        }
        "watch.start" => {
            let Ok(a) = serde_json::from_value::<WatchArgs>(req.args.clone()) else {
                return (Resp::err("watch 参数缺失"), None);
            };
            let cfg = WatchConfig {
                filter: a.filter,
                // 与探测/测速统一：CLI 指定优先，否则取运行期配置（同成效的前提）
                verify_url: match a.probe_url {
                    Some(u) => u,
                    None => ctx.settings().await.probe_url,
                },
                ..WatchConfig::default()
            };
            match watch::start_watch(ctx, a.port, cfg).await {
                Ok(()) => (Resp::ok(Value::Null), None),
                Err(e) => (Resp::err(format!("{e:#}")), None),
            }
        }
        "watch.stop" => {
            let Ok(a) = serde_json::from_value::<WatchStopArgs>(req.args.clone()) else {
                return (Resp::err("port 缺失"), None);
            };
            match watch::stop_watch(ctx, a.port).await {
                Ok(()) => (Resp::ok(Value::Null), None),
                Err(e) => (Resp::err(format!("{e:#}")), None),
            }
        }
        "sub.update" => {
            let Ok(p) = serde_json::from_value::<rpc::SubUpdateParams>(req.args.clone()) else {
                return (Resp::err("参数解析失败"), None);
            };
            let path = match store::resolve_subs_arg(p.subs.clone()) {
                Ok(path) => path,
                Err(e) => return (Resp::err(format!("{e:#}")), None),
            };
            let c = ctx.clone();
            job_resp(ctx.clone(), "sub.update", async move {
                flow::sub_update(&c, &path, p.name).await
            })
            .await
        }
        "test" => {
            let Ok(p) = serde_json::from_value::<rpc::TestParams>(req.args.clone()) else {
                return (Resp::err("参数解析失败"), None);
            };
            let c = ctx.clone();
            job_resp(ctx.clone(), "test", async move {
                flow::test(
                    &c,
                    &p.mode,
                    p.concurrency,
                    p.timeout,
                    p.with_ipinfo,
                    p.filter,
                    p.top,
                )
                .await
            })
            .await
        }
        "prune" => {
            let Ok(p) = serde_json::from_value::<rpc::PruneParams>(req.args.clone()) else {
                return (Resp::err("参数解析失败"), None);
            };
            let c = ctx.clone();
            job_resp(ctx.clone(), "prune", async move {
                flow::prune(
                    &c,
                    p.delay_threshold,
                    p.keep_top,
                    p.dedup_endpoint,
                    p.invalid,
                    p.drop_dead,
                )
                .await
            })
            .await
        }
        "probe" => {
            let Ok(p) = serde_json::from_value::<rpc::ProbeParams>(req.args.clone()) else {
                return (Resp::err("参数解析失败"), None);
            };
            let c = ctx.clone();
            job_resp(
                ctx.clone(),
                "probe",
                async move { probe::probe(&c, &p).await },
            )
            .await
        }
        "auto" => {
            let Ok(mut p) = serde_json::from_value::<rpc::AutoParams>(req.args.clone()) else {
                return (Resp::err("参数解析失败"), None);
            };
            match store::resolve_subs_arg(p.subs.clone()) {
                Ok(path) => p.subs = Some(path.to_string_lossy().into_owned()),
                Err(e) => return (Resp::err(format!("{e:#}")), None),
            }
            let c = ctx.clone();
            job_resp(ctx.clone(), "auto", async move { cmd::auto(&c, p).await }).await
        }
        "run" => {
            let Ok(p) = serde_json::from_value::<rpc::RunParams>(req.args.clone()) else {
                return (Resp::err("参数解析失败"), None);
            };
            let c = ctx.clone();
            job_resp(ctx.clone(), "run", async move { cmd::run(&c, p).await }).await
        }
        "stop" => {
            let Ok(p) = serde_json::from_value::<rpc::StopParams>(req.args.clone()) else {
                return (Resp::err("参数解析失败"), None);
            };
            let c = ctx.clone();
            job_resp(ctx.clone(), "stop", async move {
                cmd::stop(&c, p.port, p.all).await
            })
            .await
        }
        "switch" => {
            let Ok(p) = serde_json::from_value::<rpc::SwitchParams>(req.args.clone()) else {
                return (Resp::err("参数解析失败"), None);
            };
            let c = ctx.clone();
            job_resp(ctx.clone(), "switch", async move {
                cmd::switch_cmd(&c, p.which, p.port, p.all, p.no_restart).await
            })
            .await
        }
        "ipinfo" => {
            let Ok(p) = serde_json::from_value::<rpc::IpinfoParams>(req.args.clone()) else {
                return (Resp::err("参数解析失败"), None);
            };
            let c = ctx.clone();
            job_resp(ctx.clone(), "ipinfo", async move {
                flow::ipinfo(&c, p.concurrency).await
            })
            .await
        }
        other => (
            Resp::err(format!("未知命令: {other}（协议 v{}）", req.v)),
            None,
        ),
    }
}

async fn job_resp<F>(ctx: Arc<Ctx>, kind: &str, fut: F) -> (Resp, Option<Action>)
where
    F: std::future::Future<Output = Result<()>> + Send + 'static,
{
    match ctx::spawn_job(ctx, kind, fut).await {
        Ok((id, log)) => (
            Resp::ok(serde_json::json!({ "job_id": id, "log": log })),
            None,
        ),
        Err(e) => (Resp::err(format!("{e:#}")), None),
    }
}

/// 退出收尾：停看护与 job，杀全部托管代理，清 socket 与 meta
async fn teardown(ctx: Arc<Ctx>) {
    println!("serve 正在退出...");
    for (port, h) in ctx.watches.lock().await.drain() {
        h.abort();
        let _ = ctx.set_meta(&crate::model::watch_key(port), None).await;
        let _ = ctx
            .set_meta(&crate::model::watch_status_key(port), None)
            .await;
    }
    for j in ctx.jobs.lock().await.values_mut() {
        if j.running
            && let Some(h) = j.handle.take()
        {
            h.abort();
        }
    }
    let st = ctx.snapshot().await;
    let ports: Vec<u16> = st.running.iter().map(|r| r.port).collect();
    for r in &st.running {
        if r.pid != 0 && crate::run::is_pid_alive(r.pid) {
            let _ = crate::run::kill_pid(r.pid, false);
        }
    }
    if !ports.is_empty() {
        let _ = crate::run::wait_for_ports_free(&ports, 3000).await;
    }
    let _ = ctx.remove_running(&ports).await;
    let _ = ctx.set_meta("server.pid", None).await;
    let _ = std::fs::remove_file(store::socket_path());
    println!("serve 已退出");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sanitize_state_strips_credentials() {
        let mut st = crate::model::AppState::default();
        let mut n = crate::model::Node::new(
            "s",
            crate::model::NodeType::Vless,
            "1.1.1.1",
            443,
            "vless://secret@1.1.1.1:443#x",
        );
        n.cred = "vless://secret@1.1.1.1:443#x".into();
        st.nodes.push(n);
        let sanitized = sanitize_state(st);
        assert!(sanitized.nodes[0].cred.is_empty());
    }

    #[test]
    fn test_read_job_log_chunks_and_offset_bounds() {
        let path =
            std::env::temp_dir().join(format!("proxytool-joblog-test-{}", std::process::id()));
        std::fs::write(&path, b"hello world").unwrap();
        let (content, next, more) = read_job_log(&path, 0, 5).unwrap();
        assert_eq!(content, "hello");
        assert_eq!(next, 5);
        assert!(more);
        let (content, next, more) = read_job_log(&path, 5, 100).unwrap();
        assert_eq!(content, " world");
        assert_eq!(next, 11);
        assert!(!more);
        let (content, next, more) = read_job_log(&path, 999, 10).unwrap();
        assert!(content.is_empty());
        assert_eq!(next, 11);
        assert!(!more);
        let _ = std::fs::remove_file(&path);
    }
}
