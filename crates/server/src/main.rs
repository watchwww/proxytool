mod cmd;
mod ctx;
mod flow;
mod ipinfo;
mod joblog;
mod launch;
mod probe;
mod reconcile;
mod recovery;
mod rpc;
mod sub;
mod tester;
mod watch;

use std::fs;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use anyhow::{Result, anyhow, bail};
use tokio::net::{UnixListener, UnixStream};

use proxytool_core::deployment::{Paths, current_deployment};

use crate::ctx::Ctx;

/// 部署所有权锁：同一部署同一时刻只允许一个 Server 运行；进程退出自动释放。
struct DeploymentLock {
    _file: fs::File,
}

fn acquire_deployment_lock(paths: &Paths) -> Result<DeploymentLock> {
    fs::create_dir_all(&paths.data_dir)?;
    let path = paths.data_dir.join("server.lock");
    let mut file = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(&path)?;
    // SAFETY: fd 来自有效 File，flock 不涉及内存安全。
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::WouldBlock {
            bail!(
                "部署 {} 已有 Server 运行（部署锁 {} 被占用），拒绝重复启动",
                paths.deployment,
                path.display()
            );
        }
        return Err(anyhow!("获取部署锁 {} 失败：{err}", path.display()));
    }
    use std::io::{Seek, SeekFrom, Write};
    let _ = file.set_len(0);
    let _ = file.seek(SeekFrom::Start(0));
    let _ = writeln!(file, "{}", std::process::id());
    Ok(DeploymentLock { _file: file })
}

fn group_gid(name: &str) -> Option<u32> {
    let text = fs::read_to_string("/etc/group").ok()?;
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

fn apply_socket_permissions(path: &Path) -> Result<()> {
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
    fs::set_permissions(path, fs::Permissions::from_mode(0o660))?;
    Ok(())
}

async fn bind_socket(path: &Path) -> Result<UnixListener> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    if path.exists() {
        if UnixStream::connect(path).await.is_ok() {
            bail!("socket {} 已被其他进程占用", path.display());
        }
        fs::remove_file(path)?;
    }
    let listener = UnixListener::bind(path)?;
    if let Err(e) = apply_socket_permissions(path) {
        let _ = fs::remove_file(path);
        return Err(e);
    }
    Ok(listener)
}

fn notify_target_from_env() -> Option<String> {
    std::env::var("NOTIFY_SOCKET")
        .ok()
        .filter(|s| !s.is_empty())
}

/// 向 `NOTIFY_SOCKET` 发送 sd_notify 消息；无路径返回 Ok(false)，按约定忽略。
fn send_notify_raw(target: Option<&str>, msg: &str) -> Result<bool> {
    let Some(target) = target.filter(|s| !s.is_empty()) else {
        return Ok(false);
    };
    // 使用 libc 直接发送，同时支持文件系统路径与 Linux 抽象命名空间（@ 前缀）
    let (bytes, abstract_ns) = if let Some(rest) = target.strip_prefix('@') {
        (rest.as_bytes().to_vec(), true)
    } else {
        (target.as_bytes().to_vec(), false)
    };
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let offset = std::mem::offset_of!(libc::sockaddr_un, sun_path);
    let need = bytes.len() + usize::from(abstract_ns);
    if need >= addr.sun_path.len() {
        bail!("NOTIFY_SOCKET 路径过长");
    }
    if abstract_ns {
        for (i, b) in bytes.iter().enumerate() {
            addr.sun_path[i + 1] = *b as libc::c_char;
        }
    } else {
        for (i, b) in bytes.iter().enumerate() {
            addr.sun_path[i] = *b as libc::c_char;
        }
    }
    // 抽象命名空间套接字地址不包含结尾 NUL，否则 Linux 会匹配到带 \0 后缀的错误地址
    let len = if abstract_ns {
        (offset + need) as libc::socklen_t
    } else {
        (offset + need + 1) as libc::socklen_t
    };
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: fd 有效，addr 已按目标路径填充，msg 指针与长度由 Rust 保证有效。
    let n = unsafe {
        libc::sendto(
            fd,
            msg.as_ptr().cast(),
            msg.len(),
            0,
            (&addr as *const libc::sockaddr_un).cast(),
            len,
        )
    };
    let err = if n < 0 {
        Some(std::io::Error::last_os_error())
    } else {
        None
    };
    // SAFETY: fd 由本函数创建，只关闭一次。
    unsafe { libc::close(fd) };
    if let Some(e) = err {
        return Err(e.into());
    }
    Ok(true)
}

fn notify_from_env(msg: &str) {
    let target = notify_target_from_env();
    if let Err(e) = send_notify_raw(target.as_deref(), msg) {
        eprintln!("发送 sd_notify({msg}) 失败：{e}");
    }
}

async fn recover_persistent(ctx: Arc<Ctx>, proxy_id: String) {
    let slot = ctx.slot(&proxy_id).await;
    let generation = slot.generation.fetch_add(1, Ordering::SeqCst) + 1;
    if let Err(e) = reconcile::reconcile_proxy(&ctx, &proxy_id, generation, false).await {
        say!("启动恢复 Proxy {proxy_id} 失败：{e}");
        let still_enabled = ctx
            .state
            .read()
            .await
            .proxies
            .iter()
            .any(|p| p.proxy_id == proxy_id && p.enabled);
        if still_enabled && !ctx.is_shutting_down() {
            watch::start_watch(&ctx, &proxy_id).await;
        }
    }
}

async fn register_startup_tasks(
    ctx: &Arc<Ctx>,
) -> (
    tokio::task::JoinHandle<()>,
    Vec<tokio::task::JoinHandle<()>>,
) {
    let updates = tokio::spawn(recovery::periodic_updates(ctx.clone()));
    let enabled: Vec<String> = ctx
        .snapshot()
        .await
        .proxies
        .iter()
        .filter(|p| p.enabled)
        .map(|p| p.proxy_id.clone())
        .collect();
    let mut recoveries = Vec::with_capacity(enabled.len());
    for proxy_id in enabled {
        let c = ctx.clone();
        recoveries.push(tokio::spawn(async move {
            recover_persistent(c, proxy_id).await;
        }));
    }
    (updates, recoveries)
}

async fn shutdown(ctx: &Arc<Ctx>, socket: &Path) {
    ctx.begin_shutdown();
    notify_from_env("STOPPING=1");
    // 先停看护与批量任务，避免退出清理期间并发拉起或改写 running
    let watch_ids: Vec<String> = ctx.watches.lock().await.keys().cloned().collect();
    for id in watch_ids {
        watch::stop_watch(ctx, &id).await;
    }
    let job_handles: Vec<_> = {
        let mut jobs = ctx.jobs.lock().expect("jobs lock poisoned");
        jobs.values_mut().filter_map(|j| j.handle.take()).collect()
    };
    for h in job_handles {
        h.abort();
    }
    let rows = ctx.snapshot().await.running;
    for row in rows {
        if let Err(e) = launch::stop_row(ctx, &row).await {
            say!("退出清理 Proxy {} 失败：{e:#}", row.proxy_id);
        }
    }
    for e in ctx.ephemeral_list().await {
        ctx.ephemeral_remove(&e.proxy_id).await;
    }
    let _ = fs::remove_file(socket);
}

async fn run_server() -> Result<()> {
    let deployment = current_deployment()?;
    let paths = Paths::from_env(&deployment)?;
    let _lock = acquire_deployment_lock(&paths)?;
    let ctx = Ctx::open(paths.clone())?;
    // 在开放 RPC 与发 READY=1 之前仅做快速只读快照，防止异步清理误杀 Ready 后新建的 Proxy。
    let orphan_snapshot = reconcile::collect_orphans(&ctx).await;

    let socket_path = ctx.paths.socket.clone();
    let listener = bind_socket(&socket_path).await?;
    let ctx_accept = ctx.clone();
    let accept_task = tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    let c = ctx_accept.clone();
                    tokio::spawn(async move { rpc::handle_conn(c, stream).await });
                }
                Err(e) => eprintln!("accept 失败：{e}"),
            }
        }
    });

    // 控制面已可用且已登记对账/清理任务：通知 Ready 后异步清理残留与恢复持久 Proxy
    let orphan_ctx = ctx.clone();
    let orphan_task = tokio::spawn(async move {
        reconcile::execute_orphan_cleanup(&orphan_ctx, orphan_snapshot).await;
    });
    let (updates, recoveries) = register_startup_tasks(&ctx).await;
    notify_from_env("READY=1");
    say!(
        "proxytool-server 就绪 deployment={} pid={} socket={} db={}",
        deployment,
        std::process::id(),
        socket_path.display(),
        ctx.paths.db_path().display()
    );

    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut sighup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = sigterm.recv() => { say!("收到 SIGTERM，准备退出"); }
        _ = sighup.recv() => { say!("收到 SIGHUP，准备退出"); }
    }
    ctx.begin_shutdown();
    accept_task.abort();
    updates.abort();
    orphan_task.abort();
    for h in recoveries {
        h.abort();
    }
    ctx.mark_orphans_cleaned();
    shutdown(&ctx, &socket_path).await;
    Ok(())
}

#[tokio::main]
async fn main() {
    if std::env::args().nth(1).as_deref() == Some("--version") {
        println!("proxytool-server {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();
    if let Err(e) = run_server().await {
        eprintln!("proxytool-server 启动失败：{e:#}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn temp_root(tag: &str) -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!(
            "proxytool-main-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        root
    }

    #[test]
    fn deployment_lock_is_exclusive_and_released_on_drop() {
        let root = temp_root("lock");
        let paths = Paths::under_root(&root, "main").unwrap();
        let lock = acquire_deployment_lock(&paths).unwrap();
        let err = acquire_deployment_lock(&paths).err().unwrap().to_string();
        assert!(err.contains("已有 Server 运行"));
        drop(lock);
        let _again = acquire_deployment_lock(&paths).unwrap();
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn notify_ignores_missing_socket_and_sends_when_present() {
        assert!(!send_notify_raw(None, "READY=1").unwrap());
        assert!(!send_notify_raw(Some(""), "READY=1").unwrap());
        let root = temp_root("notify");
        let path = root.join("notify.sock");
        let listener = std::os::unix::net::UnixDatagram::bind(&path).unwrap();
        listener
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        assert!(send_notify_raw(Some(path.to_str().unwrap()), "READY=1").unwrap());
        let mut buf = [0u8; 64];
        let n = listener.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"READY=1");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn notify_supports_linux_abstract_socket() {
        use std::os::linux::net::SocketAddrExt;
        use std::os::unix::net::SocketAddr;
        let name = format!("proxytool-notify-{}", std::process::id());
        let addr = SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
        let listener = std::os::unix::net::UnixDatagram::bind_addr(&addr).unwrap();
        listener
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let target = format!("@{name}");
        assert!(send_notify_raw(Some(&target), "READY=1").unwrap());
        let mut buf = [0u8; 64];
        let n = listener.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"READY=1");
    }

    #[tokio::test]
    async fn bind_socket_replaces_stale_file_and_rejects_live_socket() {
        let root = temp_root("socket");
        let path = root.join("run/server.sock");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, "stale").unwrap();
        let listener = bind_socket(&path).await.unwrap();
        let err = bind_socket(&path).await.unwrap_err().to_string();
        assert!(err.contains("已被其他进程占用"));
        drop(listener);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_dir_all(&root);
    }
}
