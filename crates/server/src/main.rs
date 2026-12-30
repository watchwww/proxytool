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
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use anyhow::{Result, anyhow, bail};
use tokio::net::{UnixListener, UnixStream};

use proxytool_core::deployment::{
    Paths, current_deployment, ensure_private_dir, open_private_file,
};

use crate::ctx::Ctx;

const CLIENT_GROUP: &str = "proxytool-client";

/// 部署所有权锁：同一部署同一时刻只允许一个 Server 运行；进程退出自动释放。
struct DeploymentLock {
    _file: fs::File,
}

fn acquire_deployment_lock(paths: &Paths) -> Result<DeploymentLock> {
    ensure_private_dir(&paths.data_dir)?;
    let path = paths.data_dir.join("server.lock");
    let mut file = open_private_file(&path, false, false)?;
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

struct GroupInfo {
    gid: u32,
    members: Vec<String>,
}

fn lookup_group(name: &str) -> Option<GroupInfo> {
    use std::ffi::{CStr, CString};
    let cname = CString::new(name).ok()?;
    let mut buf = vec![0i8; 4096];
    let mut grp: libc::group = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::group = std::ptr::null_mut();
    loop {
        let rc = unsafe {
            libc::getgrnam_r(
                cname.as_ptr(),
                &mut grp,
                buf.as_mut_ptr().cast(),
                buf.len(),
                &mut result,
            )
        };
        if rc == libc::ERANGE {
            if buf.len() >= 1024 * 1024 {
                return None;
            }
            buf.resize(buf.len() * 2, 0);
            continue;
        }
        if rc != 0 || result.is_null() {
            return None;
        }
        let mut members = Vec::new();
        if !grp.gr_mem.is_null() {
            let mut idx = 0usize;
            loop {
                // SAFETY: POSIX getgrnam_r 返回以 NULL 结尾的字符串指针数组，数据位于 buf 内。
                let ptr = unsafe { *grp.gr_mem.add(idx) };
                if ptr.is_null() {
                    break;
                }
                let s = unsafe { CStr::from_ptr(ptr) }
                    .to_string_lossy()
                    .into_owned();
                members.push(s);
                idx += 1;
            }
        }
        return Some(GroupInfo {
            gid: grp.gr_gid,
            members,
        });
    }
}

fn lookup_username(uid: u32) -> Option<String> {
    use std::ffi::CStr;
    let mut buf = vec![0i8; 4096];
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    loop {
        let rc = unsafe {
            libc::getpwuid_r(
                uid,
                &mut pwd,
                buf.as_mut_ptr().cast(),
                buf.len(),
                &mut result,
            )
        };
        if rc == libc::ERANGE {
            if buf.len() >= 1024 * 1024 {
                return None;
            }
            buf.resize(buf.len() * 2, 0);
            continue;
        }
        if rc != 0 || result.is_null() || pwd.pw_name.is_null() {
            return None;
        }
        // SAFETY: getpwuid_r 成功后 pw_name 指向 buf 中的 NUL 结尾 C 字符串。
        return Some(
            unsafe { CStr::from_ptr(pwd.pw_name) }
                .to_string_lossy()
                .into_owned(),
        );
    }
}

fn current_supplementary_gids() -> Result<Vec<u32>> {
    // SAFETY: 传入 0 查询当前补充组数量。
    let count = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
    if count < 0 {
        return Err(anyhow!(
            "读取进程补充组失败：{}",
            std::io::Error::last_os_error()
        ));
    }
    let mut gids = vec![0 as libc::gid_t; count as usize];
    if count > 0 {
        let got = unsafe { libc::getgroups(count, gids.as_mut_ptr()) };
        if got < 0 {
            return Err(anyhow!(
                "读取进程补充组失败：{}",
                std::io::Error::last_os_error()
            ));
        }
        gids.truncate(got as usize);
    }
    Ok(gids)
}

/// 纯函数校验：确保 Server 进程主组、有效组、补充组与组成员列表均不包含禁止访问组。
fn check_group_isolation(
    group_name: &str,
    target_gid: u32,
    members: &[String],
    gid: u32,
    egid: u32,
    supp_gids: &[u32],
    usernames: &[String],
) -> Result<()> {
    if gid == target_gid || egid == target_gid || supp_gids.contains(&target_gid) {
        bail!("安全边界冲突：Server 进程不得属于控制面访问组 {group_name}（gid={target_gid}）");
    }
    if let Some(u) = usernames
        .iter()
        .find(|u| members.iter().any(|m| m == u.as_str()))
    {
        bail!(
            "安全边界冲突：Server 用户 {u} 不得加入控制面访问组 {group_name}（请将其移出该组后重试）"
        );
    }
    Ok(())
}

fn socket_group_from_env() -> Option<String> {
    std::env::var_os("PROXYTOOL_SOCKET_GROUP")
        .map(|v| v.to_string_lossy().trim().to_string())
        .filter(|s| !s.is_empty())
}

/// 启动期校验 Server 与控制面访问组隔离：防止部署后账户变更破坏边界（S03）。
fn ensure_server_group_isolation() -> Result<()> {
    let uid = unsafe { libc::getuid() };
    let euid = unsafe { libc::geteuid() };
    let gid = unsafe { libc::getgid() };
    let egid = unsafe { libc::getegid() };
    let supp = current_supplementary_gids()?;
    let mut usernames = Vec::new();
    for id in [uid, euid] {
        if let Some(name) = lookup_username(id)
            && !usernames.contains(&name)
        {
            usernames.push(name);
        }
    }
    let mut forbidden = Vec::new();
    if let Some(g) = socket_group_from_env() {
        forbidden.push(g);
    }
    if usernames.iter().any(|u| u.starts_with("proxytool-"))
        && !forbidden.iter().any(|g| g == CLIENT_GROUP)
    {
        forbidden.push(CLIENT_GROUP.to_string());
    }
    for group_name in forbidden {
        if let Some(info) = lookup_group(&group_name) {
            check_group_isolation(
                &group_name,
                info.gid,
                &info.members,
                gid,
                egid,
                &supp,
                &usernames,
            )?;
        }
    }
    Ok(())
}

fn apply_socket_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let Some(group) = socket_group_from_env() else {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        return Ok(());
    };
    let info = lookup_group(&group).ok_or_else(|| anyhow!("找不到 socket 访问组：{group}"))?;
    let meta = fs::symlink_metadata(path)?;
    // 系统级部署通过 tmpfiles.d 将 socket 父目录设为 setgid 2750 <user>:<group>，
    // 内核创建 socket 时自动继承属组，避免无特权 Server 调用跨组 chown 触发 EPERM。
    if meta.gid() != info.gid
        && let Err(e) = std::os::unix::fs::chown(path, None, Some(info.gid))
    {
        bail!(
            "设置 socket {} 属组为 {group}（gid={}）失败（当前 gid={}）：{e}；请通过 tmpfiles.d 将父目录设为 2750 并归属 {group}",
            path.display(),
            info.gid,
            meta.gid()
        );
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o660))?;
    Ok(())
}

async fn bind_socket(path: &Path) -> Result<UnixListener> {
    if let Some(parent) = path.parent() {
        if socket_group_from_env().is_none() && !parent.exists() {
            ensure_private_dir(parent)?;
        } else {
            fs::create_dir_all(parent)?;
        }
    }
    if path.exists() {
        if UnixStream::connect(path).await.is_ok() {
            bail!("socket {} 已被其他进程占用", path.display());
        }
        fs::remove_file(path)?;
    }
    // 依赖进程入口 umask(0077) 确保 bind 创建瞬间仅属主可访问；再按需切组放宽至 0660 或显式收紧为 0600。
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
    ensure_server_group_isolation()?;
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

fn main() {
    // 必须在创建多线程运行时与打开任何文件前设置进程级安全 umask（S01/S02）
    // SAFETY: main 启动阶段单线程执行，umask 无内存安全风险。
    unsafe {
        libc::umask(0o077);
    }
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
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("proxytool-server 初始化运行时失败：{e}");
            std::process::exit(1);
        }
    };
    if let Err(e) = rt.block_on(run_server()) {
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
        if socket_group_from_env().is_none() {
            assert_eq!(
                fs::symlink_metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let err = bind_socket(&path).await.unwrap_err().to_string();
        assert!(err.contains("已被其他进程占用"));
        drop(listener);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn group_isolation_rejects_primary_effective_supplementary_and_member() {
        let members = vec!["proxytool-main".to_string()];
        let clean_users = vec!["proxytool-backup".to_string()];
        assert!(
            check_group_isolation(
                "proxytool-client",
                900,
                &members,
                500,
                500,
                &[501],
                &clean_users
            )
            .is_ok()
        );
        assert!(
            check_group_isolation("proxytool-client", 900, &[], 900, 500, &[], &clean_users)
                .is_err()
        );
        assert!(
            check_group_isolation("proxytool-client", 900, &[], 500, 900, &[], &clean_users)
                .is_err()
        );
        assert!(
            check_group_isolation("proxytool-client", 900, &[], 500, 500, &[900], &clean_users)
                .is_err()
        );
        assert!(
            check_group_isolation(
                "proxytool-client",
                900,
                &members,
                500,
                500,
                &[],
                &["proxytool-main".to_string()]
            )
            .is_err()
        );
    }
}
