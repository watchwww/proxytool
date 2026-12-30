use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use proxytool_protocol::rpc::{RPC_VERSION, Req, Resp};
use serde_json::{Value, json};

fn rpc_call(sock_path: &std::path::Path, cmd: &str, args: Value) -> Resp {
    let mut stream = UnixStream::connect(sock_path).expect("连接 Server Unix Socket 失败");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let req = Req {
        v: RPC_VERSION,
        cmd: cmd.to_string(),
        args,
    };
    let mut line = serde_json::to_string(&req).unwrap();
    line.push('\n');
    stream.write_all(line.as_bytes()).unwrap();
    stream.flush().unwrap();

    let mut reader = BufReader::new(stream);
    let mut resp_line = String::new();
    reader.read_line(&mut resp_line).unwrap();
    serde_json::from_str(&resp_line).expect("解析 RPC 响应失败")
}

/// F210 + F207：普通用户无 systemd、无 NOTIFY_SOCKET、无 PROXYTOOL_SOCKET_GROUP 直接启动 Server，
/// 完成 RPC 握手与动态配置，且未设 PROXYTOOL_ALLOWED_GIT_HOSTS 时 fail-closed 拒绝 git+ssh://。
#[test]
fn unprivileged_direct_server_runs_rpc_and_fails_closed_on_git_hosts() {
    let root = std::env::temp_dir().join(format!(
        "proxytool-direct-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let data_dir = root.join("data");
    let sock_path = root.join("run/server.sock");

    let mut child = Command::new(env!("CARGO_BIN_EXE_proxytool-server"))
        .env("PROXYTOOL_DEPLOYMENT", "direct-test")
        .env("PROXYTOOL_DATA_DIR", &data_dir)
        .env("PROXYTOOL_SOCKET", &sock_path)
        .env_remove("NOTIFY_SOCKET")
        .env_remove("PROXYTOOL_SOCKET_GROUP")
        .env("PROXYTOOL_ALLOWED_GIT_HOSTS", "")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("直接启动 proxytool-server 失败");

    let deadline = Instant::now() + Duration::from_secs(10);
    while !sock_path.exists() && Instant::now() < deadline {
        if let Some(status) = child.try_wait().unwrap() {
            panic!("proxytool-server 提前退出：{status}");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        sock_path.exists(),
        "Unix Socket 未就绪：{}",
        sock_path.display()
    );

    // 核实子进程实际 UID 非 0 且有效 Linux capability 为 0（无特权）
    let proc_status = std::fs::read_to_string(format!("/proc/{}/status", child.id()))
        .expect("读取 /proc/<pid>/status 失败");
    let uid_line = proc_status
        .lines()
        .find(|l| l.starts_with("Uid:"))
        .expect("缺少 Uid 行");
    let uids: Vec<&str> = uid_line.split_whitespace().skip(1).collect();
    assert!(
        !uids.is_empty() && uids.iter().all(|u| *u != "0"),
        "Server 不得以 root UID 运行：{uid_line}"
    );
    let cap_eff = proc_status
        .lines()
        .find(|l| l.starts_with("CapEff:"))
        .and_then(|l| l.split_whitespace().nth(1))
        .expect("缺少 CapEff 行");
    assert_eq!(
        cap_eff, "0000000000000000",
        "Server 不得持有有效 capability：{cap_eff}"
    );

    let hello = rpc_call(
        &sock_path,
        "hello",
        json!({ "protocol_version": RPC_VERSION }),
    );
    assert_eq!(hello.status, proxytool_protocol::OpStatus::Applied);

    let status = rpc_call(&sock_path, "status.get", Value::Null);
    assert_eq!(status.status, proxytool_protocol::OpStatus::Applied);
    assert_eq!(
        status.data.as_ref().unwrap()["deployment"],
        json!("direct-test")
    );

    let settings = rpc_call(&sock_path, "settings.get", Value::Null);
    assert_eq!(settings.status, proxytool_protocol::OpStatus::Applied);
    assert_eq!(
        settings.data.as_ref().unwrap()["listen_addr"],
        json!("127.0.0.1")
    );

    let set_resp = rpc_call(&sock_path, "settings.set", json!({ "probe_timeout": 9 }));
    assert_eq!(set_resp.status, proxytool_protocol::OpStatus::Applied);
    assert_eq!(
        set_resp.data.as_ref().unwrap()["settings"]["probe_timeout"],
        json!(9)
    );

    // 未配置允许的 Git 主机时必须 fail-closed 拒绝 git+ssh://（F207）
    let ssh_sub = rpc_call(
        &sock_path,
        "sub.add",
        json!({ "name": "s1", "url": "git+ssh://git@github.com/u/r.git#main:a.txt" }),
    );
    assert_eq!(
        ssh_sub.status,
        proxytool_protocol::OpStatus::Rejected,
        "空 PROXYTOOL_ALLOWED_GIT_HOSTS 必须拒绝 git+ssh://：{ssh_sub:?}"
    );

    // 正常 SIGTERM 优雅退出且清理 Socket
    let rc = unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
    assert_eq!(rc, 0, "发送 SIGTERM 失败");
    let exit = child.wait().expect("等待 Server 退出失败");
    assert!(exit.success(), "SIGTERM 后应正常退出：{exit}");
    assert!(!sock_path.exists(), "退出后应清理 Socket 文件");
    let _ = std::fs::remove_dir_all(&root);
}

/// S01 + S02：在 umask=0022 环境下直接运行 Server，并预置宽权限历史目录/文件，
/// 验证 Socket、DB、WAL/SHM、锁文件、日志与目录最终均为 0600/0700。
#[test]
fn unprivileged_direct_under_umask_0022_protects_files_and_socket() {
    use std::os::unix::fs::PermissionsExt;

    let root = std::env::temp_dir().join(format!(
        "proxytool-umask0022-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let data_dir = root.join("data");
    let logs_dir = data_dir.join("logs");
    let sock_path = root.join("run/server.sock");
    std::fs::create_dir_all(&logs_dir).unwrap();
    let old_log = logs_dir.join("job-0-old.log");
    std::fs::write(&old_log, "legacy").unwrap();
    std::fs::set_permissions(&data_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(&logs_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(&old_log, std::fs::Permissions::from_mode(0o644)).unwrap();

    let mut child = Command::new("sh")
        .args([
            "-c",
            "umask 0022 && exec \"$1\"",
            "_",
            env!("CARGO_BIN_EXE_proxytool-server"),
        ])
        .env("PROXYTOOL_DEPLOYMENT", "umask-test")
        .env("PROXYTOOL_DATA_DIR", &data_dir)
        .env("PROXYTOOL_SOCKET", &sock_path)
        .env_remove("NOTIFY_SOCKET")
        .env_remove("PROXYTOOL_SOCKET_GROUP")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("在 umask 0022 下启动 proxytool-server 失败");

    let deadline = Instant::now() + Duration::from_secs(10);
    while !sock_path.exists() && Instant::now() < deadline {
        if let Some(status) = child.try_wait().unwrap() {
            panic!("proxytool-server 提前退出：{status}");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(sock_path.exists(), "Socket 未出现");
    // 发起一次 RPC 触发 SQLite WAL 写入后再检查全部文件权限
    let hello = rpc_call(
        &sock_path,
        "hello",
        json!({ "protocol_version": RPC_VERSION }),
    );
    assert_eq!(hello.status, proxytool_protocol::OpStatus::Applied);
    let set_resp = rpc_call(&sock_path, "settings.set", json!({ "probe_timeout": 8 }));
    assert_eq!(set_resp.status, proxytool_protocol::OpStatus::Applied);

    let mode =
        |p: &std::path::Path| std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&sock_path), 0o600, "无组模式 Socket 必须为 0600");
    assert_eq!(mode(&data_dir), 0o700, "data_dir 必须收紧为 0700");
    assert_eq!(mode(&logs_dir), 0o700, "logs_dir 必须收紧为 0700");
    assert_eq!(
        mode(&data_dir.join("logs/singbox")),
        0o700,
        "singbox_dir 必须为 0700"
    );
    assert_eq!(mode(&old_log), 0o600, "历史宽权限日志必须收紧为 0600");
    assert_eq!(
        mode(&data_dir.join("server.lock")),
        0o600,
        "server.lock 必须为 0600"
    );
    assert_eq!(
        mode(&data_dir.join("state.db")),
        0o600,
        "state.db 必须为 0600"
    );
    for suffix in ["state.db-wal", "state.db-shm"] {
        let p = data_dir.join(suffix);
        if p.exists() {
            assert_eq!(mode(&p), 0o600, "{suffix} 必须为 0600");
        }
    }

    let _ = unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
    let exit = child.wait().unwrap();
    assert!(exit.success());
    let _ = std::fs::remove_dir_all(&root);
}

/// S03：若 Server 进程属于 PROXYTOOL_SOCKET_GROUP 指定的组，必须拒绝启动。
#[test]
fn server_refuses_to_start_when_in_socket_group() {
    let out = Command::new("id")
        .arg("-gn")
        .output()
        .expect("读取当前主组失败");
    assert!(out.status.success());
    let primary_group = String::from_utf8(out.stdout).unwrap().trim().to_string();
    assert!(!primary_group.is_empty());

    let root = std::env::temp_dir().join(format!(
        "proxytool-group-reject-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let res = Command::new(env!("CARGO_BIN_EXE_proxytool-server"))
        .env("PROXYTOOL_DEPLOYMENT", "group-test")
        .env("PROXYTOOL_DATA_DIR", root.join("data"))
        .env("PROXYTOOL_SOCKET", root.join("run/server.sock"))
        .env("PROXYTOOL_SOCKET_GROUP", &primary_group)
        .output()
        .expect("启动 proxytool-server 失败");
    assert!(!res.status.success(), "混入访问组的 Server 必须拒绝启动");
    let stderr = String::from_utf8_lossy(&res.stderr);
    assert!(
        stderr.contains("安全边界冲突"),
        "stderr 应说明组隔离冲突：{stderr}"
    );
    assert!(!root.join("run/server.sock").exists());
    let _ = std::fs::remove_dir_all(&root);
}
