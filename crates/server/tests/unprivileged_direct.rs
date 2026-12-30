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
