use anyhow::{Result, anyhow};
use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, id};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime};
use tokio::{
    net::TcpStream,
    time::{Duration, sleep, timeout},
};

static CONFIG_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// 单次启动的产物（pid=0 表示无实际进程：未装 sing-box，仅生成配置）
pub struct Launched {
    pub pid: u32,
    pub config_path: PathBuf,
}

pub fn generate_config_path() -> PathBuf {
    let dir = crate::store::singbox_dir();
    let seq = CONFIG_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    // pid+seq 保证唯一：探测批内多个 sing-box 并发，且 stop 按此路径删配置
    dir.join(format!("singbox-{}-{seq}.json", id()))
}

/// 端口当前能否连上（单次探测 100ms）
async fn port_open(port: u16) -> bool {
    timeout(
        Duration::from_millis(100),
        TcpStream::connect(format!("127.0.0.1:{port}")),
    )
    .await
    .is_ok_and(|result| result.is_ok())
}

pub async fn wait_for_ports(ports: &[u16], timeout_ms: u64) -> bool {
    let start = Instant::now();
    loop {
        let mut all_ok = true;
        for &port in ports {
            if !port_open(port).await {
                all_ok = false;
                break;
            }
        }
        if all_ok {
            return true;
        }
        if start.elapsed().as_millis() > u128::from(timeout_ms) {
            return false;
        }
        sleep(Duration::from_millis(50)).await;
    }
}

/// 端口当前是否全部空闲（单次探测，不等待）
pub async fn are_ports_free(ports: &[u16]) -> bool {
    for &port in ports {
        if port_open(port).await {
            return false;
        }
    }
    true
}

pub async fn wait_for_ports_free(ports: &[u16], timeout_ms: u64) -> bool {
    let start = Instant::now();
    loop {
        if are_ports_free(ports).await {
            return true;
        }
        if start.elapsed().as_millis() > u128::from(timeout_ms) {
            return false;
        }
        sleep(Duration::from_millis(100)).await;
    }
}

pub async fn wait_for_pid_gone(pid: u32, timeout_ms: u64) -> bool {
    let start = Instant::now();
    loop {
        if !is_pid_alive(pid) {
            return true;
        }
        if start.elapsed().as_millis() > u128::from(timeout_ms) {
            return !is_pid_alive(pid);
        }
        sleep(Duration::from_millis(100)).await;
    }
}

/// 反查监听该端口的进程 pid（Linux：/proc/net/tcp{,6} 的 LISTEN 行取 inode，
/// 再扫 /proc/<pid>/fd 的 socket:[inode] 链接归属）
pub fn pids_listening_on(port: u16) -> Vec<u32> {
    let suffix = format!(":{port:04X}");
    let mut inodes: HashSet<String> = HashSet::new();
    for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let Ok(text) = fs::read_to_string(path) else {
            continue;
        };
        for line in text.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            // 0:序号 1:本地地址 3:状态(0A=LISTEN) 9:inode
            if cols.len() > 9 && cols[3] == "0A" && cols[1].ends_with(&suffix) {
                inodes.insert(cols[9].to_string());
            }
        }
    }
    if inodes.is_empty() {
        return Vec::new();
    }
    let mut pids = Vec::new();
    let Ok(procs) = fs::read_dir("/proc") else {
        return pids;
    };
    for proc in procs.flatten() {
        let Ok(pid) = proc.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let Ok(fds) = fs::read_dir(proc.path().join("fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            let Ok(link) = fs::read_link(fd.path()) else {
                continue;
            };
            let link = link.to_string_lossy();
            if let Some(inode) = link
                .strip_prefix("socket:[")
                .and_then(|x| x.strip_suffix(']'))
                && inodes.contains(inode)
            {
                pids.push(pid);
                break;
            }
        }
    }
    pids
}

/// 按端口兜底回收：杀掉仍监听这些端口的 sing-box 进程
///
/// 运行表的 pid 可能陈旧（回退/重拉失败会写入历史 pid），只按 pid 杀会漏掉
/// 真正占着端口的进程，下一次启动就误判成"未托管残留进程"并连锁失败。
/// 只杀 cmdline 含 sing-box 的进程，避免误伤同端口的其他程序。
pub async fn kill_port_listeners(ports: &[u16]) -> Vec<u32> {
    let mut killed = Vec::new();
    for &port in ports {
        for pid in pids_listening_on(port) {
            if !is_pid_alive(pid) {
                continue;
            }
            crate::say!("端口 {port} 仍被 sing-box pid={pid} 占用，按端口清理");
            let _ = kill_pid(pid, false);
            if !wait_for_pid_gone(pid, 2000).await {
                let _ = kill_pid(pid, true);
                let _ = wait_for_pid_gone(pid, 2000).await;
            }
            killed.push(pid);
        }
    }
    killed
}

/// pid 是否为存活的 sing-box 进程（校验 cmdline 防 pid 复用误判）
pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let base = format!("/proc/{pid}");
    if !Path::new(&base).exists() {
        return false;
    }
    #[allow(
        clippy::option_if_let_else,
        reason = "match 比 map_or_else 更清晰，Ok/Err 语义明确"
    )]
    match fs::read(format!("{base}/cmdline")) {
        Ok(b) => {
            let s = String::from_utf8_lossy(&b).to_ascii_lowercase();
            s.contains("sing-box")
        }
        Err(_) => false,
    }
}

/// pid 是否为存活的 proxytool 进程（校验 cmdline 防 pid 复用误判）
pub fn is_tool_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let base = format!("/proc/{pid}");
    if !Path::new(&base).exists() {
        return false;
    }
    #[allow(clippy::option_if_let_else, reason = "同上")]
    match fs::read(format!("{base}/cmdline")) {
        Ok(b) => {
            let s = String::from_utf8_lossy(&b).to_ascii_lowercase();
            s.contains("proxytool")
        }
        Err(_) => false,
    }
}

pub fn kill_pid(pid: u32, force: bool) -> Result<()> {
    let sig = if force { "-KILL" } else { "-TERM" };
    let st = Command::new("kill")
        .arg(sig)
        .arg(pid.to_string())
        .status()
        .map_err(|e| anyhow!("执行 kill 失败: {e}"))?;
    if st.success() {
        Ok(())
    } else {
        Err(anyhow!("kill {pid} 退出码非零"))
    }
}

/// 进程 cmdline 是否本数据目录下的 sing-box（用于识别孤儿）
pub fn is_stray_singbox(cmdline: &str, data_dir: &Path) -> bool {
    // /proc 的参数以空字节分隔，按路径组件匹配，避免误杀同名前缀的独立实例。
    let mut args = cmdline.split('\0');
    let Some(bin) = args.next() else { return false };
    if Path::new(bin)
        .file_name()
        .is_none_or(|name| name != "sing-box")
        || args.next() != Some("run")
        || args.next() != Some("-c")
    {
        return false;
    }
    args.next()
        .is_some_and(|config| Path::new(config).starts_with(data_dir))
}

/// 回收本数据目录下、但不归当前 running 表存活条目所有的 sing-box 孤儿
/// 仅在单实例保证下（无其他活 server）于启动期调用；此时本 server 尚无子进程，
/// 跳过 running 表存活 pid（交给 `adopt_running` 重新接管，保持连续性），只杀无主孤儿
pub fn reap_stray_singboxes(data_dir: &Path, live_pids: &HashSet<u32>) {
    let Ok(rd) = fs::read_dir("/proc") else {
        return;
    };
    for e in rd.flatten() {
        let Ok(pid_s) = e.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        if live_pids.contains(&pid_s) {
            continue;
        }
        let Ok(cmd) = fs::read(format!("/proc/{pid_s}/cmdline")) else {
            continue;
        };
        let cmd = String::from_utf8_lossy(&cmd);
        if is_stray_singbox(&cmd, data_dir) {
            eprintln!("回收孤儿 sing-box pid={pid_s}");
            let _ = kill_pid(pid_s, false);
        }
    }
}

/// 取文件末尾 n 行（日志排障用）
pub fn tail_file(path: &Path, n: usize) -> String {
    let Ok(s) = fs::read_to_string(path) else {
        return String::new();
    };
    let lines: Vec<&str> = s.lines().collect();
    let start = lines.len().saturating_sub(n.max(1));
    lines[start..].join("\n")
}

/// 清理陈旧的 <prefix>* 历史文件，仅保留最新的 keep 个（当前使用的除外）
pub fn prune_old_files(dir: &Path, keep: usize, prefix: &str, exclude: &[PathBuf]) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut groups: HashMap<String, (SystemTime, Vec<PathBuf>)> = HashMap::new();
    for e in rd.flatten() {
        let p = e.path();
        let name = p.file_name().and_then(|x| x.to_str()).unwrap_or("");
        if !name.starts_with(prefix) {
            continue;
        }
        if exclude.iter().any(|x| x == &p) {
            continue;
        }
        let mtime = e
            .metadata()
            .and_then(|m| m.modified())
            .unwrap_or(SystemTime::UNIX_EPOCH);
        let group = p
            .file_stem()
            .and_then(|stem| stem.to_str())
            .unwrap_or(name)
            .to_string();
        let entry = groups
            .entry(group)
            .or_insert_with(|| (SystemTime::UNIX_EPOCH, Vec::new()));
        entry.0 = entry.0.max(mtime);
        entry.1.push(p);
    }
    let mut groups: Vec<_> = groups.into_values().collect();
    groups.sort_by_key(|x| Reverse(x.0)); // 新在前
    for (_, paths) in groups.into_iter().skip(keep.max(1)) {
        for p in paths {
            let _ = fs::remove_file(&p);
        }
    }
}

/// stop 目标选择（纯函数）：--all 全停；--port 停指定；都不给且仅 1 个在运行则停它
pub fn select_stop_indices(ports: &[u16], port: Option<u16>, all: bool) -> Result<Vec<usize>> {
    if all {
        if ports.is_empty() {
            return Err(anyhow!("无运行中代理"));
        }
        return Ok((0..ports.len()).collect());
    }
    if let Some(p) = port {
        let idx: Vec<usize> = ports
            .iter()
            .enumerate()
            .filter(|(_, x)| **x == p)
            .map(|(i, _)| i)
            .collect();
        if idx.is_empty() {
            return Err(anyhow!("端口 {p} 不在运行中"));
        }
        return Ok(idx);
    }
    if ports.len() == 1 {
        return Ok(vec![0]);
    }
    Err(anyhow!("请指定 --port <port> 或 --all"))
}

#[cfg(test)]
mod run_new_tests {
    use super::*;
    use std::env;
    use std::net::TcpListener;
    #[test]
    fn test_pid_alive_self_and_bogus() {
        // 自身不是 sing-box 进程，应判死；极大 pid 不存在
        assert!(!is_pid_alive(id()));
        assert!(!is_pid_alive(0));
        assert!(!is_pid_alive(u32::MAX));
    }

    #[test]
    fn test_tail_file_last_n() {
        let dir = env::temp_dir().join(format!("proxytool-tail-{}", id()));
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join("a.log");
        fs::write(&p, "l1\nl2\nl3\nl4\n").unwrap();
        let t = tail_file(&p, 2);
        assert!(t.contains("l3") && t.contains("l4") && !t.contains("l1"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_are_ports_free_detects_occupied() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        assert!(!are_ports_free(&[port]).await);
        drop(listener);
        assert!(are_ports_free(&[port]).await);
    }

    #[test]
    fn test_pids_listening_on_finds_self() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let pids = pids_listening_on(port);
        assert!(
            pids.contains(&id()),
            "应能反查到自身监听进程，实际: {pids:?}"
        );
        drop(listener);
        assert!(pids_listening_on(port).is_empty());
    }

    #[test]
    fn test_generated_config_paths_are_unique() {
        let a = generate_config_path();
        let b = generate_config_path();
        assert_ne!(a, b);
    }

    #[test]
    fn test_prune_old_files_keeps_complete_groups() {
        let dir = env::temp_dir().join(format!("proxytool-prune-{}", id()));
        fs::create_dir_all(&dir).unwrap();
        for id in 1..=3 {
            fs::write(dir.join(format!("singbox-{id}.json")), "{}").unwrap();
            fs::write(dir.join(format!("singbox-{id}.log")), "log").unwrap();
        }
        prune_old_files(&dir, 2, "singbox-", &[]);
        let kept = fs::read_dir(&dir).unwrap().count();
        assert_eq!(kept, 4);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_select_stop_targets() {
        let ports = vec![10808u16, 10809];
        assert_eq!(select_stop_indices(&ports, None, true).unwrap(), vec![0, 1]);
        assert_eq!(
            select_stop_indices(&ports, Some(10809), false).unwrap(),
            vec![1]
        );
        assert!(select_stop_indices(&ports, Some(9999), false).is_err());
        assert!(select_stop_indices(&ports, None, false).is_err());
        assert_eq!(select_stop_indices(&[10808], None, false).unwrap(), vec![0]);
    }

    #[test]
    fn test_is_stray_singbox() {
        let dir = std::path::Path::new("/home/was/.local/share/proxytool");
        let own = "/home/was/.local/bin/sing-box\0run\0-c\0/home/was/.local/share/proxytool/logs/singbox/test.json\0";
        assert!(is_stray_singbox(own, dir));
        assert!(!is_stray_singbox(
            &own.replace("proxytool/", "proxytool-11808/data/proxytool/"),
            dir
        ));
        assert!(!is_stray_singbox(&own.replace("proxytool/", "other/"), dir));
        assert!(!is_stray_singbox(
            &own.replace("bin/sing-box", "bin/other"),
            dir
        ));
    }
}
