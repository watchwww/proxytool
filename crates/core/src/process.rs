use anyhow::{Result, anyhow};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use crate::config_gen::config_file_digest;
use crate::model::RunningProxy;

/// 从 `/proc/<pid>` 观测到的进程事实；仅当字段来自同一进程时才可作为身份依据。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedProcess {
    pub pid: u32,
    pub start_time: u64,
    pub deployment: Option<String>,
    pub proxy_id: Option<String>,
    pub config_path: Option<String>,
    pub config_digest: Option<String>,
}

/// 读取 `/proc/<pid>/stat` 第 22 列（启动时钟 ticks）。字段 2 的 comm 可能含空格/括号，
/// 因此从最后一个 `)` 之后切分；僵尸态（Z）或已销毁（X）视为已退出，返回 None。
pub fn process_start_time(pid: u32) -> Option<u64> {
    let text = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let close = text.rfind(')')?;
    let rest: Vec<&str> = text[close + 1..].split_whitespace().collect();
    // rest[0] 是字段 3(state)，字段 22(starttime) 对应 rest[19]
    if matches!(rest.first().copied(), Some("Z" | "X" | "x")) {
        return None;
    }
    rest.get(19)?.parse().ok()
}

pub fn cmdline_args(pid: u32) -> Option<Vec<String>> {
    let raw = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    if raw.is_empty() {
        return None;
    }
    Some(
        raw.split(|b| *b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .collect(),
    )
}

pub fn environ_map(pid: u32) -> HashMap<String, String> {
    let raw = fs::read(format!("/proc/{pid}/environ")).unwrap_or_default();
    let mut map = HashMap::new();
    for item in raw.split(|b| *b == 0) {
        if item.is_empty() {
            continue;
        }
        let text = String::from_utf8_lossy(item);
        if let Some((k, v)) = text.split_once('=') {
            map.insert(k.to_string(), v.to_string());
        }
    }
    map
}

pub fn cmdline_has_config(args: &[String], config_path: &str) -> bool {
    args.windows(2)
        .any(|w| (w[0] == "-c" || w[0] == "--config") && w[1] == config_path)
}

fn config_path_from_args(args: &[String]) -> Option<String> {
    args.windows(2)
        .find(|w| w[0] == "-c" || w[0] == "--config")
        .map(|w| w[1].clone())
}

pub fn observe_process(pid: u32) -> Option<ObservedProcess> {
    if pid == 0 {
        return None;
    }
    let start_time = process_start_time(pid)?;
    let args = cmdline_args(pid).unwrap_or_default();
    let env = environ_map(pid);
    let config_path = config_path_from_args(&args);
    let config_digest = config_path
        .as_deref()
        .and_then(|p| config_file_digest(Path::new(p)));
    Some(ObservedProcess {
        pid,
        start_time,
        deployment: env.get("PROXYTOOL_DEPLOYMENT").cloned(),
        proxy_id: env.get("PROXYTOOL_PROXY_ID").cloned(),
        config_path,
        config_digest,
    })
}

/// 身份确认：pid 存活、启动时间一致、部署名与 proxy_id 来自该进程环境、配置路径一致。
/// 与配置摘要分开判断，便于「同身份但摘要不符」的安全清理。
pub fn identity_confirmed(r: &RunningProxy, obs: &ObservedProcess, deployment: &str) -> bool {
    obs.pid == r.pid
        && obs.start_time == r.process_start_time
        && obs.deployment.as_deref() == Some(deployment)
        && obs.proxy_id.as_deref() == Some(r.proxy_id.as_str())
        && obs.config_path.as_deref() == Some(r.config_path.as_str())
}

pub fn config_confirmed(r: &RunningProxy, obs: &ObservedProcess) -> bool {
    obs.config_digest.as_deref() == Some(r.config_digest.as_str())
}

/// 读取进程归属身份（无需已有 running 行）。
pub fn observed_owner(obs: &ObservedProcess) -> Option<(&str, &str)> {
    Some((obs.deployment.as_deref()?, obs.proxy_id.as_deref()?))
}

fn is_singbox_cmdline(args: &[String]) -> bool {
    args.iter()
        .any(|a| a.to_ascii_lowercase().contains("sing-box"))
}

/// 扫描属于某部署的 sing-box 进程（环境变量带 PROXYTOOL_DEPLOYMENT=<部署>）。
pub fn scan_deployment_singbox(deployment: &str) -> Vec<ObservedProcess> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return out;
    };
    for entry in entries.flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        if pid == std::process::id() {
            continue;
        }
        let Some(args) = cmdline_args(pid) else {
            continue;
        };
        if !is_singbox_cmdline(&args) {
            continue;
        }
        let Some(obs) = observe_process(pid) else {
            continue;
        };
        if obs.deployment.as_deref() == Some(deployment) {
            out.push(obs);
        }
    }
    out
}

pub fn pid_alive(pid: u32, expected_start_time: u64) -> bool {
    process_start_time(pid).is_some_and(|st| st == expected_start_time)
}

pub fn wait_pid_gone(pid: u32, expected_start_time: u64, timeout: Duration) -> bool {
    let start = Instant::now();
    loop {
        if !pid_alive(pid, expected_start_time) {
            return true;
        }
        if start.elapsed() >= timeout {
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// 仅在启动时间仍一致时发信号，防止 PID 复用误杀新进程。
pub fn kill_pid_if_identity(pid: u32, expected_start_time: u64, force: bool) -> Result<()> {
    if !pid_alive(pid, expected_start_time) {
        return Ok(());
    }
    let sig = if force {
        libc_sigkill()
    } else {
        libc_sigterm()
    };
    let status = std::process::Command::new("kill")
        .arg(format!("-{sig}"))
        .arg(pid.to_string())
        .status()
        .map_err(|e| anyhow!("执行 kill 失败: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(anyhow!("kill {pid} 退出码非零"))
    }
}

fn libc_sigterm() -> i32 {
    15
}
fn libc_sigkill() -> i32 {
    9
}

/// 清理一个已经由调用方确认身份的进程：先 TERM，等待，再 KILL。
pub fn terminate_confirmed(pid: u32, start_time: u64) -> bool {
    if !pid_alive(pid, start_time) {
        return true;
    }
    let _ = kill_pid_if_identity(pid, start_time, false);
    if wait_pid_gone(pid, start_time, Duration::from_secs(3)) {
        return true;
    }
    let _ = kill_pid_if_identity(pid, start_time, true);
    wait_pid_gone(pid, start_time, Duration::from_secs(3))
}

/// 读取 `/proc/net/tcp{,6}` 中处于 LISTEN 的端口对应 socket inode，再映射到进程 pid。
pub fn pids_listening_on(port: u16) -> Vec<u32> {
    let suffix = format!(":{port:04X}");
    let mut inodes: HashSet<String> = HashSet::new();
    for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let Ok(text) = fs::read_to_string(path) else {
            continue;
        };
        for line in text.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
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

pub fn port_is_free(port: u16) -> bool {
    std::net::TcpListener::bind(("0.0.0.0", port)).is_ok()
        && std::net::TcpListener::bind(("127.0.0.1", port)).is_ok()
}

/// 读取配置文件中记录的节点/端口无意义；这里只导出 store 路径辅助给 server 使用。
pub fn db_exists(paths: &crate::deployment::Paths) -> bool {
    paths.db_path().exists()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ProxyKind, RunningProxy};

    #[test]
    fn start_time_and_identity_fields_mismatch_each_detectable() {
        let r = RunningProxy {
            proxy_id: "p-1".into(),
            port: 10808,
            node_id: "n".into(),
            pid: 123,
            process_start_time: 55,
            config_path: "/tmp/c.json".into(),
            config_digest: "digest".into(),
            log_path: "/tmp/l.log".into(),
            kind: ProxyKind::Persistent,
            started_at: None,
        };
        let base = ObservedProcess {
            pid: 123,
            start_time: 55,
            deployment: Some("main".into()),
            proxy_id: Some("p-1".into()),
            config_path: Some("/tmp/c.json".into()),
            config_digest: Some("digest".into()),
        };
        assert!(identity_confirmed(&r, &base, "main"));
        assert!(config_confirmed(&r, &base));

        let mut other = base.clone();
        other.start_time = 56;
        assert!(!identity_confirmed(&r, &other, "main"));
        let mut other = base.clone();
        other.deployment = Some("backup".into());
        assert!(!identity_confirmed(&r, &other, "main"));
        let mut other = base.clone();
        other.proxy_id = Some("p-2".into());
        assert!(!identity_confirmed(&r, &other, "main"));
        let mut other = base.clone();
        other.config_path = Some("/tmp/other.json".into());
        assert!(!identity_confirmed(&r, &other, "main"));
        let mut other = base.clone();
        other.config_digest = Some("different".into());
        assert!(
            identity_confirmed(&r, &other, "main"),
            "摘要不同仍可确认身份"
        );
        assert!(!config_confirmed(&r, &other));
    }
}
