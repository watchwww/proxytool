use anyhow::{Result, anyhow, bail};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use proxytool_core::config_gen::{config_digest, generate_proxy_config, probe_port};
use proxytool_core::model::{Node, RunningProxy, Settings};
use proxytool_core::process::{
    ObservedProcess, identity_confirmed, observe_process, pid_alive, pids_listening_on,
    port_is_free, process_start_time, terminate_confirmed,
};
use proxytool_core::ready::socks5_greeting_addr;

use crate::ctx::Ctx;
use crate::say;

static CONFIG_SEQ: AtomicU64 = AtomicU64::new(0);

pub const READY_TIMEOUT_MS: u64 = 5000;

/// 一次成功启动的 sing-box 进程信息；写入 running 表前由对账代次核对。
pub struct Spawned {
    pub pid: u32,
    pub process_start_time: u64,
    pub config_path: PathBuf,
    pub config_digest: String,
    pub log_path: PathBuf,
}

/// 运行态行对应的 OS 观测结果。
pub enum RowProbe {
    /// 进程已不存在，或 PID 已被新进程复用（启动时间不同）
    Dead,
    /// 进程存活且部署、proxy_id、配置路径与启动时间均一致
    Confirmed(ObservedProcess),
    /// 进程仍存活且启动时间一致，但无法确认身份（环境/参数异常）
    Unconfirmed(ObservedProcess),
}

pub fn inspect_row(row: &RunningProxy, deployment: &str) -> RowProbe {
    if row.pid == 0 {
        return RowProbe::Dead;
    }
    let Some(obs) = observe_process(row.pid) else {
        return RowProbe::Dead;
    };
    if obs.start_time != row.process_start_time {
        return RowProbe::Dead;
    }
    if identity_confirmed(row, &obs, deployment) {
        RowProbe::Confirmed(obs)
    } else {
        RowProbe::Unconfirmed(obs)
    }
}

pub fn new_config_paths(ctx: &Ctx, proxy_id: &str) -> (PathBuf, PathBuf) {
    let seq = CONFIG_SEQ.fetch_add(1, Ordering::Relaxed);
    let base = ctx.paths.singbox_dir().join(format!("{proxy_id}-{seq}"));
    (base.with_extension("json"), base.with_extension("log"))
}

fn remove_quiet(path: &Path) {
    let _ = fs::remove_file(path);
}

pub fn tail_file(path: &Path, n: usize) -> String {
    let Ok(s) = fs::read_to_string(path) else {
        return String::new();
    };
    let lines: Vec<&str> = s.lines().collect();
    let start = lines.len().saturating_sub(n.max(1));
    lines[start..].join("\n")
}

/// 清理陈旧的 `<prefix>*` 历史文件：按文件主名成组（json/log 一起），保留最新 keep 组。
pub fn prune_old_files(dir: &Path, keep: usize, prefix: &str, exclude: &[PathBuf]) {
    use std::collections::HashMap;
    use std::time::SystemTime;

    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut groups: HashMap<String, (SystemTime, Vec<PathBuf>)> = HashMap::new();
    for e in rd.flatten() {
        let p = e.path();
        let name = p.file_name().and_then(|x| x.to_str()).unwrap_or("");
        if !name.starts_with(prefix) || exclude.iter().any(|x| x == &p) {
            continue;
        }
        let mtime = e
            .metadata()
            .and_then(|m| m.modified())
            .unwrap_or(SystemTime::UNIX_EPOCH);
        let stem = p
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(name)
            .to_string();
        let entry = groups
            .entry(stem)
            .or_insert_with(|| (SystemTime::UNIX_EPOCH, Vec::new()));
        entry.0 = entry.0.max(mtime);
        entry.1.push(p);
    }
    // 时间戳可能相同：再按主名降序保证裁剪结果确定
    let mut groups: Vec<_> = groups.into_iter().collect();
    groups.sort_by(|a, b| b.1.0.cmp(&a.1.0).then_with(|| b.0.cmp(&a.0)));
    for (_, (_, paths)) in groups.into_iter().skip(keep.max(1)) {
        for p in paths {
            remove_quiet(&p);
        }
    }
}

/// 检查业务端口与派生探测端口均空闲；被占用时仅报告冲突，绝不按端口/进程名清理。
pub fn ensure_ports_free(port: u16) -> Result<()> {
    let probe = probe_port(port)?;
    let busy: Vec<u16> = [port, probe]
        .into_iter()
        .filter(|p| !port_is_free(*p))
        .collect();
    if busy.is_empty() {
        return Ok(());
    }
    let owners: Vec<String> = busy
        .iter()
        .flat_map(|p| {
            pids_listening_on(*p)
                .into_iter()
                .map(move |pid| format!("{p}/pid={pid}"))
        })
        .collect();
    let detail = if owners.is_empty() {
        String::new()
    } else {
        format!("（占用: {}）", owners.join(", "))
    };
    bail!(
        "端口冲突：端口 {} 或派生探测端口 {} 已被占用{detail}，请人工处理",
        port,
        probe
    );
}

/// 生成单 Proxy 唯一配置并启动独立 sing-box 进程，等待本地 Proxy Ready。
pub async fn spawn_proxy(
    ctx: &Ctx,
    proxy_id: &str,
    node: &Node,
    port: u16,
    listen_addr: &str,
    settings: &Settings,
) -> Result<Spawned> {
    let Some(bin) = crate::tester::singbox_bin() else {
        bail!("未找到 sing-box，请先安装 sing-box 后再启动 Proxy");
    };
    let probe = probe_port(port)?;
    ensure_ports_free(port)?;

    let cfg = generate_proxy_config(node, port, listen_addr, settings.effective_include())?;
    let digest = config_digest(&cfg);
    let (cfg_path, log_path) = new_config_paths(ctx, proxy_id);
    let cfg_text = serde_json::to_string_pretty(&cfg)?;
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&cfg_path)?;
        f.write_all(cfg_text.as_bytes())?;
        f.sync_all()?;
    }

    let log_file = match fs::File::create(&log_path) {
        Ok(f) => f,
        Err(e) => {
            remove_quiet(&cfg_path);
            return Err(e.into());
        }
    };
    let log_err = match log_file.try_clone() {
        Ok(f) => f,
        Err(e) => {
            remove_quiet(&cfg_path);
            remove_quiet(&log_path);
            return Err(e.into());
        }
    };

    let mut cmd = tokio::process::Command::new(&bin);
    cmd.args(["run", "-c", &cfg_path.to_string_lossy()])
        .env("PROXYTOOL_DEPLOYMENT", &ctx.deployment)
        .env("PROXYTOOL_PROXY_ID", proxy_id)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::from(log_file))
        .stderr(std::process::Stdio::from(log_err))
        .process_group(0);
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            remove_quiet(&cfg_path);
            remove_quiet(&log_path);
            return Err(anyhow!("启动 sing-box 失败: {e}"));
        }
    };
    let Some(pid) = child.id() else {
        let _ = child.kill().await;
        remove_quiet(&cfg_path);
        bail!("无法获取 sing-box PID");
    };
    let Some(start_time) = process_start_time(pid) else {
        let _ = child.kill().await;
        let _ = child.wait().await;
        remove_quiet(&cfg_path);
        bail!("sing-box 启动后立即退出，日志: {}", log_path.display());
    };
    // 回收子进程退出状态，避免僵尸进程；进程本身与本 Server 生命周期解耦
    tokio::spawn(async move {
        let _ = child.wait().await;
    });

    say!(
        "启动 Proxy {proxy_id} 端口 {port}（探测 {probe}）pid={pid} 节点 {}:{}",
        node.addr,
        node.port
    );

    let start = Instant::now();
    let mut ready = false;
    loop {
        if !pid_alive(pid, start_time) {
            let detail = tail_file(&log_path, 20);
            return fail_spawn(
                pid,
                start_time,
                &cfg_path,
                format!("sing-box 启动后退出：{detail}"),
            );
        }
        if socks5_greeting_addr(listen_addr, port, 250).await {
            ready = true;
            break;
        }
        if start.elapsed().as_millis() >= u128::from(READY_TIMEOUT_MS) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    if !ready {
        let detail = tail_file(&log_path, 20);
        return fail_spawn(
            pid,
            start_time,
            &cfg_path,
            format!("端口 {port} 未就绪，日志: {detail}"),
        );
    }

    let Some(obs) = observe_process(pid) else {
        return fail_spawn(
            pid,
            start_time,
            &cfg_path,
            "就绪后无法观测 sing-box 进程身份".into(),
        );
    };
    if obs.deployment.as_deref() != Some(ctx.deployment.as_str())
        || obs.proxy_id.as_deref() != Some(proxy_id)
        || obs.config_path.as_deref() != Some(cfg_path.to_string_lossy().as_ref())
        || obs.config_digest.as_deref() != Some(digest.as_str())
    {
        return fail_spawn(
            pid,
            start_time,
            &cfg_path,
            "sing-box 进程身份或配置摘要核对失败".into(),
        );
    }

    prune_old_files(
        &ctx.paths.singbox_dir(),
        20,
        "p-",
        &[cfg_path.clone(), log_path.clone()],
    );
    prune_old_files(
        &ctx.paths.singbox_dir(),
        20,
        "ephemeral-",
        &[cfg_path.clone(), log_path.clone()],
    );

    Ok(Spawned {
        pid,
        process_start_time: start_time,
        config_path: cfg_path,
        config_digest: digest,
        log_path,
    })
}

fn fail_spawn(pid: u32, start_time: u64, cfg_path: &Path, msg: String) -> Result<Spawned> {
    terminate_confirmed(pid, start_time);
    remove_quiet(cfg_path);
    Err(anyhow!(msg))
}

/// 按已确认身份停止 running 行对应的进程并移除运行态。
/// 进程已死/被复用时只清理运行态；存活但身份无法确认时拒绝终止并报冲突。
pub async fn stop_row(ctx: &Ctx, row: &RunningProxy) -> Result<()> {
    match inspect_row(row, &ctx.deployment) {
        RowProbe::Dead => {
            ctx.remove_running(&row.proxy_id).await?;
            if !row.config_path.is_empty() {
                remove_quiet(Path::new(&row.config_path));
            }
            Ok(())
        }
        RowProbe::Confirmed(obs) => {
            say!("停止 Proxy {} pid={} ...", row.proxy_id, obs.pid);
            if !terminate_confirmed(obs.pid, obs.start_time) {
                bail!(
                    "终止 Proxy {} pid={} 超时，仍保留运行态以便核对",
                    row.proxy_id,
                    obs.pid
                );
            }
            wait_ports_free(row.port, Duration::from_secs(2)).await;
            ctx.remove_running(&row.proxy_id).await?;
            if !row.config_path.is_empty() {
                remove_quiet(Path::new(&row.config_path));
            }
            Ok(())
        }
        RowProbe::Unconfirmed(obs) => bail!(
            "Proxy {} 的运行进程 pid={} 身份无法确认（配置路径/环境与运行态记录不符），拒绝终止；请人工排查端口 {} 冲突",
            row.proxy_id,
            obs.pid,
            row.port
        ),
    }
}

pub async fn wait_ports_free(port: u16, timeout: Duration) -> bool {
    let probe = probe_port(port).unwrap_or(0);
    let start = Instant::now();
    loop {
        let ok = port_is_free(port) && (probe == 0 || port_is_free(probe));
        if ok {
            return true;
        }
        if start.elapsed() >= timeout {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proxytool_core::model::ProxyKind;

    fn row(pid: u32, start: u64) -> RunningProxy {
        RunningProxy {
            proxy_id: "p-test".into(),
            port: 10808,
            node_id: "n".into(),
            pid,
            process_start_time: start,
            config_path: "/tmp/not-exist.json".into(),
            config_digest: "d".into(),
            log_path: "/tmp/not-exist.log".into(),
            kind: ProxyKind::Persistent,
            started_at: None,
        }
    }

    #[test]
    fn inspect_row_dead_for_bogus_pid_or_start_time() {
        assert!(matches!(inspect_row(&row(0, 1), "main"), RowProbe::Dead));
        assert!(matches!(
            inspect_row(&row(u32::MAX, 1), "main"),
            RowProbe::Dead
        ));
        let self_pid = std::process::id();
        let st = process_start_time(self_pid).unwrap();
        assert!(matches!(
            inspect_row(&row(self_pid, st + 1), "main"),
            RowProbe::Dead
        ));
        // 自身进程存活但环境/参数不含部署与 proxy 标识，只能判为身份未确认
        assert!(matches!(
            inspect_row(&row(self_pid, st), "main"),
            RowProbe::Unconfirmed(_)
        ));
    }

    #[test]
    fn prune_keeps_latest_groups_and_excludes_active() {
        let dir = std::env::temp_dir().join(format!("proxytool-prune-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        for i in 1..=3 {
            fs::write(dir.join(format!("p-{i}.json")), "{}").unwrap();
            fs::write(dir.join(format!("p-{i}.log")), "log").unwrap();
        }
        let keep_json = dir.join("p-1.json");
        prune_old_files(&dir, 2, "p-", std::slice::from_ref(&keep_json));
        assert!(keep_json.exists());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 5);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ensure_ports_free_reports_conflict_without_killing() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        if port <= u16::MAX - 10000 {
            let err = ensure_ports_free(port).unwrap_err().to_string();
            assert!(err.contains("端口冲突"));
        }
        drop(listener);
    }
}
