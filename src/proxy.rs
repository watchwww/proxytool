use anyhow::{anyhow, Result};
use std::collections::HashSet;

use crate::ctx::Ctx;
use crate::model::{AppState, Node, RunningProxy};
use crate::run::Launched;
use crate::select::resolve_mapped_nodes;
use crate::{config_gen, run, tester};
use crate::say;

/// 单次启动 pairs 并落盘运行态；端口未就绪则 kill 清理后返回 Err（调用方决定是否顺延）
#[allow(clippy::too_many_lines, reason = "启动流程含端口检查+配置生成+进程启动+就绪探测，拆分增加状态传递成本")]
pub async fn launch_pairs(
    ctx: &Ctx,
    selected: &[Node],
    ports_vec: &[u16],
) -> Result<Launched> {
    let pairs: Vec<(&Node, u16)> = selected
        .iter()
        .zip(ports_vec.iter())
        .map(|(a, b)| (a, *b))
        .collect();
    let settings = ctx.settings().await;
    let listen = settings.listen_addr.clone();
    say!("启动 {} 个代理:", pairs.len());
    for (node, p) in &pairs {
        say!(
            "  {listen}:{p} -> [{}] {}:{} {}ms {:.1}KB/s",
            node.sub,
            node.addr,
            node.port,
            node.delay_ms,
            node.speed_kbps.unwrap_or(0.0)
        );
    }

    // 探针通道端口与业务端口同属一个实例：占用检查、就绪等待、退出清理都要带上
    let probe_ports: Vec<u16> = ports_vec.iter().map(|p| config_gen::probe_port(*p)).collect();
    let all_ports: Vec<u16> = ports_vec
        .iter()
        .chain(probe_ports.iter())
        .copied()
        .collect();

    // 端口被非托管进程占用时必须先报错：否则就绪探测会把它当成"自己起来了"，
    // 实际 sing-box 根本没起来，后续验证失败会误判节点假活并连锁标死
    if !run::are_ports_free(&all_ports).await {
        return Err(anyhow!(
            "端口 {} 已被占用（可能是未托管的残留进程），请先释放后重试",
            all_ports
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",")
        ));
    }

    let include = settings.effective_include();
    let cfg = config_gen::generate_singbox_config(&pairs, &listen, include, &probe_ports)?;
    let cfg_path = run::generate_config_path();
    std::fs::write(&cfg_path, serde_json::to_string_pretty(&cfg)?)?;
    say!("已生成 {}", cfg_path.display());

    let Some(bin) = crate::tester::singbox_bin() else {
        say!(
            "未找到 sing-box，仅生成配置，请手动安装后运行: sing-box run -c {}",
            cfg_path.display()
        );
        // pid=0 表示无实际进程，调用方不得做存活验证
        return Ok(Launched {
            pid: 0,
            config_path: cfg_path,
        });
    };
    say!("检测到 {}，尝试启动...", bin.display());
    let log_path = cfg_path.with_extension("log");
    let log_file = std::fs::File::create(&log_path)?;
    let log_err = log_file.try_clone()?;
    let mut cmd = tokio::process::Command::new(&bin);
    cmd.args(["run", "-c", &cfg_path.to_string_lossy()])
        .stdout(std::process::Stdio::from(log_file))
        .stderr(std::process::Stdio::from(log_err));
    // 始终脱离进程组：server/CLI 退出时 sing-box 不被连坐（server 重启可 re-adopt）
    cmd.process_group(0);
    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(error) => {
            let _ = std::fs::remove_file(&cfg_path);
            return Err(error.into());
        }
    };
    let pid = child.id().ok_or_else(|| anyhow!("无法获取 sing-box PID"))?;
    say!(
        "已启动 pid={pid}，等待端口就绪... 日志: {}",
        log_path.display()
    );
    if !run::wait_for_ports(&all_ports, 5000).await {
        say!("端口未就绪，请检查日志:\n{}", run::tail_file(&log_path, 30));
        let _ = child.kill().await;
        let _ = child.wait().await;
        let _ = std::fs::remove_file(&cfg_path);
        return Err(anyhow!(
            "端口未就绪（{}），已终止本次启动",
            log_path.display()
        ));
    }
    say!("全部端口就绪");
    if !include.is_empty() {
        say!("仅 include 白名单内的站点才经节点，其余直连");
    }
    for p in ports_vec {
        say!(
            "  自检: curl -x {} {}",
            tester::socks_proxy_url(*p),
            settings.probe_url
        );
    }
    if listen != "127.0.0.1" {
        say!("监听 {listen}：内网其他机器可用 <本机IP>:<端口> 直连（无认证，注意暴露面）");
    }
    let now = chrono::Utc::now();
    let entries: Vec<RunningProxy> = selected
        .iter()
        .zip(ports_vec.iter())
        .map(|(node, p)| RunningProxy {
            port: *p,
            node_id: node.id.clone(),
            pid,
            config_path: cfg_path.to_string_lossy().to_string(),
            log_path: log_path.to_string_lossy().to_string(),
            started_at: Some(now),
        })
        .collect();
    if let Err(e) = ctx.put_running(entries).await {
        let _ = child.kill().await;
        let _ = child.wait().await;
        let _ = std::fs::remove_file(&cfg_path);
        return Err(e);
    }
    run::prune_old_files(
        &crate::store::singbox_dir(),
        20,
        "singbox-",
        &[cfg_path.clone(), log_path.clone()],
    );
    // sing-box 已脱离进程组分离运行；看护任务负责存活/失活处置，启动函数不等待子进程退出
    Ok(Launched {
        pid,
        config_path: cfg_path,
    })
}

/// 清理一次失败尝试：杀进程、删配置留日志、清运行态
pub async fn discard_attempt(ctx: &Ctx, port: u16, launched: &Launched) {
    if launched.pid != 0 {
        let _ = run::kill_pid(launched.pid, false);
        run::wait_for_pid_gone(launched.pid, 3000).await;
    }
    let _ = std::fs::remove_file(&launched.config_path);
    let _ = ctx.remove_running(&[port]).await;
}

/// 杀掉 running 表中指定端口的存活进程（多端口共享同一 pid，去重），并等待端口释放
/// 表内 pid 杀完端口仍占用时按端口兜底回收：pid 可能陈旧（回退路径会写入历史 pid），
/// 漏掉真正占端口的进程会让后续每次启动都误判成"未托管残留进程"
pub async fn stop_running_processes(st: &AppState, ports: &[u16]) {
    let mut handled = HashSet::new();
    for r in &st.running {
        if r.pid != 0
            && ports.contains(&r.port)
            && handled.insert(r.pid)
            && run::is_pid_alive(r.pid)
        {
            say!("停止旧进程 pid={} ...", r.pid);
            let _ = run::kill_pid(r.pid, false);
            if !run::wait_for_pid_gone(r.pid, 3000).await {
                let _ = run::kill_pid(r.pid, true);
                let _ = run::wait_for_pid_gone(r.pid, 3000).await;
            }
        }
    }
    if !run::wait_for_ports_free(ports, 1000).await {
        run::kill_port_listeners(ports).await;
    }
    let _ = run::wait_for_ports_free(ports, 3000).await;
}

/// 回滚运行映射到锚点：只改 `node_id，绝不覆盖` pid
///
/// pid 必须保持"当前真正占着端口的进程"：用锚点整行覆盖会把 pid 退回已死进程，
/// 下一轮 stop 按 pid 找不到占用者，切换从此连锁失败（auto 连续回退即由此而来）
pub async fn rollback_mapping(ctx: &Ctx, anchor: &[RunningProxy]) {
    let st = ctx.snapshot().await;
    let mut missing = Vec::new();
    for row in anchor {
        if st.running.iter().any(|r| r.port == row.port) {
            let _ = ctx.set_running_node(row.port, &row.node_id).await;
        } else {
            // 运行行已丢失：补回映射，pid 记 0（无进程，后续 stop/launch 以端口为准）
            missing.push(RunningProxy {
                pid: 0,
                ..row.clone()
            });
        }
    }
    if !missing.is_empty() {
        let _ = ctx.put_running(missing).await;
    }
}

/// 按运行态映射重新拉起 sing-box：解析节点 -> `launch_pairs` 重写运行态
/// 启动前不清运行行：成功由 `put_running` 覆盖，失败则保留原映射
/// （先清再起会在启动失败时让运行态凭空消失，看护与 switch 都再也找不回映射）
pub async fn relaunch_from_running(ctx: &Ctx, ports: &[u16]) -> Result<()> {
    let selected = {
        let st = ctx.state.read().await;
        resolve_mapped_nodes(&st, ports)?
    };
    launch_pairs(ctx, &selected, ports).await.map(|_| ())
}

/// 热切换核心：杀旧进程，按切换后的映射重启；新节点起不来则回退旧节点
/// 同进程整组一起停起（多端口共享 pid 时只动一个会杀掉整组进程）
pub async fn restart_running(ctx: &Ctx, ports: &[u16]) -> Result<()> {
    let group: Vec<u16> = {
        let st = ctx.snapshot().await;
        let g = crate::select::expand_pid_group(&st.running, ports);
        if g.is_empty() { ports.to_vec() } else { g }
    };
    let ports = group.as_slice();
    let old_entries: Vec<RunningProxy> = {
        let st = ctx.state.read().await;
        st.running
            .iter()
            .filter(|r| ports.contains(&r.port))
            .cloned()
            .collect()
    };
    let snap = ctx.snapshot().await;
    stop_running_processes(&snap, ports).await;
    if let Err(e) = relaunch_from_running(ctx, ports).await {
        say!("新节点启动失败，回退旧节点: {e}");
        rollback_mapping(ctx, &old_entries).await;
        let snap = ctx.snapshot().await;
        stop_running_processes(&snap, ports).await;
        if let Err(e2) = relaunch_from_running(ctx, ports).await {
            return Err(anyhow!(
                "回退旧节点也失败，请手动运行: proxytool run --ports {}: {e2}",
                ports
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            ));
        }
        return Err(anyhow!("已回退旧节点，本次切换未生效"));
    }
    Ok(())
}

/// 单端口启动：按候选顺序逐个尝试，启动+验证失败自动顺延下一个
pub async fn run_single_with_failover(
    ctx: &Ctx,
    ordered: Vec<Node>,
    port: u16,
    retries: usize,
    verify_url: &str,
    timeout: u64,
) -> Result<()> {
    let timeout = timeout.max(1);
    let ports_vec = vec![port];
    let mut queue: std::collections::VecDeque<Node> = ordered.into_iter().collect();
    let max_tries = retries.max(1);
    let mut attempts = 0;
    loop {
        let Some(node) = queue.pop_front() else {
            return Err(anyhow!("候选节点耗尽，代理启动失败"));
        };
        attempts += 1;
        if attempts > max_tries {
            return Err(anyhow!("已尝试 {max_tries} 个候选，均失败"));
        }
        say!(
            "尝试 {attempts}/{max_tries}: [{}] {}:{} {}ms",
            node.sub, node.addr, node.port, node.delay_ms
        );
        let launched = match launch_pairs(ctx, std::slice::from_ref(&node), &ports_vec).await {
            Ok(l) => l,
            Err(e) => {
                say!("  启动失败: {e}，下一个");
                continue;
            }
        };
        if launched.pid == 0 {
            return Err(anyhow!("未找到 sing-box，无法验证，已生成配置"));
        }
        // 与看护同判据：出口可用即算启动成功，目标站拒绝该出口不标死节点
        match ctx.health_of(port, verify_url, timeout).await {
            tester::Health::Ok => {
                say!("验证通过: {verify_url} 可达，代理就绪");
                return Ok(());
            }
            tester::Health::TargetRefused => {
                say!("验证通过（出口可用，{verify_url} 拒绝该出口），代理就绪");
                return Ok(());
            }
            tester::Health::Dead(cause) => {
                say!("  {}，标死该节点，下一个", cause.describe());
                let _ = ctx.mark_dead(&node.id).await;
                discard_attempt(ctx, port, &launched).await;
            }
            // 实例自身没起来或判据失效：据此判节点死会误杀，顺延下一个候选
            tester::Health::InstanceDown | tester::Health::Uncertain(_) => {
                say!("  实例未就绪或判据失效，不标死该节点，下一个");
                discard_attempt(ctx, port, &launched).await;
            }
        }
    }
}

/// 单节点全新上线并验证；验证失败标死清理返回 false
pub async fn launch_fresh(
    ctx: &Ctx,
    node: &Node,
    port: u16,
    verify_url: &str,
    timeout: u64,
) -> Result<bool> {
    let timeout = timeout.max(1);
    let launched = match launch_pairs(ctx, std::slice::from_ref(node), &[port]).await {
        Ok(l) => l,
        Err(e) => {
            say!("   上线失败: {e}");
            return Ok(false);
        }
    };
    if launched.pid == 0 {
        return Err(anyhow!("未找到 sing-box，无法验证，已生成配置"));
    }
    match ctx.health_of(port, verify_url, timeout).await {
        tester::Health::Ok => {
            say!("   验证通过: {verify_url} 可达");
            Ok(true)
        }
        tester::Health::TargetRefused => {
            say!("   验证通过（出口可用，{verify_url} 拒绝该出口）");
            Ok(true)
        }
        tester::Health::Dead(cause) => {
            say!("   {}，标死该节点", cause.describe());
            let _ = ctx.mark_dead(&node.id).await;
            discard_attempt(ctx, port, &launched).await;
            Ok(false)
        }
        // 无法验证不等于不可用：不标死节点，但本次实例要清理掉，否则残留进程占住端口
        tester::Health::InstanceDown | tester::Health::Uncertain(_) => {
            say!("   实例未就绪或判据失效，本次不判定该节点");
            discard_attempt(ctx, port, &launched).await;
            Ok(false)
        }
    }
}

/// 在役替换：停旧起新并验证；失败回退旧节点返回 false
/// 同进程整组一起停起；重拉失败会清空运行行，用锚点恢复映射后再回退
pub async fn replace_live(
    ctx: &Ctx,
    port: u16,
    new_id: &str,
    verify_url: &str,
    timeout: u64,
) -> Result<bool> {
    let timeout = timeout.max(1);
    // 锚点：切换前的整组运行行（回滚用）
    let (anchor, group) = {
        let st = ctx.snapshot().await;
        if !st.running.iter().any(|r| r.port == port) {
            say!("   端口运行态已消失，取消替换");
            return Ok(false);
        }
        let g = crate::select::expand_pid_group(&st.running, &[port]);
        let g = if g.is_empty() { vec![port] } else { g };
        let rows: Vec<RunningProxy> = st
            .running
            .iter()
            .filter(|r| g.contains(&r.port))
            .cloned()
            .collect();
        (rows, g)
    };
    ctx.set_running_node(port, new_id).await?;
    let snap = ctx.snapshot().await;
    stop_running_processes(&snap, &group).await;
    if let Err(e) = relaunch_from_running(ctx, &group).await {
        say!("   新节点启动失败: {e}，回退旧节点");
        rollback_mapping(ctx, &anchor).await;
        let snap = ctx.snapshot().await;
        stop_running_processes(&snap, &group).await;
        if let Err(e2) = relaunch_from_running(ctx, &group).await {
            say!("   回退也失败: {e2:#}");
        }
        // 起不来是本次切换的问题（端口/进程），不是节点不可用，不标死
        return Ok(false);
    }
    match ctx.health_of(port, verify_url, timeout).await {
        tester::Health::Ok => {
            say!("   替换验证通过: {verify_url} 可达");
            Ok(true)
        }
        // 目标拒绝新出口不等于新节点不可用，留在节点上，不回退
        tester::Health::TargetRefused => {
            say!("   替换验证通过（出口可用，{verify_url} 拒绝该出口）");
            Ok(true)
        }
        tester::Health::Dead(cause) => {
            say!("   {}，回退旧节点", cause.describe());
            let _ = ctx.mark_dead(new_id).await;
            rollback_mapping(ctx, &anchor).await;
            let snap = ctx.snapshot().await;
            stop_running_processes(&snap, &group).await;
            if let Err(e2) = relaunch_from_running(ctx, &group).await {
                say!("   回退也失败: {e2:#}");
            }
            Ok(false)
        }
        // 判据失效或实例没起来：无法断言新节点不可用，保守回退旧节点但不标死
        tester::Health::InstanceDown | tester::Health::Uncertain(_) => {
            say!("   实例未就绪或判据失效，保守回退旧节点（不标死新节点）");
            rollback_mapping(ctx, &anchor).await;
            let snap = ctx.snapshot().await;
            stop_running_processes(&snap, &group).await;
            if let Err(e2) = relaunch_from_running(ctx, &group).await {
                say!("   回退也失败: {e2:#}");
            }
            Ok(false)
        }
    }
}
