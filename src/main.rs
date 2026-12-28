mod client;
mod cmd;
mod config;
mod config_gen;
mod ctx;
mod db;
mod flow;
mod fmt;
mod ipinfo;
mod joblog;
mod model;
mod probe;
mod proxy;
mod recovery;
mod rpc;
mod run;
mod select;
mod server;
mod store;
mod sub;
mod tester;
mod watch;

use anyhow::{Result, anyhow};
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "proxytool",
    version,
    about = "高性能多协议订阅/测速/多出口 CLI (Rust, server 单写者架构)"
)]
struct Cli {
    /// 订阅清单 JSON 路径，默认 ~/.config/proxytool/subs.json，格式 [{name?,url}]
    #[arg(long, global = true)]
    subs: Option<String>,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// 订阅管理（清单来自 JSON，需显式 update 才更新节点，避免重复更新）
    Sub {
        #[command(subcommand)]
        cmd: SubCmd,
    },
    /// 测速
    Test {
        #[command(flatten)]
        opts: rpc::TestParams,
    },
    /// 去除失效
    Prune {
        #[command(flatten)]
        opts: rpc::PruneParams,
    },
    /// 本机公网 IP（本机网络视角直连执行；配置经 server 读取）
    Myip {
        #[arg(long, default_value_t = 10)]
        timeout: u64,
    },
    /// 小批量真实探测，全量测完取最快（`probe_url` 从 config 读取）
    Probe {
        #[command(flatten)]
        opts: rpc::ProbeParams,
    },
    /// 列表（经 RPC 读取）
    List {
        #[arg(long, default_value = "delay")]
        sort: String,
        #[arg(long, default_value_t = false)]
        alive_only: bool,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// 一键全流程：更新订阅 -> 测速 -> 去除失效 -> 真实探测 -> 启动代理 -> 常驻看护
    /// 默认提交即返回（job 在 server 内后台执行）；--follow 实时回显日志
    Auto {
        #[arg(long, default_value_t = false)]
        follow: bool,
        #[command(flatten)]
        opts: rpc::AutoParams,
    },
    /// 启动代理（单或多）
    Run {
        #[command(flatten)]
        opts: rpc::RunParams,
    },
    /// 状态（经 RPC 读取）
    Status {
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// 停止代理
    Stop {
        #[command(flatten)]
        opts: rpc::StopParams,
    },
    /// 切换节点（默认热切换，自动重启 sing-box 立即生效）
    Switch {
        #[command(flatten)]
        opts: rpc::SwitchParams,
    },
    /// 导出（经 RPC 读取）
    Export {
        #[arg(long, default_value = "uri")]
        format: String,
        #[arg(long, default_value_t = false)]
        alive_only: bool,
        #[arg(long)]
        output: Option<String>,
    },
    /// 补查 IP
    Ipinfo {
        #[command(flatten)]
        opts: rpc::IpinfoParams,
    },
    /// 常驻 server（单写者；所有写命令经它执行，CLI 缺 server 时自动拉起）
    Serve {
        /// 前台运行（调试用；默认后台分叉立即返回）
        #[arg(long, default_value_t = false)]
        foreground: bool,
        /// 停止 server（含其托管的所有代理与看护）
        #[arg(long, default_value_t = false)]
        stop: bool,
    },
}

#[derive(Subcommand)]
enum SubCmd {
    /// 仅展示 JSON 清单（不抓取）
    List,
    /// 抓取并更新节点（解析后自动去重）
    Update {
        #[arg(long)]
        name: Option<String>,
    },
}

async fn run_cmd<T: serde::Serialize>(cmd: &str, args: T, follow: bool) -> Result<()> {
    client::run_job(cmd, serde_json::to_value(args)?, follow).await
}

/// 同步只读 RPC；server 不可用时直接报错（不自动拉起，避免 read 命令产生副作用）
async fn rpc_read(cmd: &str, args: serde_json::Value) -> Result<serde_json::Value> {
    let resp = client::call_direct(cmd, args)
        .await
        .map_err(|e| anyhow!("{cmd} 读取失败（server 未运行或不可达）: {e}"))?;
    if !resp.ok {
        return Err(anyhow!(resp.error.unwrap_or_else(|| format!("{cmd} 失败"))));
    }
    Ok(resp.data.unwrap_or_default())
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let cli = Cli::parse();
    match cli.command {
        Commands::Serve { foreground, stop } => {
            server::serve(foreground, stop, cli.subs.clone()).await?
        }
        Commands::Sub { cmd } => match cmd {
            SubCmd::List => handle_sub_list(cli.subs.clone()).await?,
            SubCmd::Update { name } => {
                run_cmd(
                    "sub.update",
                    rpc::SubUpdateParams {
                        name,
                        subs: cli.subs.clone(),
                    },
                    true,
                )
                .await?;
            }
        },
        Commands::Test { opts } => run_cmd("test", opts, true).await?,
        Commands::Prune { opts } => {
            run_cmd("prune", opts, true).await?;
        }
        Commands::Myip { timeout } => handle_myip(timeout).await?,
        Commands::Probe { opts } => {
            run_cmd("probe", opts, true).await?;
        }
        Commands::List {
            sort,
            alive_only,
            json,
        } => handle_list(sort, alive_only, json).await?,
        Commands::Auto { follow, mut opts } => {
            opts.subs = cli.subs.clone();
            run_cmd("auto", &opts, follow).await?;
        }
        Commands::Run { opts } => run_cmd("run", opts, true).await?,
        Commands::Status { json } => handle_status(json).await?,
        Commands::Stop { opts } => run_cmd("stop", opts, true).await?,
        Commands::Switch { opts } => {
            run_cmd("switch", opts, true).await?;
        }
        Commands::Export {
            format,
            alive_only,
            output,
        } => handle_export(format, alive_only, output).await?,
        Commands::Ipinfo { opts } => {
            run_cmd("ipinfo", opts, true).await?;
        }
    }
    Ok(())
}

#[derive(serde::Deserialize)]
struct SubListEntry {
    name: String,
    url: String,
    updated_at: Option<chrono::DateTime<chrono::Utc>>,
}

async fn handle_sub_list(subs: Option<String>) -> Result<()> {
    let data = rpc_read("sub.list", serde_json::json!({ "subs": subs })).await?;
    let list: Vec<SubListEntry> = serde_json::from_value(data)?;
    for entry in list {
        println!(
            "{} -> {} updated:{:?}",
            entry.name, entry.url, entry.updated_at
        );
    }
    Ok(())
}

async fn handle_myip(timeout: u64) -> Result<()> {
    // 网络请求保留在 CLI 本地执行（反映调用者当前网络视角，TUN 开启时即实际出口）；
    // 仅配置读取走 RPC，保持 server 为数据唯一所有者
    let settings_value = rpc_read("settings.get", serde_json::Value::Null).await?;
    let settings: model::Settings = serde_json::from_value(settings_value)?;
    let api = settings.ip_api_url;
    println!("查询本机公网 IP -> {api}");
    match ipinfo::fetch_my_ip(&api, timeout).await {
        Ok((ip, cc)) => println!("本机: ip={ip} cc={cc}"),
        Err(e) => return Err(anyhow!("获取本机 IP 失败: {e}")),
    }
    Ok(())
}

#[allow(
    clippy::needless_pass_by_value,
    reason = "CLI 参数来自 clap 解析，owned String 无需优化"
)]
async fn handle_list(sort: String, alive_only: bool, json: bool) -> Result<()> {
    let state_value = rpc_read("state.get", serde_json::Value::Null).await?;
    let st: model::AppState = serde_json::from_value(state_value)?;
    let mut nodes = st.nodes;
    if alive_only {
        nodes.retain(|n| n.alive);
    }
    match sort.as_str() {
        "delay" => nodes.sort_by_key(select::delay_rank),
        "speed" => nodes.sort_by(|a, b| {
            let sa = a.speed_kbps.unwrap_or(0.0);
            let sb = b.speed_kbps.unwrap_or(0.0);
            sb.partial_cmp(&sa).unwrap_or(std::cmp::Ordering::Equal)
        }),
        "cc" => nodes.sort_by(|a, b| a.cc.cmp(&b.cc)),
        _ => select::sort_nodes_by_delay(&mut nodes),
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&nodes)?);
    } else {
        for (i, n) in nodes.iter().take(100).enumerate() {
            println!(
                "{:3} [{}] {:6} {:5}ms {:7.1}KB/s {:3} {:15}:{} ip={} cc={}",
                i,
                n.sub,
                n.r#type.as_str(),
                n.delay_ms,
                n.speed_kbps.unwrap_or(0.0),
                if n.alive { "OK" } else { "--" },
                n.addr,
                n.port,
                n.exit_ip.as_deref().unwrap_or("-"),
                n.cc.as_deref().unwrap_or("-")
            );
        }
        if nodes.len() > 100 {
            println!("... 共 {} 节点 仅显示前 100", nodes.len());
        }
    }
    Ok(())
}

async fn handle_status(json: bool) -> Result<()> {
    let state_value = rpc_read("state.get", serde_json::Value::Null).await?;
    let st: model::AppState = serde_json::from_value(state_value)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&st)?);
        return Ok(());
    }
    match st
        .meta
        .get("server.pid")
        .and_then(|v| v.parse::<u32>().ok())
    {
        Some(pid) if run::is_tool_alive(pid) => println!("server pid={pid} 运行中"),
        Some(pid) => println!("server pid={pid} 已退出（写命令将自动拉起）"),
        None => println!("server 未运行（写命令将自动拉起）"),
    }
    let mut ports: Vec<u16> = st.running.iter().map(|r| r.port).collect();
    ports.sort_unstable();
    println!(
        "共 {} 节点 存活 {} 端口 {:?}",
        st.nodes.len(),
        st.nodes.iter().filter(|n| n.alive).count(),
        ports
    );
    if st.running.is_empty() {
        println!("无运行中代理，请先 run/auto");
    }
    for r in &st.running {
        println!("{}", select::describe_running(&st, r));
    }
    Ok(())
}

#[allow(
    clippy::needless_pass_by_value,
    reason = "CLI 参数来自 clap 解析，owned String 无需优化"
)]
async fn handle_export(format: String, alive_only: bool, output: Option<String>) -> Result<()> {
    let nodes_value = rpc_read("export.get", serde_json::Value::Null).await?;
    let mut nodes: Vec<model::Node> = serde_json::from_value(nodes_value)?;
    if alive_only {
        nodes.retain(|n| n.alive);
    }
    let out = match format.as_str() {
        "json" => serde_json::to_string_pretty(&nodes)?,
        "uri" => nodes
            .iter()
            .map(|n| n.cred.clone())
            .collect::<Vec<_>>()
            .join("\n"),
        other => return Err(anyhow!("不支持的导出格式: {other}（仅支持 uri/json）")),
    };
    if let Some(p) = output {
        std::fs::write(&p, &out)?;
        println!("已导出到 {p}");
    } else {
        println!("{out}");
    }
    Ok(())
}

#[cfg(test)]
mod cli_tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn test_auto_parses_with_defaults() {
        let cli = Cli::try_parse_from(["proxytool", "auto"]).unwrap();
        match cli.command {
            Commands::Auto { follow, opts } => {
                assert!(!follow);
                assert_eq!(opts.port, 10808);
                assert_eq!(opts.batch_size, None);
                assert_eq!(opts.max_batches, None);
                assert!(!opts.skip_update);
            }
            _ => panic!("auto 解析到错误子命令"),
        }
    }

    #[test]
    fn test_daemon_flags_removed() {
        // 前台等待语义已删除：run/auto 恒 daemon，旧 flag 不再被接受
        assert!(Cli::try_parse_from(["proxytool", "run", "--daemon"]).is_err());
        assert!(Cli::try_parse_from(["proxytool", "auto", "--no-daemon"]).is_err());
    }

    #[test]
    fn test_auto_parses_overrides() {
        let cli = Cli::try_parse_from([
            "proxytool",
            "auto",
            "--port",
            "18282",
            "--filter",
            "HK",
            "--skip-test",
            "--follow",
        ])
        .unwrap();
        match cli.command {
            Commands::Auto { follow, opts } => {
                assert!(follow);
                assert_eq!(opts.port, 18282);
                assert_eq!(opts.filter.as_deref(), Some("HK"));
                assert!(opts.skip_test);
            }
            _ => panic!("auto 解析到错误子命令"),
        }
    }

    #[test]
    fn test_run_parses_multi_ports() {
        let cli = Cli::try_parse_from([
            "proxytool",
            "run",
            "--ports",
            "10808,10809",
            "--distinct-cc",
        ])
        .unwrap();
        match cli.command {
            Commands::Run { opts } => {
                assert_eq!(opts.ports.as_deref(), Some("10808,10809"));
                assert!(opts.distinct_cc);
            }
            _ => panic!("run 解析到错误子命令"),
        }
    }

    #[test]
    fn test_serve_flags() {
        let cli = Cli::try_parse_from(["proxytool", "serve"]).unwrap();
        match cli.command {
            Commands::Serve { foreground, stop } => {
                // 默认后台
                assert!(!foreground);
                assert!(!stop);
            }
            _ => panic!("serve 解析到错误子命令"),
        }
        let cli = Cli::try_parse_from(["proxytool", "serve", "--foreground"]).unwrap();
        match cli.command {
            Commands::Serve { foreground, stop } => {
                assert!(foreground && !stop);
            }
            _ => panic!("serve 解析到错误子命令"),
        }
    }
}
