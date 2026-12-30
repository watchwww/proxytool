mod client;

use std::io::Write as _;

use anyhow::{Result, anyhow, bail};
use clap::{Args, Parser, Subcommand};
use serde_json::{Value, json};

use proxytool_protocol::OpStatus;
use proxytool_protocol::model::{
    AppState, Node, PolicyField, ProxyPolicy, ProxyPolicyPatch, ProxyView, SettingsPatch,
};
use proxytool_protocol::rpc::{
    AutoParams, IpinfoParams, JobIdArgs, JobLogArgs, ProbeParams, ProxyCreateParams,
    ProxyNameParams, ProxyUpdateParams, PruneParams, RunParams, SettingsResetParams, StopParams,
    SubAddParams, SubRemoveParams, SubUpdateParams, SwitchParams, TestParams,
};

use crate::client::{Client, follow_job, render_resp};

#[derive(Parser)]
#[command(
    name = "proxytool",
    version,
    about = "proxytool CLI：经 Unix Socket 访问指定部署的 proxytool-server"
)]
struct Cli {
    /// 目标部署名（占位符：main/backup），默认 main
    #[arg(long, global = true, default_value = "main")]
    server: String,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// 管理持久 Proxy
    Proxy {
        #[command(subcommand)]
        cmd: ProxyCmd,
    },
    /// 启动单个临时 Proxy（不跨 Server 重启恢复）
    Run {
        #[command(flatten)]
        opts: RunParams,
    },
    /// 停止临时 Proxy（持久 Proxy 请用 proxy disable）
    Stop {
        #[command(flatten)]
        opts: StopParams,
    },
    /// 创建或更新持久 Proxy 并启用，执行完整订阅/测速/探测流程
    Auto {
        /// 实时跟踪后台 job 日志（Ctrl+C 只退出跟踪，不取消 job）
        #[arg(long, default_value_t = false)]
        follow: bool,
        #[command(flatten)]
        opts: AutoParams,
    },
    /// 切换运行中 Proxy 的节点
    Switch {
        #[command(flatten)]
        opts: SwitchParams,
    },
    /// 查看 Server 与 Proxy 状态
    Status {
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// 输出当前状态（节点凭证已剥离，仅供查看）
    State,
    /// 列出节点
    List {
        #[arg(long, default_value = "delay")]
        sort: String,
        #[arg(long, default_value_t = false)]
        alive_only: bool,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// 导出节点（显式返回凭证）
    Export {
        #[arg(long, default_value = "uri")]
        format: String,
        #[arg(long, default_value_t = false)]
        alive_only: bool,
        #[arg(long)]
        output: Option<String>,
    },
    /// 本机公网 IP（CLI 本地直连查询，仅从 Server 读取 ip_api_url）
    Myip {
        #[arg(long, default_value_t = 10)]
        timeout: u64,
    },
    /// 订阅管理
    Sub {
        #[command(subcommand)]
        cmd: SubCmd,
    },
    /// 测速
    Test {
        #[command(flatten)]
        opts: TestParams,
    },
    /// 去除失效节点
    Prune {
        #[command(flatten)]
        opts: PruneParams,
    },
    /// 小批量真实探测
    Probe {
        #[command(flatten)]
        opts: ProbeParams,
    },
    /// 补查节点 IP
    Ipinfo {
        #[command(flatten)]
        opts: IpinfoParams,
    },
    /// 后台任务日志与状态
    Job {
        #[command(subcommand)]
        cmd: JobCmd,
    },
    /// Server 默认业务配置管理（唯一真源为 SQLite）
    Settings {
        #[command(subcommand)]
        cmd: SettingsCmd,
    },
}

#[derive(Subcommand)]
enum SettingsCmd {
    /// 查看当前 Server 默认配置
    Get,
    /// 修改 Server 默认配置（整体校验、原子提交、按需对账）
    Set {
        /// 直接传入 SettingsPatch JSON（不能与单独字段参数同时使用）
        #[arg(long)]
        json: Option<String>,
        #[command(flatten)]
        patch: Box<SettingsArgs>,
    },
    /// 将全部或指定字段重置为默认值
    Reset {
        /// 待重置字段名；留空表示重置全部默认配置
        fields: Vec<String>,
    },
}

#[derive(Subcommand)]
enum ProxyCmd {
    /// 创建持久 Proxy（默认 disabled）
    Create {
        name: String,
        #[arg(long)]
        port: u16,
        #[arg(long, default_value_t = false)]
        enabled: bool,
        #[command(flatten)]
        policy: PolicyArgs,
    },
    /// 启用持久 Proxy
    Enable { name: String },
    /// 禁用持久 Proxy（先提交期望再停进程）
    Disable { name: String },
    /// 重启持久 Proxy（不改启用状态；disabled 时拒绝）
    Restart { name: String },
    /// 删除持久 Proxy
    Delete { name: String },
    /// 更新持久 Proxy 策略并重新对账
    Update {
        name: String,
        #[command(flatten)]
        policy: PolicyArgs,
    },
    /// 列出持久 Proxy 与临时 Proxy 状态
    List {
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum SubCmd {
    /// 显示订阅清单
    List,
    /// 添加或更新订阅源定义
    Add {
        /// 订阅名称
        name: String,
        /// 订阅 URL（仅允许 http://、https://、git+ssh://）
        url: String,
    },
    /// 删除订阅源及其独占节点
    Remove {
        /// 订阅名称
        name: String,
    },
    /// 抓取并更新订阅（同时更新节点库）
    Update {
        #[command(flatten)]
        opts: SubUpdateParams,
    },
}

#[derive(Subcommand)]
enum JobCmd {
    /// 查看任务状态
    Status { job_id: u64 },
    /// 读取任务日志片段
    Log {
        job_id: u64,
        #[arg(long, default_value_t = 0)]
        offset: u64,
        #[arg(long, default_value_t = 65536)]
        limit: usize,
    },
    /// 持续跟踪任务直至结束
    Follow { job_id: u64 },
}

/// Proxy 策略覆盖参数：不传=不修改（create 时为继承）；`inherit`/`null`=恢复继承；
/// countries/subscriptions 传空字符串或 `none` 表示显式空列表。
#[derive(Args, Default)]
struct PolicyArgs {
    #[arg(long)]
    subscriptions: Option<String>,
    #[arg(long)]
    countries: Option<String>,
    #[arg(long)]
    listen_addr: Option<String>,
    #[arg(long)]
    filter: Option<String>,
    #[arg(long)]
    strategy: Option<String>,
    #[arg(long)]
    watch_interval_secs: Option<String>,
    #[arg(long)]
    watch_timeout_secs: Option<String>,
    #[arg(long)]
    watch_fail_threshold: Option<String>,
    #[arg(long)]
    watch_cooldown_secs: Option<String>,
    #[arg(long)]
    verify_url: Option<String>,
    #[arg(long)]
    verify_timeout_secs: Option<String>,
    #[arg(long)]
    probe_concurrency: Option<String>,
    #[arg(long)]
    probe_batch_size: Option<String>,
}

/// Server 默认配置补丁参数；`include`/`countries` 传空字符串或 `none` 表示空列表。
#[derive(Args, Default)]
struct SettingsArgs {
    #[arg(long)]
    auto_recover: Option<bool>,
    #[arg(long)]
    recover_retry_secs: Option<u64>,
    #[arg(long)]
    recover_max_retry_secs: Option<u64>,
    #[arg(long)]
    auto_update: Option<bool>,
    #[arg(long)]
    update_interval_hours: Option<u64>,
    #[arg(long)]
    update_on_exhausted: Option<bool>,
    #[arg(long)]
    update_cooldown_secs: Option<u64>,
    #[arg(long)]
    test_concurrency: Option<usize>,
    #[arg(long)]
    page_size: Option<usize>,
    #[arg(long)]
    ip_api_url: Option<String>,
    #[arg(long)]
    listen_addr: Option<String>,
    #[arg(long)]
    watch_interval_secs: Option<u64>,
    #[arg(long)]
    watch_timeout_secs: Option<u64>,
    #[arg(long)]
    watch_fail_threshold: Option<usize>,
    #[arg(long)]
    watch_cooldown_secs: Option<u64>,
    #[arg(long)]
    replace_speed_ratio: Option<f64>,
    #[arg(long)]
    probe_batch_size: Option<usize>,
    #[arg(long)]
    probe_max_batches: Option<usize>,
    #[arg(long)]
    probe_concurrency: Option<usize>,
    #[arg(long)]
    probe_timeout: Option<u64>,
    #[arg(long)]
    verify_timeout_secs: Option<u64>,
    #[arg(long)]
    probe_url: Option<String>,
    #[arg(long)]
    include_enabled: Option<bool>,
    #[arg(long)]
    include: Option<String>,
    #[arg(long)]
    countries: Option<String>,
}

fn parse_csv_opt(raw: &Option<String>) -> Option<Vec<String>> {
    let raw = raw.as_deref()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
        return Some(Vec::new());
    }
    Some(
        trimmed
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
    )
}

fn build_settings_patch(a: &SettingsArgs) -> SettingsPatch {
    SettingsPatch {
        auto_recover: a.auto_recover,
        recover_retry_secs: a.recover_retry_secs,
        recover_max_retry_secs: a.recover_max_retry_secs,
        auto_update: a.auto_update,
        update_interval_hours: a.update_interval_hours,
        update_on_exhausted: a.update_on_exhausted,
        update_cooldown_secs: a.update_cooldown_secs,
        test_concurrency: a.test_concurrency,
        page_size: a.page_size,
        ip_api_url: a.ip_api_url.clone(),
        listen_addr: a.listen_addr.clone(),
        watch_interval_secs: a.watch_interval_secs,
        watch_timeout_secs: a.watch_timeout_secs,
        watch_fail_threshold: a.watch_fail_threshold,
        watch_cooldown_secs: a.watch_cooldown_secs,
        replace_speed_ratio: a.replace_speed_ratio,
        probe_batch_size: a.probe_batch_size,
        probe_max_batches: a.probe_max_batches,
        probe_concurrency: a.probe_concurrency,
        probe_timeout: a.probe_timeout,
        verify_timeout_secs: a.verify_timeout_secs,
        probe_url: a.probe_url.clone(),
        include_enabled: a.include_enabled,
        include: parse_csv_opt(&a.include),
        countries: parse_csv_opt(&a.countries),
    }
}

fn warn_if_non_loopback(addr: &str) {
    if let Ok(ip) = addr.trim().parse::<std::net::IpAddr>()
        && !ip.is_loopback()
    {
        eprintln!(
            "警告：listen_addr={ip} 为非回环地址，proxytool 代理端口无认证，将向对应网络暴露；请确认防火墙策略（proxytool 不会自动修改防火墙）"
        );
    }
}

fn is_inherit(raw: &str) -> bool {
    let t = raw.trim();
    t.eq_ignore_ascii_case("inherit") || t.eq_ignore_ascii_case("null")
}

fn parse_field<T>(
    raw: &Option<String>,
    parse: impl FnOnce(&str) -> Result<T>,
) -> Result<PolicyField<T>> {
    let Some(raw) = raw else {
        return Ok(PolicyField::Unset);
    };
    if is_inherit(raw) {
        return Ok(PolicyField::Inherit);
    }
    Ok(PolicyField::Set(parse(raw)?))
}

fn parse_list_field(raw: &Option<String>) -> Result<PolicyField<Vec<String>>> {
    let Some(raw) = raw else {
        return Ok(PolicyField::Unset);
    };
    if is_inherit(raw) {
        return Ok(PolicyField::Inherit);
    }
    let t = raw.trim();
    if t.is_empty() || t.eq_ignore_ascii_case("none") {
        return Ok(PolicyField::Set(Vec::new()));
    }
    let list = raw
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    Ok(PolicyField::Set(list))
}

fn parse_number<T: std::str::FromStr>(raw: &str) -> Result<T>
where
    T::Err: std::fmt::Display,
{
    raw.trim()
        .parse::<T>()
        .map_err(|e| anyhow!("非法数值 {raw:?}：{e}"))
}

fn build_patch(a: &PolicyArgs) -> Result<ProxyPolicyPatch> {
    Ok(ProxyPolicyPatch {
        subscriptions: parse_list_field(&a.subscriptions)?,
        countries: parse_list_field(&a.countries)?,
        listen_addr: parse_field(&a.listen_addr, |s| Ok(s.trim().to_string()))?,
        filter: parse_field(&a.filter, |s| Ok(s.to_string()))?,
        strategy: parse_field(&a.strategy, |s| Ok(s.trim().to_string()))?,
        watch_interval_secs: parse_field(&a.watch_interval_secs, parse_number::<u64>)?,
        watch_timeout_secs: parse_field(&a.watch_timeout_secs, parse_number::<u64>)?,
        watch_fail_threshold: parse_field(&a.watch_fail_threshold, parse_number::<usize>)?,
        watch_cooldown_secs: parse_field(&a.watch_cooldown_secs, parse_number::<u64>)?,
        verify_url: parse_field(&a.verify_url, |s| Ok(s.to_string()))?,
        verify_timeout_secs: parse_field(&a.verify_timeout_secs, parse_number::<u64>)?,
        probe_concurrency: parse_field(&a.probe_concurrency, parse_number::<usize>)?,
        probe_batch_size: parse_field(&a.probe_batch_size, parse_number::<usize>)?,
    })
}

fn patch_into_policy(patch: &ProxyPolicyPatch) -> ProxyPolicy {
    fn opt<T: Clone>(f: &PolicyField<T>) -> Option<T> {
        match f {
            PolicyField::Set(v) => Some(v.clone()),
            _ => None,
        }
    }
    ProxyPolicy {
        subscriptions: opt(&patch.subscriptions),
        countries: opt(&patch.countries),
        listen_addr: opt(&patch.listen_addr),
        filter: opt(&patch.filter),
        strategy: opt(&patch.strategy),
        watch_interval_secs: opt(&patch.watch_interval_secs),
        watch_timeout_secs: opt(&patch.watch_timeout_secs),
        watch_fail_threshold: opt(&patch.watch_fail_threshold),
        watch_cooldown_secs: opt(&patch.watch_cooldown_secs),
        verify_url: opt(&patch.verify_url),
        verify_timeout_secs: opt(&patch.verify_timeout_secs),
        probe_concurrency: opt(&patch.probe_concurrency),
        probe_batch_size: opt(&patch.probe_batch_size),
    }
}

async fn call_mutation(client: &Client, cmd: &str, args: Value) -> Result<()> {
    let resp = client.call(cmd, args).await?;
    let (ok, text) = render_resp(&resp);
    if ok {
        println!("{text}");
        Ok(())
    } else {
        bail!("{text}")
    }
}

async fn submit_job(client: &Client, cmd: &str, args: Value, follow: bool) -> Result<()> {
    let resp = client.call(cmd, args).await?;
    match resp.status {
        OpStatus::Rejected => bail!(
            "请求被拒绝（期望状态或任务未提交）：{}",
            resp.error.as_deref().unwrap_or("未知原因")
        ),
        OpStatus::Failed => bail!(
            "期望状态已提交，但操作失败：{}",
            resp.error.as_deref().unwrap_or("未知原因")
        ),
        OpStatus::Applied | OpStatus::Pending => {
            if resp.status == OpStatus::Pending {
                println!(
                    "期望状态已提交：{}",
                    resp.error.as_deref().unwrap_or("后台处理中")
                );
            }
            let data = resp
                .data
                .ok_or_else(|| anyhow!("{cmd} 响应缺少 job 信息"))?;
            let job_id = data
                .get("job_id")
                .and_then(Value::as_u64)
                .ok_or_else(|| anyhow!("{cmd} 响应缺少 job_id"))?;
            if follow {
                follow_job(client, job_id).await
            } else {
                let log = data.get("log").and_then(Value::as_str).unwrap_or("-");
                println!("已提交 job {cmd}#{job_id} 日志={log}（后台执行）");
                Ok(())
            }
        }
    }
}

async fn call_read(client: &Client, cmd: &str, args: Value) -> Result<Value> {
    let resp = client.call(cmd, args).await?;
    match resp.status {
        OpStatus::Applied => Ok(resp.data.unwrap_or(Value::Null)),
        _ => Err(anyhow!(
            "{}",
            resp.error.unwrap_or_else(|| format!("{cmd} 失败"))
        )),
    }
}

fn print_proxy_views(views: &[ProxyView]) {
    if views.is_empty() {
        println!("无 Proxy 定义");
        return;
    }
    for v in views {
        let watch = v
            .watch
            .as_ref()
            .map(|w| format!("last_ok={:?} fails={}", w.last_ok, w.fail_count))
            .unwrap_or_else(|| "未看护".to_string());
        println!(
            "{}\tport={}\tkind={}\tenabled={}\tobserved={}\tready={}\tproxy_id={}\tnode={}\twatch={}",
            v.name,
            v.port,
            v.kind,
            v.enabled,
            v.observed,
            v.proxy_ready,
            v.proxy_id,
            v.node_id.as_deref().unwrap_or("-"),
            watch
        );
    }
}

async fn handle_proxy(client: &Client, cmd: ProxyCmd) -> Result<()> {
    match cmd {
        ProxyCmd::Create {
            name,
            port,
            enabled,
            policy,
        } => {
            let patch = build_patch(&policy)?;
            let policy = patch_into_policy(&patch);
            if let Some(addr) = policy.listen_addr.as_deref() {
                warn_if_non_loopback(addr);
            }
            let params = ProxyCreateParams {
                name,
                port,
                enabled,
                policy,
            };
            call_mutation(client, "proxy.create", serde_json::to_value(params)?).await
        }
        ProxyCmd::Enable { name } => {
            call_mutation(
                client,
                "proxy.enable",
                serde_json::to_value(ProxyNameParams { name })?,
            )
            .await
        }
        ProxyCmd::Disable { name } => {
            call_mutation(
                client,
                "proxy.disable",
                serde_json::to_value(ProxyNameParams { name })?,
            )
            .await
        }
        ProxyCmd::Restart { name } => {
            call_mutation(
                client,
                "proxy.restart",
                serde_json::to_value(ProxyNameParams { name })?,
            )
            .await
        }
        ProxyCmd::Delete { name } => {
            call_mutation(
                client,
                "proxy.delete",
                serde_json::to_value(ProxyNameParams { name })?,
            )
            .await
        }
        ProxyCmd::Update { name, policy } => {
            let patch = build_patch(&policy)?;
            if let PolicyField::Set(addr) = &patch.listen_addr {
                warn_if_non_loopback(addr);
            }
            call_mutation(
                client,
                "proxy.update",
                serde_json::to_value(ProxyUpdateParams { name, patch })?,
            )
            .await
        }
        ProxyCmd::List { json } => {
            let data = call_read(client, "proxy.list", Value::Null).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                let views: Vec<ProxyView> = serde_json::from_value(data)?;
                print_proxy_views(&views);
            }
            Ok(())
        }
    }
}

async fn handle_status(client: &Client, json: bool) -> Result<()> {
    let data = call_read(client, "status.get", Value::Null).await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&data)?);
        return Ok(());
    }
    let deployment = data
        .get("deployment")
        .and_then(Value::as_str)
        .unwrap_or("-");
    let pid = data.get("server_pid").and_then(Value::as_u64).unwrap_or(0);
    let ver = data
        .get("server_version")
        .and_then(Value::as_str)
        .unwrap_or("-");
    let total = data.get("nodes_total").and_then(Value::as_u64).unwrap_or(0);
    let alive = data.get("nodes_alive").and_then(Value::as_u64).unwrap_or(0);
    println!("Server {deployment} pid={pid} version={ver} 节点 {alive}/{total} 存活");
    let views: Vec<ProxyView> =
        serde_json::from_value(data.get("proxies").cloned().unwrap_or_else(|| json!([])))?;
    print_proxy_views(&views);
    Ok(())
}

fn handle_nodes_list(nodes: &mut [Node], sort: &str) {
    match sort {
        "speed" => nodes.sort_by(|a, b| {
            b.speed_kbps
                .unwrap_or(0.0)
                .partial_cmp(&a.speed_kbps.unwrap_or(0.0))
                .unwrap_or(std::cmp::Ordering::Equal)
        }),
        "cc" => nodes.sort_by(|a, b| a.cc.cmp(&b.cc)),
        _ => nodes.sort_by_key(|n| {
            let rank = if n.alive && n.delay_ms > 0 {
                n.delay_ms
            } else {
                99999
            };
            (n.alive && n.probed && n.speed_kbps.is_none(), rank)
        }),
    }
}

async fn handle_list(client: &Client, sort: String, alive_only: bool, json: bool) -> Result<()> {
    let data = call_read(client, "state.get", Value::Null).await?;
    let st: AppState = serde_json::from_value(data)?;
    let mut nodes = st.nodes;
    if alive_only {
        nodes.retain(|n| n.alive);
    }
    handle_nodes_list(&mut nodes, &sort);
    if json {
        println!("{}", serde_json::to_string_pretty(&nodes)?);
        return Ok(());
    }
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
    Ok(())
}

fn write_private_file(path: &std::path::Path, content: &[u8]) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        bail!("导出目标不是普通文件：{}", path.display());
    }
    let mode = meta.mode() & 0o7777;
    if mode & 0o077 != 0 {
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid {
            bail!(
                "导出目标 {} 权限过宽（{:04o}）且属主非当前进程，拒绝写入",
                path.display(),
                mode
            );
        }
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(content)?;
    file.sync_all()?;
    Ok(())
}

async fn handle_export(
    client: &Client,
    format: String,
    alive_only: bool,
    output: Option<String>,
) -> Result<()> {
    let data = call_read(client, "export.get", Value::Null).await?;
    let mut nodes: Vec<Node> = serde_json::from_value(data)?;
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
        other => bail!("不支持的导出格式 {other:?}（仅支持 uri/json）"),
    };
    if let Some(p) = output {
        write_private_file(std::path::Path::new(&p), out.as_bytes())?;
        println!("已导出到 {p}（权限 0600）");
    } else {
        println!("{out}");
    }
    Ok(())
}

fn parse_myip_json(v: &Value) -> Option<(String, String)> {
    let ip = ["ip", "clientIp", "ip_addr", "query"]
        .iter()
        .find_map(|k| v.get(*k).and_then(Value::as_str))?;
    let cc = ["country_code", "countryCode", "country"]
        .iter()
        .find_map(|k| v.get(*k).and_then(Value::as_str))
        .or_else(|| {
            v.get("location")
                .and_then(|l| l.get("country_code"))
                .and_then(Value::as_str)
        })
        .unwrap_or("unknown");
    Some((ip.to_string(), cc.to_string()))
}

async fn handle_myip(client: &Client, timeout: u64) -> Result<()> {
    let settings = call_read(client, "settings.get", Value::Null).await?;
    let api = settings
        .get("ip_api_url")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("服务端配置缺少 ip_api_url"))?
        .to_string();
    println!("查询本机公网 IP -> {api}");
    let http = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(timeout.max(1)))
        .no_proxy()
        .user_agent("proxytool/0.1")
        .build()?;
    let txt = http.get(&api).send().await?.text().await?;
    let v: Value = serde_json::from_str(&txt).map_err(|e| anyhow!("解析本机 IP 响应失败：{e}"))?;
    let (ip, cc) = parse_myip_json(&v).ok_or_else(|| anyhow!("本机 IP 响应缺少 IP 字段"))?;
    println!("本机: ip={ip} cc={cc}");
    Ok(())
}

async fn handle_sub(client: &Client, cmd: SubCmd) -> Result<()> {
    match cmd {
        SubCmd::List => {
            let data = call_read(client, "sub.list", Value::Null).await?;
            let list = data.as_array().cloned().unwrap_or_default();
            if list.is_empty() {
                println!("无订阅定义");
                return Ok(());
            }
            for item in list {
                let name = item.get("name").and_then(Value::as_str).unwrap_or("-");
                let url = item.get("url").and_then(Value::as_str).unwrap_or("-");
                let updated = item
                    .get("updated_at")
                    .and_then(Value::as_str)
                    .unwrap_or("never");
                println!("{name} -> {url} updated:{updated}");
            }
            Ok(())
        }
        SubCmd::Add { name, url } => {
            call_mutation(
                client,
                "sub.add",
                serde_json::to_value(SubAddParams { name, url })?,
            )
            .await
        }
        SubCmd::Remove { name } => {
            call_mutation(
                client,
                "sub.remove",
                serde_json::to_value(SubRemoveParams { name })?,
            )
            .await
        }
        SubCmd::Update { opts } => {
            submit_job(client, "sub.update", serde_json::to_value(opts)?, true).await
        }
    }
}

async fn handle_job(client: &Client, cmd: JobCmd) -> Result<()> {
    match cmd {
        JobCmd::Status { job_id } => {
            let data = call_read(
                client,
                "job.status",
                serde_json::to_value(JobIdArgs { job_id })?,
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&data)?);
            Ok(())
        }
        JobCmd::Log {
            job_id,
            offset,
            limit,
        } => {
            let data = call_read(
                client,
                "job.log",
                serde_json::to_value(JobLogArgs {
                    job_id,
                    offset,
                    limit,
                })?,
            )
            .await?;
            if let Some(content) = data.get("content").and_then(Value::as_str) {
                print!("{content}");
                let _ = std::io::stdout().flush();
            }
            if data.get("more").and_then(Value::as_bool).unwrap_or(false) {
                println!(
                    "\n[还有更多日志，next_offset={}]",
                    data.get("next_offset")
                        .and_then(Value::as_u64)
                        .unwrap_or(offset)
                );
            }
            Ok(())
        }
        JobCmd::Follow { job_id } => follow_job(client, job_id).await,
    }
}

async fn handle_settings(client: &Client, cmd: SettingsCmd) -> Result<()> {
    match cmd {
        SettingsCmd::Get => {
            let data = call_read(client, "settings.get", Value::Null).await?;
            println!("{}", serde_json::to_string_pretty(&data)?);
            Ok(())
        }
        SettingsCmd::Set { json, patch } => {
            let flag_patch = build_settings_patch(&patch);
            let effective = match json {
                Some(raw) => {
                    if flag_patch != SettingsPatch::default() {
                        bail!("--json 不能与单独字段参数同时使用");
                    }
                    serde_json::from_str::<SettingsPatch>(&raw)
                        .map_err(|e| anyhow!("解析 --json 失败：{e}"))?
                }
                None => flag_patch,
            };
            if effective == SettingsPatch::default() {
                bail!("未指定任何配置字段");
            }
            if let Some(addr) = effective.listen_addr.as_deref() {
                warn_if_non_loopback(addr);
            }
            call_mutation(client, "settings.set", serde_json::to_value(effective)?).await
        }
        SettingsCmd::Reset { fields } => {
            call_mutation(
                client,
                "settings.reset",
                serde_json::to_value(SettingsResetParams { fields })?,
            )
            .await
        }
    }
}

async fn run(cli: Cli) -> Result<()> {
    let client = Client::for_server(&cli.server)?;
    match cli.command {
        Commands::Proxy { cmd } => handle_proxy(&client, cmd).await,
        Commands::Run { opts } => call_mutation(&client, "run", serde_json::to_value(opts)?).await,
        Commands::Stop { opts } => {
            call_mutation(&client, "stop", serde_json::to_value(opts)?).await
        }
        Commands::Auto { follow, opts } => {
            submit_job(&client, "auto", serde_json::to_value(opts)?, follow).await
        }
        Commands::Switch { opts } => {
            call_mutation(&client, "switch", serde_json::to_value(opts)?).await
        }
        Commands::Status { json } => handle_status(&client, json).await,
        Commands::State => {
            let data = call_read(&client, "state.get", Value::Null).await?;
            println!("{}", serde_json::to_string_pretty(&data)?);
            Ok(())
        }
        Commands::List {
            sort,
            alive_only,
            json,
        } => handle_list(&client, sort, alive_only, json).await,
        Commands::Export {
            format,
            alive_only,
            output,
        } => handle_export(&client, format, alive_only, output).await,
        Commands::Myip { timeout } => handle_myip(&client, timeout).await,
        Commands::Sub { cmd } => handle_sub(&client, cmd).await,
        Commands::Test { opts } => {
            submit_job(&client, "test", serde_json::to_value(opts)?, true).await
        }
        Commands::Prune { opts } => {
            submit_job(&client, "prune", serde_json::to_value(opts)?, true).await
        }
        Commands::Probe { opts } => {
            submit_job(&client, "probe", serde_json::to_value(opts)?, true).await
        }
        Commands::Ipinfo { opts } => {
            submit_job(&client, "ipinfo", serde_json::to_value(opts)?, true).await
        }
        Commands::Job { cmd } => handle_job(&client, cmd).await,
        Commands::Settings { cmd } => handle_settings(&client, cmd).await,
    }
}

fn main() {
    // 必须在创建运行时及打开任何导出文件前设置进程级安全 umask（S02）
    // SAFETY: main 启动阶段单线程执行，umask 无内存安全风险。
    unsafe {
        libc::umask(0o077);
    }
    let cli = Cli::parse();
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("错误：初始化运行时失败：{e}");
            std::process::exit(1);
        }
    };
    if let Err(e) = rt.block_on(crate::run(cli)) {
        eprintln!("错误：{e:#}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn server_flag_addresses_backup() {
        let cli = Cli::try_parse_from(["proxytool", "--server", "backup", "status"]).unwrap();
        assert_eq!(cli.server, "backup");
        assert!(matches!(cli.command, Commands::Status { .. }));
        let client = Client::for_server(&cli.server).unwrap();
        assert!(
            client.socket().to_string_lossy().contains("backup")
                || std::env::var_os("PROXYTOOL_SOCKET").is_some()
        );
    }

    #[test]
    fn serve_command_removed() {
        assert!(Cli::try_parse_from(["proxytool", "serve"]).is_err());
    }

    #[test]
    fn run_and_stop_reject_old_multi_flags() {
        assert!(Cli::try_parse_from(["proxytool", "run", "--ports", "10808,10809"]).is_err());
        assert!(Cli::try_parse_from(["proxytool", "run", "--count", "2"]).is_err());
        assert!(Cli::try_parse_from(["proxytool", "stop", "--all"]).is_err());
        assert!(Cli::try_parse_from(["proxytool", "stop"]).is_ok());
        let cli = Cli::try_parse_from(["proxytool", "run", "--port", "10809"]).unwrap();
        match cli.command {
            Commands::Run { opts } => assert_eq!(opts.port, 10809),
            _ => panic!("解析到错误子命令"),
        }
    }

    #[test]
    fn proxy_update_countries_empty_and_inherit() {
        let cli =
            Cli::try_parse_from(["proxytool", "proxy", "update", "default", "--countries", ""])
                .unwrap();
        match cli.command {
            Commands::Proxy {
                cmd: ProxyCmd::Update { name, policy },
            } => {
                assert_eq!(name, "default");
                let patch = build_patch(&policy).unwrap();
                assert_eq!(patch.countries, PolicyField::Set(vec![]));
                assert_eq!(patch.filter, PolicyField::Unset);
            }
            _ => panic!("解析到错误子命令"),
        }
        let cli = Cli::try_parse_from([
            "proxytool",
            "proxy",
            "update",
            "default",
            "--countries",
            "JP,US",
            "--filter",
            "inherit",
        ])
        .unwrap();
        match cli.command {
            Commands::Proxy {
                cmd: ProxyCmd::Update { policy, .. },
            } => {
                let patch = build_patch(&policy).unwrap();
                assert_eq!(
                    patch.countries,
                    PolicyField::Set(vec!["JP".into(), "US".into()])
                );
                assert_eq!(patch.filter, PolicyField::Inherit);
            }
            _ => panic!("解析到错误子命令"),
        }
    }

    #[test]
    fn proxy_create_defaults_disabled_and_policy_inherits() {
        let cli = Cli::try_parse_from([
            "proxytool",
            "proxy",
            "create",
            "jp",
            "--port",
            "10900",
            "--countries",
            "none",
        ])
        .unwrap();
        match cli.command {
            Commands::Proxy {
                cmd:
                    ProxyCmd::Create {
                        name,
                        port,
                        enabled,
                        policy,
                    },
            } => {
                assert_eq!(name, "jp");
                assert_eq!(port, 10900);
                assert!(!enabled);
                let p = patch_into_policy(&build_patch(&policy).unwrap());
                assert_eq!(p.countries, Some(vec![]));
                assert_eq!(p.filter, None);
            }
            _ => panic!("解析到错误子命令"),
        }
    }

    #[test]
    fn auto_defaults_and_follow_flag() {
        let cli = Cli::try_parse_from(["proxytool", "auto"]).unwrap();
        match cli.command {
            Commands::Auto { follow, opts } => {
                assert!(!follow);
                assert_eq!(opts.port, 10808);
                assert_eq!(opts.name, None);
            }
            _ => panic!("解析到错误子命令"),
        }
        let cli = Cli::try_parse_from(["proxytool", "auto", "--follow", "--name", "jp"]).unwrap();
        match cli.command {
            Commands::Auto { follow, opts } => {
                assert!(follow);
                assert_eq!(opts.name.as_deref(), Some("jp"));
            }
            _ => panic!("解析到错误子命令"),
        }
    }

    #[test]
    fn server_subcommand_removed_and_settings_and_sub_parse() {
        assert!(Cli::try_parse_from(["proxytool", "server", "restart"]).is_err());
        assert!(Cli::try_parse_from(["proxytool", "sub", "list", "--subs", "a"]).is_err());

        let cli = Cli::try_parse_from([
            "proxytool",
            "--server",
            "backup",
            "settings",
            "set",
            "--probe-timeout",
            "10",
            "--listen-addr",
            "0.0.0.0",
            "--countries",
            "JP,US",
            "--auto-update",
            "false",
        ])
        .unwrap();
        assert_eq!(cli.server, "backup");
        match cli.command {
            Commands::Settings {
                cmd: SettingsCmd::Set { json, patch },
            } => {
                assert!(json.is_none());
                let p = build_settings_patch(&patch);
                assert_eq!(p.probe_timeout, Some(10));
                assert_eq!(p.listen_addr.as_deref(), Some("0.0.0.0"));
                assert_eq!(p.countries, Some(vec!["JP".into(), "US".into()]));
                assert_eq!(p.auto_update, Some(false));
            }
            _ => panic!("解析到错误子命令"),
        }

        let cli = Cli::try_parse_from([
            "proxytool",
            "settings",
            "reset",
            "probe_timeout",
            "listen_addr",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Commands::Settings {
                cmd: SettingsCmd::Reset { fields }
            } if fields == vec!["probe_timeout".to_string(), "listen_addr".to_string()]
        ));

        let cli = Cli::try_parse_from([
            "proxytool",
            "sub",
            "add",
            "main",
            "https://example.com/sub.txt",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Commands::Sub {
                cmd: SubCmd::Add { name, url }
            } if name == "main" && url == "https://example.com/sub.txt"
        ));

        let cli = Cli::try_parse_from([
            "proxytool",
            "proxy",
            "update",
            "default",
            "--listen-addr",
            "127.0.0.1",
        ])
        .unwrap();
        match cli.command {
            Commands::Proxy {
                cmd: ProxyCmd::Update { policy, .. },
            } => {
                let p = build_patch(&policy).unwrap();
                assert_eq!(p.listen_addr, PolicyField::Set("127.0.0.1".into()));
            }
            _ => panic!("解析到错误子命令"),
        }
    }

    #[test]
    fn write_private_file_tightens_existing_and_rejects_symlink() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "proxytool-cli-priv-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("export.uri");
        std::fs::write(&target, "old").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
        write_private_file(&target, b"vless://secret").unwrap();
        assert_eq!(
            std::fs::symlink_metadata(&target)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "vless://secret");

        let link = dir.join("export-link.uri");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(write_private_file(&link, b"bad").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
