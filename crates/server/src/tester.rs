use anyhow::Result;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;

use proxytool_core::model::Node;

static PROXY_CLIENTS: OnceLock<Mutex<HashMap<(String, u64), reqwest::Client>>> = OnceLock::new();
static SINGBOX_BIN: OnceLock<Mutex<Option<PathBuf>>> = OnceLock::new();

/// 按 (代理, 超时) 缓存复用 Client：每次新建会丢掉连接池，几百节点就是几百次重复 TLS 握手
fn client_for(proxy_url: &str, timeout_secs: u64) -> Option<reqwest::Client> {
    let mut m = PROXY_CLIENTS
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let key = (proxy_url.to_string(), timeout_secs);
    if let Some(c) = m.get(&key) {
        return Some(c.clone());
    }
    let proxy = reqwest::Proxy::all(proxy_url).ok()?;
    let client = reqwest::Client::builder()
        .proxy(proxy)
        .timeout(Duration::from_secs(timeout_secs))
        .user_agent("proxytool/0.1")
        .build()
        .ok()?;
    m.insert(key, client.clone());
    drop(m);
    Some(client)
}

/// sing-box 路径缓存：成功才记；未安装时每次重查，装完即生效
pub fn singbox_bin() -> Option<PathBuf> {
    let cache = SINGBOX_BIN.get_or_init(|| Mutex::new(None));
    let value = cache.lock().unwrap_or_else(PoisonError::into_inner).clone();
    if let Some(p) = value {
        return Some(p);
    }
    let p = which::which("sing-box").ok()?;
    *cache.lock().unwrap_or_else(PoisonError::into_inner) = Some(p.clone());
    Some(p)
}

pub async fn tcping(addr: &str, port: u16, timeout: Duration) -> i32 {
    let target = format!("{addr}:{port}");
    let start = Instant::now();
    let res = tokio::time::timeout(timeout, TcpStream::connect(target)).await;
    match res {
        Ok(Ok(_)) => i32::try_from(start.elapsed().as_millis()).unwrap_or(i32::MAX),
        _ => -1,
    }
}

fn apply_tcping_result(node: &mut Node, delay_ms: i32) {
    node.delay_ms = if delay_ms >= 0 { delay_ms.max(1) } else { -1 };
    node.alive = delay_ms >= 0;
    node.speed_kbps = None;
    node.exit_ip = None;
    node.cc = None;
    node.probed = false;
    node.last_test_at = Some(chrono::Utc::now());
}

pub async fn test_nodes_tcping(nodes: &mut [Node], concurrency: usize, timeout_secs: u64) {
    let timeout = Duration::from_secs(timeout_secs);
    let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(concurrency.max(1)));
    let mut handles = Vec::new();
    let addrs: Vec<(String, u16)> = nodes.iter().map(|n| (n.addr.clone(), n.port)).collect();
    for (idx, (addr, port)) in addrs.into_iter().enumerate() {
        let sem = sem.clone();
        handles.push(tokio::spawn(async move {
            let _permit = sem.acquire_owned().await.unwrap();
            let d = tcping(&addr, port, timeout).await;
            (idx, d)
        }));
    }
    let total = handles.len();
    let mut done = 0usize;
    for h in handles {
        if let Ok((idx, d)) = h.await {
            apply_tcping_result(&mut nodes[idx], d);
            done += 1;
            if done.is_multiple_of(500) || done == total {
                tracing::info!("tcping 进度 {done}/{total}");
            }
        }
    }
}

// RealPing：通过临时 sing-box socks 代理测试
pub async fn test_nodes_realping(
    nodes: &mut [Node],
    concurrency: usize,
    timeout_secs: u64,
    with_ipinfo: bool,
    ip_api_url: &str,
    probe_url: &str,
    work_dir: &Path,
) -> Result<()> {
    if singbox_bin().is_none() {
        return Err(anyhow::anyhow!(
            "realping 需要 sing-box；如只需端口筛选请使用 --mode tcping"
        ));
    }

    let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(concurrency.max(1)));
    let probe_url = probe_url.to_string();
    let ip_api_url = ip_api_url.to_string();
    let work_dir = work_dir.to_path_buf();
    let clones = nodes.to_vec();
    let mut handles = Vec::with_capacity(clones.len());
    for (idx, node) in clones.into_iter().enumerate() {
        let sem = sem.clone();
        let probe_url = probe_url.clone();
        let ip_api_url = ip_api_url.clone();
        let work_dir = work_dir.clone();
        handles.push(tokio::spawn(async move {
            let _permit = sem.acquire_owned().await.unwrap();
            let mut result =
                probe_single_node(&node, &probe_url, &ip_api_url, timeout_secs, &work_dir).await;
            if !with_ipinfo {
                result.ip = None;
                result.cc = None;
            }
            (idx, result)
        }));
    }
    for handle in handles {
        if let Ok((idx, result)) = handle.await
            && let Some(node) = nodes.get_mut(idx)
        {
            apply_probe_result(node, result);
        }
    }
    Ok(())
}

pub fn is_probe_success(status: u16) -> bool {
    (200..400).contains(&status)
}

/// 反滥用限流：连接、DNS、TLS、HTTP 全通，只是目标方挡了页面内容
pub const fn is_rate_limited(status: u16) -> bool {
    matches!(status, 429 | 403)
}

/// 节点是否把请求送到了目标站：2xx/3xx 成功，429/403 表示连接/DNS/TLS/HTTP 全通，
/// 只是目标方按出口 IP 拒绝了内容。**这是所有"该节点能不能用"判定的唯一真源**，
/// 探测/验证/切换/看护必须共用，否则会出现"probe 选出、run 又标死"的自相残杀
pub fn is_reachable(status: u16) -> bool {
    is_probe_success(status) || is_rate_limited(status)
}

/// 经代理的健康判定：所有"该节点能不能用"的路径（看护/切换/启动验证）共用
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Health {
    /// 目标站正常响应，且出口不是本机，采样达到质量门槛
    Ok,
    /// 出口可用，目标按出口 IP 拒绝页面内容（403/429）：只保活、不参与评分，不计失败
    TargetRefused,
    /// 出口可用，但没有有效质量样本（空响应、超时、慢速），仅可兜底
    Degraded,
    /// 确凿不可用
    Dead(DeadCause),
    /// 探针通道连不上：本地实例或配置的问题，与节点无关，须重启实例而非标死节点
    InstanceDown,
    /// 判据本身失效：此时不做任何判定，更不标死
    Uncertain(UncertainCause),
}

/// 健康判定顺带拿到的实测数据，供回写在役节点展示字段
#[derive(Debug, Clone, PartialEq)]
pub struct HealthStats {
    pub speed_kbps: Option<f64>,
    pub delay_ms: i32,
    pub exit_ip: String,
    pub cc: String,
}

/// 判定结果 + 实测数据：出口已确认时回写质量，降级时清除旧速度
#[derive(Debug, Clone, PartialEq)]
pub struct HealthOutcome {
    pub health: Health,
    pub stats: Option<HealthStats>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeadCause {
    /// 目标与出口探针都不通：节点出不去网
    ExitUnreachable,
    /// 出口 IP 与本机公网 IP 相同：流量没真正经节点出去（回国/直连型节点）
    DirectExit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UncertainCause {
    /// 出口探针站点自身不可用（直连对照同样失败），无法区分节点死与站点故障
    ExitProbeUnavailable,
    /// 目标可达但没拿到出口 IP：无法确认流量真经节点出去，不报 Ok 也不标死
    ExitIpUnknown,
    /// 整体超出判定预算：链路异常慢，本轮不下结论，下轮重试
    ProbeTimeout,
}

impl DeadCause {
    pub const fn describe(self) -> &'static str {
        match self {
            Self::ExitUnreachable => "出口不可达",
            Self::DirectExit => "出口等于本机（流量未真正经节点）",
        }
    }
}

impl UncertainCause {
    pub const fn describe(self) -> &'static str {
        match self {
            Self::ExitProbeUnavailable => "出口探针站点不可用",
            Self::ExitIpUnknown => "出口 IP 未取到，无法确认流量经节点",
            Self::ProbeTimeout => "判定超时",
        }
    }
}

/// 经探针通道判定节点健康。`probe_port` 是专供探针的回环入站（无条件走该节点），
/// 由配置生成保证经节点，不依赖 include 命中——否则 `final: direct` 会让探针直连，
/// 节点死了探针照样通，看护永远判"节点在线"
/// **只以出口是否可用判节点死活**：目标站按 IP 拒绝（如 chatgpt 挡机场出口）时若判死，
/// 会逐个标死候选，一轮轮扫下去能把整个节点池清空
pub async fn health_via_proxy(
    probe_port: u16,
    target: &str,
    ip_url: &str,
    local_ip: Option<&str>,
    timeout: u64,
) -> HealthOutcome {
    // 总闸：各步虽有各自超时，串起来仍能把看护周期拖长（曾达 26s）。
    // 预算是各步之和再放宽 2s，正常不会触发；触发即判 Uncertain，不下结论
    let budget = Duration::from_secs(timeout + IPINFO_TIMEOUT_SECS + 2);
    // 类型擦除：本判定嵌在 server 的 job future 深处，具体类型层层嵌套会触及
    // 编译器的递归深度上限（recursion_depth_exceeding_limit）
    let judge: Pin<Box<dyn Future<Output = HealthOutcome> + Send + '_>> =
        Box::pin(judge_health(probe_port, target, ip_url, local_ip, timeout));
    tokio::time::timeout(budget, judge)
        .await
        .unwrap_or(HealthOutcome {
            health: Health::Uncertain(UncertainCause::ProbeTimeout),
            stats: None,
        })
}

/// `health_via_proxy` 的判定主体，独立成函数以免 future 嵌套过深
async fn judge_health(
    probe_port: u16,
    target: &str,
    ip_url: &str,
    local_ip: Option<&str>,
    timeout: u64,
) -> HealthOutcome {
    // 探针通道连不上是实例问题（未就绪/配置过时），不能据此判节点死
    if !probe_channel_alive(probe_port).await {
        return HealthOutcome {
            health: Health::InstanceDown,
            stats: None,
        };
    }
    let proxy = socks_proxy_url(probe_port);
    let ip_timeout = timeout.min(IPINFO_TIMEOUT_SECS);
    // 目标与出口**并行**：出口 IP 无论如何都要拿（判"出口是本机"），
    // 串行等待两个互不依赖的请求只会白白叠加看护延迟
    let (target, exit) = tokio::join!(
        http_get_via_socks(&proxy, target, timeout, SPEED_SAMPLE_BYTES),
        probe_exit_ip(&proxy, ip_url, ip_timeout)
    );
    let target_status = target.map(|(s, _, _)| s);
    let target_reachable = target_status.is_some_and(is_reachable);
    let speed = target.and_then(|(s, bytes, ms)| quality_speed(s, bytes, ms));
    // 目标与出口都不通时，先直连对照同一站点：探针站点自己挂了就不能下死亡结论，
    // 否则一次站点抖动会把整池节点标死（2026-09-14 事故的同类风险）
    if exit.is_none()
        && !target_reachable
        && crate::ipinfo::fetch_my_ip(ip_url, ip_timeout)
            .await
            .is_err()
    {
        return HealthOutcome {
            health: Health::Uncertain(UncertainCause::ExitProbeUnavailable),
            stats: None,
        };
    }
    let mut health = decide_health(
        target_reachable,
        exit.as_ref().map(|(ip, _)| ip.as_str()),
        local_ip,
    );
    if health == Health::Ok && speed.is_none() {
        health = without_quality(target_status);
    }
    let stats = match (health, exit) {
        (Health::Ok | Health::Degraded | Health::TargetRefused, Some((exit_ip, cc))) => {
            Some(HealthStats {
                speed_kbps: speed,
                delay_ms: target.map_or(-1, |(_, _, ms)| ms),
                exit_ip,
                cc,
            })
        }
        _ => None,
    };
    HealthOutcome { health, stats }
}

/// 目标可达但没拿到有效速度样本：403/429 是目标方拒绝该出口（链路可用）→ 保活；
/// 其余（空响应、超时、慢速）才是质量不足
fn without_quality(status: Option<u16>) -> Health {
    if status.is_some_and(is_rate_limited) {
        Health::TargetRefused
    } else {
        Health::Degraded
    }
}

/// 经代理取出口 IP 与国家码（读响应体解析）
async fn probe_exit_ip(proxy: &str, ip_url: &str, timeout: u64) -> Option<(String, String)> {
    crate::ipinfo::fetch_ip_via_proxy(proxy, ip_url, timeout).await
}

/// 判定真源（纯函数，便于穷举分支）
/// `local_ip` 缺失时**绝不产生 `DirectExit`**：拿不到基线就不能断言"出口是本机"
pub fn decide_health(
    target_reachable: bool,
    exit_ip: Option<&str>,
    local_ip: Option<&str>,
) -> Health {
    if let (Some(exit), Some(local)) = (exit_ip, local_ip)
        && ip_eq(exit, local)
    {
        return Health::Dead(DeadCause::DirectExit);
    }
    if target_reachable {
        // 目标可达但出口 IP 没拿到：无法确认流量真经节点出去（可能是直连/泄漏），
        // 不报 Ok 也不标死，交下一轮重试。否则 store 里仍是 -1ms/ip=- 的假活展示
        if exit_ip.is_none() {
            Health::Uncertain(UncertainCause::ExitIpUnknown)
        } else {
            Health::Ok
        }
    } else if exit_ip.is_some() {
        Health::Degraded
    } else {
        Health::Dead(DeadCause::ExitUnreachable)
    }
}

/// IP 相等比较：解析为 `IpAddr` 后比，兼容 IPv6 压缩写法与 `::ffff:` v4 映射；
/// 任一侧解析失败一律视为不等（宁可放过，也不误判"出口是本机"）
pub fn ip_eq(a: &str, b: &str) -> bool {
    match (a.trim().parse::<IpAddr>(), b.trim().parse::<IpAddr>()) {
        (Ok(x), Ok(y)) => normalize_ip(x) == normalize_ip(y),
        _ => false,
    }
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    }
}

/// 探针通道是否可连（500ms 快速判定，不拖长看护周期）
pub(crate) async fn probe_channel_alive(port: u16) -> bool {
    tokio::time::timeout(
        Duration::from_millis(500),
        TcpStream::connect(("127.0.0.1", port)),
    )
    .await
    .is_ok_and(|r| r.is_ok())
}

/// 速度 KB/s = 字节 / 1024 / 秒
pub fn calc_speed_kbps(bytes: usize, elapsed_ms: i32) -> Option<f64> {
    if elapsed_ms <= 0 {
        return None;
    }
    #[allow(clippy::cast_precision_loss, reason = "速度计算只需近似精度，f64 足够")]
    Some(bytes as f64 / 1024.0 / (f64::from(elapsed_ms) / 1000.0))
}

/// 计算分批区间 [start,end)，供小批量探测使用
pub fn calc_batches(
    total: usize,
    batch_size: usize,
    max_batches: Option<usize>,
) -> Vec<(usize, usize)> {
    if batch_size == 0 || total == 0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut start = 0;
    while start < total {
        if let Some(m) = max_batches
            && out.len() >= m
        {
            break;
        }
        let end = (start + batch_size).min(total);
        out.push((start, end));
        start = end;
    }
    out
}

pub fn socks_proxy_url(port: u16) -> String {
    format!("socks5h://127.0.0.1:{port}")
}

static RESERVED_PORTS: OnceLock<Mutex<HashSet<u16>>> = OnceLock::new();

struct ReservedPort(u16);

impl Drop for ReservedPort {
    fn drop(&mut self) {
        if let Some(ports) = RESERVED_PORTS.get() {
            let mut ports = ports.lock().unwrap_or_else(PoisonError::into_inner);
            ports.remove(&self.0);
        }
    }
}

fn pick_free_port() -> Option<ReservedPort> {
    let ports = RESERVED_PORTS.get_or_init(|| Mutex::new(HashSet::new()));
    for _ in 0..32 {
        // 单次 bind 失败只重试，不直接返回（否则循环形同虚设）
        let Ok(listener) = std::net::TcpListener::bind("127.0.0.1:0") else {
            continue;
        };
        let Ok(addr) = listener.local_addr() else {
            continue;
        };
        let port = addr.port();
        drop(listener);
        let mut reserved = ports.lock().unwrap_or_else(PoisonError::into_inner);
        if reserved.insert(port) {
            return Some(ReservedPort(port));
        }
    }
    None
}

/// 仅取状态码、不读响应体的保活用请求
pub const NO_BODY: usize = 0;
/// 看护与测速使用同一采样上限，包含建连时间
pub const SPEED_SAMPLE_BYTES: usize = 64 * 1024;
const MIN_SAMPLE_KBPS: f64 = 12.0;
/// 短页面读完即可，但总耗时超过该值按慢速样本处理
const SHORT_PAGE_MAX_MS: i32 = 5000;

fn quality_speed(status: u16, bytes: usize, elapsed_ms: i32) -> Option<f64> {
    if !is_probe_success(status) || bytes == 0 {
        return None;
    }
    let elapsed_ms = elapsed_ms.max(1);
    let speed = calc_speed_kbps(bytes.min(SPEED_SAMPLE_BYTES), elapsed_ms)?;
    let fast_enough = if bytes < SPEED_SAMPLE_BYTES {
        elapsed_ms <= SHORT_PAGE_MAX_MS
    } else {
        speed >= MIN_SAMPLE_KBPS
    };
    fast_enough.then_some(speed)
}

/// 出口 IP 查询超时上限：只是附加信息，不该拖慢主流程
pub const IPINFO_TIMEOUT_SECS: u64 = 8;

/// 经由本地 socks 代理 GET 目标 URL，返回 (`http_status`, 已读字节数, 延迟ms)
/// `body_limit`：0 表示不读响应体；>0 表示最多读这么多字节即停
pub async fn http_get_via_socks(
    proxy_url: &str,
    target_url: &str,
    timeout_secs: u64,
    body_limit: usize,
) -> Option<(u16, usize, i32)> {
    let client = client_for(proxy_url, timeout_secs)?;
    let start = Instant::now();
    let mut resp = client.get(target_url).send().await.ok()?;
    let status = resp.status().as_u16();
    if body_limit == 0 {
        let elapsed = i32::try_from(start.elapsed().as_millis()).unwrap_or(i32::MAX);
        return Some((status, 0, elapsed));
    }
    let mut read = 0usize;
    while read < body_limit {
        match resp.chunk().await {
            Ok(Some(chunk)) => read += chunk.len(),
            Ok(None) => break,
            Err(_) => return None,
        }
    }
    let elapsed = i32::try_from(start.elapsed().as_millis()).unwrap_or(i32::MAX);
    Some((status, read, elapsed))
}

/// 临时 Probe 实例配置序列，避免并发覆盖。
static PROBE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// 等待临时 Probe 实例就绪：进程必须仍存活、配置存在且回环端口可连。
async fn wait_temp_port(
    child: &mut tokio::process::Child,
    cfg_path: &Path,
    port: u16,
    timeout_ms: u64,
) -> bool {
    let start = Instant::now();
    loop {
        if let Ok(Some(_)) = child.try_wait() {
            return false;
        }
        if std::fs::metadata(cfg_path).is_err() {
            return false;
        }
        if probe_channel_alive(port).await {
            return true;
        }
        if start.elapsed().as_millis() >= u128::from(timeout_ms) {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
}

/// 代理验收：仅使用该 Proxy 的验收入口与目标，不修改共享节点健康。
pub async fn accept_proxy(
    probe_port: u16,
    verify_url: &str,
    ip_api_url: &str,
    local_ip: Option<&str>,
    timeout_secs: u64,
) -> HealthOutcome {
    health_via_proxy(probe_port, verify_url, ip_api_url, local_ip, timeout_secs).await
}

#[derive(Debug, Clone)]
pub struct ProbeResult {
    pub alive: bool,
    pub delay_ms: i32,
    pub speed_kbps: Option<f64>,
    pub ip: Option<String>,
    pub cc: Option<String>,
}

pub fn apply_probe_result(node: &mut Node, result: ProbeResult) {
    node.alive = result.alive;
    node.delay_ms = result.delay_ms;
    node.speed_kbps = result.speed_kbps;
    node.exit_ip = result.ip;
    node.cc = result.cc;
    node.last_test_at = Some(chrono::Utc::now());
    node.probed = result.alive;
}

/// 生成只含单个回环 mixed 入站的临时 Probe 配置（不写运行态，不占派生探测端口）。
pub fn generate_probe_config(node: &Node, port: u16) -> anyhow::Result<serde_json::Value> {
    use serde_json::json;
    let mut ob = proxytool_core::config_gen::node_to_singbox_outbound(node)?;
    if let Some(obj) = ob.as_object_mut() {
        obj.insert("tag".to_string(), json!("proxy"));
    }
    let tag = format!("probe-{port}");
    Ok(json!({
        "log": {"level": "warn"},
        "inbounds": [
            {"type": "mixed", "tag": tag, "listen": "127.0.0.1", "listen_port": port}
        ],
        "outbounds": [
            ob,
            {"type": "direct", "tag": "direct"},
            {"type": "block", "tag": "block"}
        ],
        "route": {
            "rules": [{"inbound": tag, "outbound": "proxy"}],
            "final": "direct"
        }
    }))
}

/// 在临时回环 Probe 实例内执行闭包，确保无论成功或失败都终止子进程并删除临时文件。
/// Probe 实例不带 PROXYTOOL_DEPLOYMENT/PROXYTOOL_PROXY_ID，也不写运行态。
async fn with_temp_probe<T, F, Fut>(node: &Node, work_dir: &Path, f: F) -> Option<T>
where
    F: FnOnce(u16) -> Fut,
    Fut: Future<Output = T>,
{
    let Some(bin) = singbox_bin() else {
        tracing::warn!("未找到 sing-box，无法启动临时 Probe 实例 {}", node.addr);
        return None;
    };
    let reserved_port = pick_free_port()?;
    let port = reserved_port.0;
    let cfg = generate_probe_config(node, port).ok()?;
    proxytool_core::deployment::ensure_private_dir(work_dir).ok()?;
    let seq = PROBE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let cfg_path = work_dir.join(format!("probe-{}-{seq}-{port}.json", std::process::id()));
    let log_path = cfg_path.with_extension("log");
    let config_text = serde_json::to_string_pretty(&cfg).ok()?;
    {
        use std::io::Write;
        let Ok(mut f) = proxytool_core::deployment::open_private_file(&cfg_path, true, false)
        else {
            return None;
        };
        if f.write_all(config_text.as_bytes()).is_err() {
            let _ = std::fs::remove_file(&cfg_path);
            return None;
        }
    }
    let Ok(log_file) = proxytool_core::deployment::open_private_file(&log_path, true, false) else {
        let _ = std::fs::remove_file(&cfg_path);
        return None;
    };
    let Ok(log_err) = log_file.try_clone() else {
        let _ = std::fs::remove_file(&cfg_path);
        let _ = std::fs::remove_file(&log_path);
        return None;
    };
    let Ok(mut child) = tokio::process::Command::new(&bin)
        .kill_on_drop(true)
        .env_remove("PROXYTOOL_DEPLOYMENT")
        .env_remove("PROXYTOOL_PROXY_ID")
        .args(["run", "-c", &cfg_path.to_string_lossy()])
        .stdout(std::process::Stdio::from(log_file))
        .stderr(std::process::Stdio::from(log_err))
        .spawn()
    else {
        let _ = std::fs::remove_file(&cfg_path);
        let _ = std::fs::remove_file(&log_path);
        return None;
    };
    let ready = wait_temp_port(&mut child, &cfg_path, port, 5000).await;
    let out = if ready { Some(f(port).await) } else { None };
    let _ = child.kill().await;
    let _ = child.wait().await;
    let _ = std::fs::remove_file(&cfg_path);
    let _ = std::fs::remove_file(&log_path);
    tokio::time::sleep(Duration::from_millis(50)).await;
    out
}

/// 通过临时 Probe 实例查询节点真实出口 IP/国家码（不经直连，避免污染共享节点健康）。
pub async fn probe_node_exit_ip(
    node: &Node,
    ip_api_url: &str,
    timeout_secs: u64,
    work_dir: &Path,
) -> Option<(String, String)> {
    with_temp_probe(node, work_dir, |port| async move {
        let proxy_url = socks_proxy_url(port);
        crate::ipinfo::fetch_ip_via_proxy(&proxy_url, ip_api_url, timeout_secs).await
    })
    .await
    .flatten()
}

/// 在临时 Probe 实例上执行 Proxy 验收：不中断现役 Proxy、不写共享节点健康。
pub async fn verify_candidate_isolated(
    node: &Node,
    verify_url: &str,
    ip_api_url: &str,
    local_ip: Option<&str>,
    timeout_secs: u64,
    work_dir: &Path,
) -> HealthOutcome {
    with_temp_probe(node, work_dir, |port| async move {
        accept_proxy(port, verify_url, ip_api_url, local_ip, timeout_secs).await
    })
    .await
    .unwrap_or(HealthOutcome {
        health: Health::InstanceDown,
        stats: None,
    })
}

/// 对单个节点启动临时 sing-box 实例，抓取 `probe_url`
/// 首页返回有效内容才参与测速，403/429 仅保活；首页不通 → 用独立的出口站点兜底判存活，
/// **绝不因目标站拒绝该出口而判死**
pub async fn probe_single_node(
    node: &Node,
    probe_url: &str,
    ip_api_url: &str,
    timeout_secs: u64,
    work_dir: &Path,
) -> ProbeResult {
    let fail = ProbeResult {
        alive: false,
        delay_ms: -1,
        speed_kbps: None,
        ip: None,
        cc: None,
    };
    let result = with_temp_probe(node, work_dir, |port| async move {
        let proxy_url = socks_proxy_url(port);
        // 先抓 probe_url，顺带算速度=大小/耗时；
        // 429/403 说明链路通，但拒绝页不参与评分。失败先重试一次防单次抖动
        let mut probe =
            http_get_via_socks(&proxy_url, probe_url, timeout_secs, SPEED_SAMPLE_BYTES).await;
        if let Some((status, _, _)) = &probe
            && !is_reachable(*status)
        {
            probe =
                http_get_via_socks(&proxy_url, probe_url, timeout_secs, SPEED_SAMPLE_BYTES).await;
        } else if probe.is_none() {
            probe =
                http_get_via_socks(&proxy_url, probe_url, timeout_secs, SPEED_SAMPLE_BYTES).await;
        }
        let mut result = ProbeResult {
            alive: false,
            delay_ms: -1,
            speed_kbps: None,
            ip: None,
            cc: None,
        };
        let homepage_ok = if let Some((status, bytes_len, latency)) = probe
            && is_reachable(status)
        {
            result.alive = true;
            result.delay_ms = latency.max(1);
            result.speed_kbps = quality_speed(status, bytes_len, latency);
            true
        } else {
            false
        };
        // 首页不通时用独立的出口站点确认节点是否仍可出网，避免目标拒绝导致整池误标死。
        if !homepage_ok
            && let Some((status, latency)) = http_get_via_socks(
                &proxy_url,
                ip_api_url,
                timeout_secs.min(IPINFO_TIMEOUT_SECS),
                NO_BODY,
            )
            .await
            .map(|(s, _, l)| (s, l))
            && is_reachable(status)
            && !result.alive
        {
            result.alive = true;
            result.delay_ms = latency.max(1);
        }
        if result.alive
            && let Some((ip, cc)) =
                crate::ipinfo::fetch_ip_via_proxy(&proxy_url, ip_api_url, IPINFO_TIMEOUT_SECS).await
        {
            result.ip = Some(ip);
            result.cc = Some(cc);
        }
        result
    })
    .await;
    result.unwrap_or(fail)
}

/// 全局最优：首页可用节点中综合评分优先、延迟其次（跨批次比较用）
pub fn pick_best_homepage(nodes: &[Node]) -> Option<&Node> {
    let mut best: Option<&Node> = None;
    for n in nodes.iter().filter(|n| n.is_homepage_ok()) {
        match best {
            Some(b) => {
                let bs = proxytool_core::select::node_score(b);
                let s = proxytool_core::select::node_score(n);
                if s > bs || ((s - bs).abs() < f64::EPSILON && n.delay_ms < b.delay_ms) {
                    best = Some(n);
                }
            }
            None => best = Some(n),
        }
    }
    best
}

/// 并发探测一个批次，就地更新 nodes（选优统一由 `select::node_score` 在上层判定）
pub async fn probe_batch(
    batch: &mut [Node],
    probe_url: &str,
    ip_api_url: &str,
    timeout_secs: u64,
    concurrency: usize,
    work_dir: &Path,
) {
    let concurrency = concurrency.max(1).min(batch.len().max(1));
    let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(concurrency));
    let clones: Vec<Node> = batch.to_vec();
    let probe_url = probe_url.to_string();
    let ip_api_url = ip_api_url.to_string();
    let work_dir = work_dir.to_path_buf();
    let mut handles = Vec::new();
    for (idx, node) in clones.into_iter().enumerate() {
        let sem = sem.clone();
        let probe_url = probe_url.clone();
        let ip_api_url = ip_api_url.clone();
        let work_dir = work_dir.clone();
        handles.push(tokio::spawn(async move {
            let _p = sem.acquire_owned().await.unwrap();
            let r =
                probe_single_node(&node, &probe_url, &ip_api_url, timeout_secs, &work_dir).await;
            (idx, r)
        }));
    }
    for h in handles {
        if let Ok((idx, r)) = h.await
            && let Some(n) = batch.get_mut(idx)
        {
            apply_probe_result(n, r);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_calc_batches_basic() {
        assert_eq!(
            calc_batches(55, 20, None),
            vec![(0, 20), (20, 40), (40, 55)]
        );
    }

    #[test]
    fn test_calc_batches_max() {
        assert_eq!(calc_batches(100, 20, Some(2)), vec![(0, 20), (20, 40)]);
    }

    #[test]
    fn test_calc_batches_edge() {
        assert!(calc_batches(0, 20, None).is_empty());
        assert!(calc_batches(10, 0, None).is_empty());
        assert_eq!(calc_batches(5, 20, None), vec![(0, 5)]);
    }

    #[test]
    fn test_is_probe_success() {
        assert!(is_probe_success(204));
        assert!(is_probe_success(200));
        assert!(is_probe_success(301));
        assert!(!is_probe_success(404));
        assert!(!is_probe_success(500));
    }

    #[test]
    fn test_is_reachable_unifies_success_and_rate_limit() {
        assert!(is_reachable(200));
        assert!(is_reachable(301));
        assert!(is_reachable(399));
        // 429/403：目标方按出口 IP 拒绝内容，链路是全通的，必须算可用，
        // 否则会把 probe 选中的节点在验证环节标死（历史上真实发生过）
        assert!(is_reachable(403));
        assert!(is_reachable(429));
        assert!(!is_reachable(400));
        assert!(!is_reachable(404));
        assert!(!is_reachable(500));
    }

    #[test]
    fn test_is_rate_limited() {
        assert!(is_rate_limited(429));
        assert!(is_rate_limited(403));
        assert!(!is_rate_limited(200));
        assert!(!is_rate_limited(404));
        assert!(!is_rate_limited(500));
    }

    #[test]
    fn test_calc_speed_kbps() {
        let s = calc_speed_kbps(1024 * 100, 1000).unwrap();
        assert!((s - 100.0).abs() < 1e-6);
        assert!(calc_speed_kbps(100, 0).is_none());
    }

    #[test]
    fn test_apply_probe_failure_clears_stale_observations() {
        let mut node = Node::new(
            "s",
            proxytool_core::model::NodeType::Vless,
            "1.1.1.1",
            443,
            "vless://u@1.1.1.1:443",
        );
        node.alive = true;
        node.delay_ms = 100;
        node.speed_kbps = Some(42.0);
        node.exit_ip = Some("9.9.9.9".into());
        node.cc = Some("US".into());
        node.probed = true;
        apply_probe_result(
            &mut node,
            ProbeResult {
                alive: false,
                delay_ms: -1,
                speed_kbps: None,
                ip: None,
                cc: None,
            },
        );
        assert!(!node.alive);
        assert_eq!(node.delay_ms, -1);
        assert!(node.speed_kbps.is_none());
        assert!(node.exit_ip.is_none());
        assert!(node.cc.is_none());
        assert!(!node.probed);
    }

    #[test]
    fn test_apply_tcping_result_clears_probe_observations_and_accepts_zero_ms() {
        let mut node = Node::new(
            "s",
            proxytool_core::model::NodeType::Vless,
            "1.1.1.1",
            443,
            "vless://u@1.1.1.1:443",
        );
        node.alive = true;
        node.speed_kbps = Some(42.0);
        node.exit_ip = Some("9.9.9.9".into());
        node.cc = Some("US".into());
        node.probed = true;
        apply_tcping_result(&mut node, 0);
        assert!(node.alive);
        assert_eq!(node.delay_ms, 1);
        assert!(node.speed_kbps.is_none());
        assert!(node.exit_ip.is_none());
        assert!(node.cc.is_none());
        assert!(!node.probed);
    }

    fn homepage_node(id: &str, speed: Option<f64>, delay: i32) -> Node {
        let mut n = Node::new(
            "s",
            proxytool_core::model::NodeType::Vless,
            "1.1.1.1",
            443,
            &format!("vless://u@1.1.1.1:443#{id}"),
        );
        n.id = id.to_string();
        n.alive = speed.is_some() || delay > 0;
        // 首页可用 = 存活 + 有速度；保活型 = 存活但无速度
        if speed.is_some() {
            n.alive = true;
        }
        n.delay_ms = delay;
        n.speed_kbps = speed;
        n.probed = true;
        n
    }

    #[test]
    fn test_pick_best_homepage_prefers_speed_over_first() {
        let nodes = vec![
            homepage_node("a", Some(100.0), 100),
            homepage_node("b", Some(500.0), 300),
            homepage_node("c", Some(200.0), 50),
        ];
        let best = pick_best_homepage(&nodes).unwrap();
        assert_eq!(best.id, "b");
    }

    #[test]
    fn test_pick_best_homepage_penalizes_high_latency() {
        // 速度略低但延迟低一个量级者优先（故障实测数据的抽象）
        let nodes = vec![
            homepage_node("fast_slow_link", Some(37.4), 2245),
            homepage_node("balanced", Some(30.0), 400),
        ];
        let best = pick_best_homepage(&nodes).unwrap();
        assert_eq!(best.id, "balanced");
    }

    #[test]
    fn test_pick_best_homepage_tie_breaks_by_delay() {
        let nodes = vec![
            homepage_node("a", Some(200.0), 300),
            homepage_node("b", Some(200.0), 100),
        ];
        let best = pick_best_homepage(&nodes).unwrap();
        assert_eq!(best.id, "b");
    }

    #[test]
    fn test_pick_best_homepage_ignores_non_homepage() {
        let mut fallback = homepage_node("fallback", None, 50);
        fallback.alive = true;
        let dead = {
            let mut n = homepage_node("dead", None, -1);
            n.alive = false;
            n
        };
        let ok = homepage_node("ok", Some(10.0), 500);
        let nodes = vec![fallback, dead, ok];
        let best = pick_best_homepage(&nodes).unwrap();
        assert_eq!(best.id, "ok");
    }

    #[test]
    fn test_pick_best_homepage_none_when_no_homepage_ok() {
        let mut fallback = homepage_node("fallback", None, 50);
        fallback.alive = true;
        assert!(pick_best_homepage(&[fallback]).is_none());
        assert!(pick_best_homepage(&[]).is_none());
    }

    #[test]
    fn test_ip_eq_normalizes_forms() {
        assert!(ip_eq("1.2.3.4", "1.2.3.4"));
        assert!(ip_eq(" 1.2.3.4 ", "1.2.3.4"));
        assert!(!ip_eq("1.2.3.4", "1.2.3.5"));
        // IPv6 压缩写法与全写等价
        assert!(ip_eq(
            "2001:db8::1",
            "2001:0db8:0000:0000:0000:0000:0000:0001"
        ));
        // ::ffff: 映射的 v4 与裸 v4 等价
        assert!(ip_eq("::ffff:1.2.3.4", "1.2.3.4"));
        // 解析失败一律视为不等：宁可放过，也不误判"出口是本机"
        assert!(!ip_eq("not-an-ip", "not-an-ip"));
        assert!(!ip_eq("1.2.3.4", ""));
    }

    #[test]
    fn test_decide_health_direct_exit_is_dead() {
        // 出口 == 本机：无论目标是否可达都判死（回国/直连型节点对业务无意义）
        assert_eq!(
            decide_health(true, Some("1.2.3.4"), Some("1.2.3.4")),
            Health::Dead(DeadCause::DirectExit)
        );
        assert_eq!(
            decide_health(false, Some("::ffff:1.2.3.4"), Some("1.2.3.4")),
            Health::Dead(DeadCause::DirectExit)
        );
    }

    #[test]
    fn test_decide_health_missing_baseline_never_direct_exit() {
        // 基线缺失时必须降级（绝不因取不到本机 IP 而判死）
        assert_eq!(decide_health(true, Some("1.2.3.4"), None), Health::Ok);
        assert_eq!(
            decide_health(false, Some("1.2.3.4"), None),
            Health::Degraded
        );
    }

    #[test]
    fn test_decide_health_target_refused_is_not_dead() {
        // 目标拒绝该出口但出口可用：不判死。这是 2026-09-14 全池标死事故的核心约束
        assert_eq!(
            decide_health(false, Some("5.6.7.8"), Some("1.2.3.4")),
            Health::Degraded
        );
        assert_eq!(
            decide_health(true, Some("5.6.7.8"), Some("1.2.3.4")),
            Health::Ok
        );
    }

    #[test]
    fn test_decide_health_exit_unreachable_is_dead() {
        // 目标与出口探针都不通：节点确凿不可用
        assert_eq!(
            decide_health(false, None, Some("1.2.3.4")),
            Health::Dead(DeadCause::ExitUnreachable)
        );
    }

    #[test]
    fn test_without_quality_distinguishes_refused_and_slow() {
        assert_eq!(without_quality(Some(403)), Health::TargetRefused);
        assert_eq!(without_quality(Some(429)), Health::TargetRefused);
        assert_eq!(without_quality(Some(200)), Health::Degraded);
        assert_eq!(without_quality(None), Health::Degraded);
    }

    #[test]
    fn test_decide_health_target_ok_without_exit_ip_is_uncertain() {
        // 目标可达但出口 IP 没拿到：不能确认流量经节点，不报 Ok（避免假活展示）
        let expected = Health::Uncertain(UncertainCause::ExitIpUnknown);
        assert_eq!(decide_health(true, None, Some("1.2.3.4")), expected);
        assert_eq!(decide_health(true, None, None), expected);
    }
}

#[cfg(test)]
mod quality_tests {
    use super::*;
    #[test]
    fn quality_requires_content() {
        assert!(quality_speed(200, 65536, 1000).is_some());
        assert!(quality_speed(200, 65536, 9000).is_none());
        assert!(quality_speed(200, 500, 1200).is_some());
        assert!(quality_speed(200, 500, 5200).is_none());
        for status in [403, 429, 500] {
            assert!(quality_speed(status, 65536, 100).is_none());
        }
        assert!(quality_speed(204, 0, 100).is_none());
    }
}

#[cfg(test)]
mod health_integration {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// 模拟 SOCKS5 代理。目标站只返回 200 和少量正文就断开，出口查询正常。
    #[tokio::test]
    async fn truncated_page_with_valid_exit_is_degraded() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            // 探针先检查本地端口是否存活。
            drop(listener.accept().await.unwrap());
            for _ in 0..2 {
                let (mut conn, _) = listener.accept().await.unwrap();
                let mut buf = [0; 1024];
                conn.read_exact(&mut buf[..3]).await.unwrap();
                conn.write_all(&[5, 0]).await.unwrap();
                conn.read_exact(&mut buf[..5]).await.unwrap();
                assert_eq!(buf[3], 3);
                let len = usize::from(buf[4]);
                conn.read_exact(&mut buf[..len + 2]).await.unwrap();
                let exit = &buf[..len] == b"exit.test";
                conn.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 80])
                    .await
                    .unwrap();
                let mut used = 0;
                while !buf[..used].ends_with(b"\r\n\r\n") {
                    let n = conn.read(&mut buf[used..]).await.unwrap();
                    assert!(n > 0);
                    used += n;
                }
                let response = if exit {
                    "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{\"ip\":\"192.0.2.1\"}"
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Length: 900000\r\n\r\nabc"
                };
                conn.write_all(response.as_bytes()).await.unwrap();
            }
        });
        let outcome = health_via_proxy(
            port,
            "http://target.test/",
            "http://exit.test/",
            Some("192.0.2.2"),
            3,
        )
        .await;
        server.await.unwrap();
        assert_eq!(outcome.health, Health::Degraded);
        assert_eq!(outcome.stats.unwrap().speed_kbps, None);
    }
}
