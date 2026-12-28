use chrono::{DateTime, Datelike, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
pub enum NodeType {
    Vmess,
    Vless,
    Trojan,
    Shadowsocks,
    Socks,
    Hysteria2, // hy2 / hysteria2
    Tuic,
    Wireguard,
    AnyTls,
    Naive,
    Http,
    Unknown(String),
}

impl NodeType {
    pub const fn as_str(&self) -> &str {
        match self {
            Self::Vmess => "vmess",
            Self::Vless => "vless",
            Self::Trojan => "trojan",
            Self::Shadowsocks => "ss",
            Self::Socks => "socks",
            Self::Hysteria2 => "hysteria2",
            Self::Tuic => "tuic",
            Self::Wireguard => "wireguard",
            Self::AnyTls => "anytls",
            Self::Naive => "naive",
            Self::Http => "http",
            Self::Unknown(s) => s.as_str(),
        }
    }
    pub fn from_scheme(s: &str) -> Self {
        match s.to_ascii_lowercase().as_str() {
            "vmess" => Self::Vmess,
            "vless" => Self::Vless,
            "trojan" => Self::Trojan,
            "ss" | "shadowsocks" => Self::Shadowsocks,
            "socks" | "socks5" | "socks5h" | "socks4" | "socks4a" => Self::Socks,
            "hysteria2" | "hy2" | "hy" => Self::Hysteria2,
            "tuic" => Self::Tuic,
            "wireguard" => Self::Wireguard,
            "anytls" => Self::AnyTls,
            "naive" | "naive+https" | "naive+quic" => Self::Naive,
            "http" | "https" => Self::Http,
            other => Self::Unknown(other.to_string()),
        }
    }
}

const fn default_delay() -> i32 {
    -1
}

/// 精简后节点：[订阅名/协议/ip/port/凭证] + [出口ip/延迟/速度/存活]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Node {
    pub id: String,
    #[serde(default)]
    pub sub: String,
    pub r#type: NodeType,
    pub addr: String,
    pub port: u16,
    #[serde(alias = "uri")]
    pub cred: String,
    #[serde(default = "default_delay")]
    pub delay_ms: i32, // -1 未测 / >0 延迟ms
    #[serde(default)]
    pub alive: bool,
    #[serde(default, alias = "ip")]
    pub exit_ip: Option<String>,
    #[serde(default)]
    pub cc: Option<String>,
    #[serde(default)]
    pub speed_kbps: Option<f64>,
    pub last_test_at: Option<DateTime<Utc>>,
    /// 是否经过 probe 真实探测（tcping 不算）；用于区分保活型与 tcping 池
    #[serde(default)]
    pub probed: bool,
}

impl Node {
    pub fn new(sub: &str, t: NodeType, addr: &str, port: u16, cred: &str) -> Self {
        let id = format!("{:x}", md5::compute(cred));
        Self {
            id,
            sub: sub.to_string(),
            r#type: t,
            addr: addr.to_string(),
            port,
            cred: cred.to_string(),
            delay_ms: -1,
            alive: false,
            exit_ip: None,
            cc: None,
            speed_kbps: None,
            last_test_at: None,
            probed: false,
        }
    }

    /// 首页探测成功：存活且抓到页面算出速度
    pub const fn is_homepage_ok(&self) -> bool {
        self.alive && self.speed_kbps.is_some()
    }

    /// 保活型：probe 测过、标存活，但抓不到首页（无速度，仅独立的出口站点可达）
    /// tcping 筛过（probed=false）与未测节点不算在内；只用于排序降权，绝不据此删节点
    pub const fn is_fallback_only(&self) -> bool {
        self.alive && self.probed && self.speed_kbps.is_none()
    }

    /// 标死：清观测字段，但**必须留下"已测"痕迹**。
    /// delay_ms=-1 与新建节点的初值相同，只有 `last_test_at` 能区分"未测"与"测过失败"，
    /// 缺了它 prune 会把所有失败节点判成未测而误删。store/ops.rs 的 SQL 版与之同源。
    pub fn mark_dead(&mut self) {
        self.alive = false;
        self.delay_ms = -1;
        self.speed_kbps = None;
        self.exit_ip = None;
        self.cc = None;
        self.probed = false;
        self.last_test_at = Some(chrono::Utc::now());
    }
}

/// subs.json 单项：name 缺省用序号补齐
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubConfig {
    pub name: Option<String>,
    pub url: String,
}

/// state 内仅保留更新时间（URL 以 subs.json 为准）
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SubMeta {
    pub name: String,
    pub updated_at: Option<DateTime<Utc>>,
}

/// 运行中代理（落盘，用于 status/stop）
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunningProxy {
    pub port: u16,
    pub node_id: String,
    pub pid: u32,
    pub config_path: String,
    pub log_path: String,
    pub started_at: Option<DateTime<Utc>>,
}

/// 解析 subs.json 后的 (name, url)，空名按 1-based 序号补齐
pub fn resolve_sub_names(cfgs: &[SubConfig]) -> Vec<(String, String)> {
    cfgs.iter()
        .enumerate()
        .map(|(i, c)| {
            let name = c.name.clone().unwrap_or_default();
            let name = name.trim().to_string();
            let name = if name.is_empty() {
                (i + 1).to_string()
            } else {
                name
            };
            (name, c.url.clone())
        })
        .collect()
}

/// 展开订阅 URL 中的日期占位符（只认 `{...}` 段内 `yyyy/MM/dd`，如 `v{yyyyMMdd}`）
/// 段内无已知 token 则原样保留；未闭合的花括号原样保留
pub fn expand_date_template(url: &str, now: NaiveDate) -> String {
    let y = format!("{:04}", now.year());
    let m = format!("{:02}", now.month());
    let d = format!("{:02}", now.day());
    let mut out = String::with_capacity(url.len() + 8);
    let mut rest = url;
    while let Some(start) = rest.find('{') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let Some(end) = after.find('}') else {
            out.push_str(&rest[start..]);
            return out;
        };
        let inner = &after[..end];
        if inner.contains("yyyy") || inner.contains("MM") || inner.contains("dd") {
            out.push_str(
                &inner
                    .replace("yyyy", &y)
                    .replace("MM", &m)
                    .replace("dd", &d),
            );
        } else {
            out.push('{');
            out.push_str(inner);
            out.push('}');
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    out
}

/// 用本地今天展开订阅 URL（`load_subs_config` 返回前统一调用）
pub fn expand_date_url(url: &str) -> String {
    expand_date_template(url, chrono::Local::now().date_naive())
}

/// 运行态唯一真源是 `running`（store 的 running 表），其余展示/切换所需信息均由它派生
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AppState {
    #[serde(default)]
    pub subs: Vec<SubMeta>,
    #[serde(default)]
    pub nodes: Vec<Node>,
    #[serde(default)]
    pub running: Vec<RunningProxy>,
    #[serde(default)]
    pub settings: Settings,
    /// server 附加状态（server.pid、watch:<port> 等，B 架构 server 唯一写者）
    #[serde(default)]
    pub meta: BTreeMap<String, String>,
}

/// 看护配置（server 内常驻任务；serve 重启后按 meta 恢复）
/// 只存配置，运行态另存 watchstatus:<port>（混存会导致旧健康状态复活与新旧任务互覆；
/// 旧格式 JSON 含状态字段，解析时自动忽略，无缝兼容）
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WatchConfig {
    #[serde(default)]
    pub skip_update: bool,
    #[serde(default)]
    pub subs: Option<std::path::PathBuf>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub filter: Option<String>,
    #[serde(default)]
    pub verify_url: String,
}

/// 看护运行态（看护循环每周期写回，供 status 展示）
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WatchStatus {
    #[serde(default)]
    pub last_ok: Option<bool>,
    #[serde(default)]
    pub last_check: Option<DateTime<Utc>>,
    #[serde(default)]
    pub fail_count: usize,
}

/// meta key 约定：配置与运行态分键存放
pub fn watch_key(port: u16) -> String {
    format!("watch:{port}")
}

/// meta key 约定：配置与运行态分键存放
pub fn watch_status_key(port: u16) -> String {
    format!("watchstatus:{port}")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Settings {
    #[serde(default = "default_enabled")]
    pub auto_recover: bool,
    #[serde(default = "default_recover_retry_secs")]
    pub recover_retry_secs: u64,
    #[serde(default = "default_recover_max_retry_secs")]
    pub recover_max_retry_secs: u64,
    #[serde(default = "default_enabled")]
    pub auto_update: bool,
    #[serde(default = "default_update_interval_hours")]
    pub update_interval_hours: u64,
    #[serde(default = "default_enabled")]
    pub update_on_exhausted: bool,
    #[serde(default = "default_update_cooldown_secs")]
    pub update_cooldown_secs: u64,

    pub test_concurrency: usize,
    pub page_size: usize,
    pub ip_api_url: String,
    /// sing-box 入站监听地址：127.0.0.1 仅本机，0.0.0.0 允许内网其他机器访问
    #[serde(default = "default_listen_addr")]
    pub listen_addr: String,
    #[serde(default = "default_watch_interval")]
    pub watch_interval_secs: u64,
    #[serde(default = "default_watch_timeout")]
    pub watch_timeout_secs: u64,
    #[serde(default = "default_watch_threshold")]
    pub watch_fail_threshold: usize,
    #[serde(default = "default_watch_cooldown")]
    pub watch_cooldown_secs: u64,
    #[serde(default = "default_replace_ratio")]
    pub replace_speed_ratio: f64,
    // 探测（probe / auto 流式）批量参数：CLI 可覆盖，缺省读此处
    #[serde(default = "default_probe_batch_size")]
    pub probe_batch_size: usize,
    #[serde(default = "default_probe_max_batches")]
    pub probe_max_batches: usize,
    #[serde(default = "default_probe_concurrency")]
    pub probe_concurrency: usize,
    #[serde(default = "default_probe_timeout")]
    pub probe_timeout: u64,
    #[serde(default = "default_probe_url")]
    pub probe_url: String,
    /// 默认代理全部流量，开启后使用下方列表。
    #[serde(default)]
    pub include_enabled: bool,
    /// include 模式：域名/IP(CIDR) 列表，命中才走代理，其余直连；空 = 关闭（全部走代理）
    /// 条目语法：`172.64.128.0/20`（CIDR）、`github.com` 与 `*.github.com`（等价的后缀匹配）
    #[serde(default)]
    pub include: Vec<String>,
    /// 出口国家白名单（ISO 两字母国家码，如 `["JP"]`）；空 = 不限国家
    /// 未测出国家（`cc` 为空）的节点在开启过滤后不会被选中
    #[serde(default)]
    pub countries: Vec<String>,
}

const fn default_enabled() -> bool {
    true
}

fn default_recover_retry_secs() -> u64 {
    10
}

fn default_recover_max_retry_secs() -> u64 {
    300
}

fn default_update_interval_hours() -> u64 {
    6
}

fn default_update_cooldown_secs() -> u64 {
    300
}

impl Settings {
    pub fn effective_include(&self) -> &[String] {
        if self.include_enabled {
            &self.include
        } else {
            &[]
        }
    }
}

fn default_listen_addr() -> String {
    "0.0.0.0".to_string()
}

const fn default_watch_interval() -> u64 {
    30
}

const fn default_watch_timeout() -> u64 {
    10
}

const fn default_watch_threshold() -> usize {
    2
}

const fn default_watch_cooldown() -> u64 {
    60
}

const fn default_replace_ratio() -> f64 {
    1.10
}

const fn default_probe_batch_size() -> usize {
    20
}

const fn default_probe_max_batches() -> usize {
    60
}

const fn default_probe_concurrency() -> usize {
    5
}

const fn default_probe_timeout() -> u64 {
    12
}

fn default_probe_url() -> String {
    "https://www.google.com/".to_string()
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            test_concurrency: 32,
            page_size: 1000,
            ip_api_url: "https://api.ip.sb/geoip".to_string(),
            listen_addr: default_listen_addr(),
            watch_interval_secs: default_watch_interval(),
            watch_timeout_secs: default_watch_timeout(),
            watch_fail_threshold: default_watch_threshold(),
            watch_cooldown_secs: default_watch_cooldown(),
            replace_speed_ratio: default_replace_ratio(),
            probe_batch_size: default_probe_batch_size(),
            probe_max_batches: default_probe_max_batches(),
            probe_concurrency: default_probe_concurrency(),
            probe_timeout: default_probe_timeout(),
            probe_url: default_probe_url(),
            auto_recover: default_enabled(),
            recover_retry_secs: default_recover_retry_secs(),
            recover_max_retry_secs: default_recover_max_retry_secs(),
            auto_update: default_enabled(),
            update_interval_hours: default_update_interval_hours(),
            update_on_exhausted: default_enabled(),
            update_cooldown_secs: default_update_cooldown_secs(),
            include_enabled: false,
            include: Vec::new(),
            countries: Vec::new(),
        }
    }
}

#[cfg(test)]
mod running_tests {
    use super::*;
    #[test]
    fn test_running_proxy_roundtrip() {
        let r = RunningProxy {
            port: 18282,
            node_id: "abc".into(),
            pid: 12345,
            config_path: "/tmp/x.json".into(),
            log_path: "/tmp/x.log".into(),
            started_at: None,
        };
        let s = serde_json::to_string(&r).unwrap();
        let back: RunningProxy = serde_json::from_str(&s).unwrap();
        assert_eq!(back.pid, 12345);
        assert_eq!(back.port, 18282);
    }
}

#[cfg(test)]
mod model_new_tests {
    use super::*;
    #[test]
    fn test_fallback_only_classification() {
        // 首页成功：有速度 => 首页可用，不是保活型
        let mut homepage = Node::new(
            "s",
            NodeType::Vless,
            "1.1.1.1",
            443,
            "vless://u@1.1.1.1:443#h",
        );
        homepage.alive = true;
        homepage.delay_ms = 200;
        homepage.probed = true;
        homepage.speed_kbps = Some(50.0);
        homepage.exit_ip = Some("9.9.9.9".into());
        assert!(homepage.is_homepage_ok());
        assert!(!homepage.is_fallback_only());
        // 仅保活：probe 测过、存活、无速度 => 保活型（即使抓到了出口 IP 也算）
        let mut fallback = Node::new(
            "s",
            NodeType::Vless,
            "2.2.2.2",
            443,
            "vless://u@2.2.2.2:443#f",
        );
        fallback.alive = true;
        fallback.delay_ms = 2069;
        fallback.probed = true;
        assert!(!fallback.is_homepage_ok());
        assert!(fallback.is_fallback_only());
        // tcping 筛过但没 probe 过：不得误删
        let mut screened = Node::new(
            "s",
            NodeType::Vless,
            "3.3.3.3",
            443,
            "vless://u@3.3.3.3:443#t",
        );
        screened.alive = true;
        screened.delay_ms = 100;
        assert!(!screened.is_fallback_only());
        // 未测节点：不算保活型
        let fresh = Node::new(
            "s",
            NodeType::Vless,
            "4.4.4.4",
            443,
            "vless://u@4.4.4.4:443#n",
        );
        assert!(!fresh.is_fallback_only());
        // 测过但已死：不算保活型
        let mut dead = Node::new(
            "s",
            NodeType::Vless,
            "5.5.5.5",
            443,
            "vless://u@5.5.5.5:443#d",
        );
        dead.alive = false;
        dead.delay_ms = -1;
        dead.probed = true;
        assert!(!dead.is_fallback_only());
    }

    #[test]
    fn test_node_new_minimal() {
        let n = Node::new(
            "1",
            NodeType::Vless,
            "1.1.1.1",
            443,
            "vless://uuid@1.1.1.1:443#x",
        );
        assert_eq!(n.sub, "1");
        assert_eq!(n.addr, "1.1.1.1");
        assert_eq!(n.port, 443);
        assert_eq!(n.cred, "vless://uuid@1.1.1.1:443#x");
        assert_eq!(n.delay_ms, -1);
        assert!(!n.alive);
    }

    #[test]
    fn test_old_json_migrates() {
        let old = r#"{"id":"abc","uri":"vless://u@1.1.1.1:443#t","type":"vless","remarks":"别名","addr":"1.1.1.1","port":443,"raw_query":"a=1","delay_ms":100,"alive":true,"ip":"9.9.9.9","cc":"US","sort":10,"fail_count":0}"#;
        let n: Node = serde_json::from_str(old).unwrap();
        assert_eq!(n.cred, "vless://u@1.1.1.1:443#t");
        assert_eq!(n.exit_ip.as_deref(), Some("9.9.9.9"));
        assert_eq!(n.delay_ms, 100);
    }

    #[test]
    fn test_resolve_sub_names_fallback() {
        let cfgs = vec![
            SubConfig {
                name: None,
                url: "http://a".into(),
            },
            SubConfig {
                name: Some(String::new()),
                url: "http://b".into(),
            },
            SubConfig {
                name: Some("my".into()),
                url: "http://c".into(),
            },
        ];
        let resolved = resolve_sub_names(&cfgs);
        assert_eq!(resolved[0].0, "1");
        assert_eq!(resolved[1].0, "2");
        assert_eq!(resolved[2].0, "my");
    }

    fn date_2026_01_05() -> NaiveDate {
        NaiveDate::from_ymd_opt(2026, 1, 5).unwrap()
    }

    #[test]
    fn test_expand_date_compact() {
        let url = "https://gh.dpik.top/https://raw.githubusercontent.com/x/main/v{yyyyMMdd}";
        assert_eq!(
            expand_date_template(url, date_2026_01_05()),
            "https://gh.dpik.top/https://raw.githubusercontent.com/x/main/v20260105"
        );
    }

    #[test]
    fn test_expand_date_with_sep_and_multi() {
        assert_eq!(
            expand_date_template("{yyyy-MM-dd}", date_2026_01_05()),
            "2026-01-05"
        );
        assert_eq!(
            expand_date_template("{yyyy}/{MM}/{dd}/{yyyyMMdd}", date_2026_01_05()),
            "2026/01/05/20260105"
        );
    }

    #[test]
    fn test_expand_date_passthrough() {
        // 无占位符、未知段、未闭合括号一律原样保留
        assert_eq!(
            expand_date_template("https://a/b/c", date_2026_01_05()),
            "https://a/b/c"
        );
        assert_eq!(
            expand_date_template("https://a/{token}/c", date_2026_01_05()),
            "https://a/{token}/c"
        );
        assert_eq!(
            expand_date_template("https://a/v{yyyyMMdd", date_2026_01_05()),
            "https://a/v{yyyyMMdd"
        );
    }

    #[test]
    fn test_watch_config_old_json_compat() {
        // 旧 meta（含运行态字段）仍可解析，多余字段忽略
        let w: WatchConfig = serde_json::from_str(
            r#"{"verify_url":"x","filter":"HK","last_ok":false,"fail_count":2}"#,
        )
        .unwrap();
        assert_eq!(w.verify_url, "x");
        assert_eq!(w.filter.as_deref(), Some("HK"));
        // 运行态独立 roundtrip；空对象全 Default
        let s: WatchStatus = serde_json::from_str(
            r#"{"last_ok":false,"last_check":"2026-01-01T00:00:00Z","fail_count":2}"#,
        )
        .unwrap();
        assert_eq!(s.last_ok, Some(false));
        assert_eq!(s.fail_count, 2);
        let empty: WatchStatus = serde_json::from_str(r"{}").unwrap();
        assert!(empty.last_ok.is_none() && empty.fail_count == 0);
    }
}
