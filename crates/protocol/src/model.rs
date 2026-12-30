use chrono::{DateTime, Datelike, NaiveDate, Utc};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
pub enum NodeType {
    Vmess,
    Vless,
    Trojan,
    Shadowsocks,
    Socks,
    Hysteria2,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Node {
    pub id: String,
    /// 主展示来源订阅（多订阅共享节点时为剩余来源之一）
    #[serde(default)]
    pub sub: String,
    /// 该节点所属的全部订阅来源（唯一真源为 node_sources 表）
    #[serde(default)]
    pub sources: Vec<String>,
    pub r#type: NodeType,
    pub addr: String,
    pub port: u16,
    #[serde(alias = "uri")]
    pub cred: String,
    #[serde(default = "default_delay")]
    pub delay_ms: i32,
    #[serde(default)]
    pub alive: bool,
    #[serde(default, alias = "ip")]
    pub exit_ip: Option<String>,
    #[serde(default)]
    pub cc: Option<String>,
    #[serde(default)]
    pub speed_kbps: Option<f64>,
    pub last_test_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub probed: bool,
}

impl Node {
    pub fn new(sub: &str, t: NodeType, addr: &str, port: u16, cred: &str) -> Self {
        let id = format!("{:x}", md5::compute(cred));
        let sources = if sub.is_empty() {
            Vec::new()
        } else {
            vec![sub.to_string()]
        };
        Self {
            id,
            sub: sub.to_string(),
            sources,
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

    pub const fn is_homepage_ok(&self) -> bool {
        self.alive && self.speed_kbps.is_some()
    }

    pub const fn is_fallback_only(&self) -> bool {
        self.alive && self.probed && self.speed_kbps.is_none()
    }

    /// 测量失效后的未知/未测状态（区别于已测死亡）
    pub const fn is_unknown(&self) -> bool {
        !self.alive && self.last_test_at.is_none()
    }

    pub fn belongs_to_sub(&self, name: &str) -> bool {
        self.sources.iter().any(|s| s == name) || (self.sources.is_empty() && self.sub == name)
    }

    /// 清空全部测量字段并置为未知（非死亡）。
    pub fn invalidate_measurement(&mut self) {
        self.alive = false;
        self.delay_ms = -1;
        self.speed_kbps = None;
        self.exit_ip = None;
        self.cc = None;
        self.probed = false;
        self.last_test_at = None;
    }

    /// 仅清空出口 IP/国家码（`ip_api_url` 变更时使用）。
    pub fn invalidate_exit_info(&mut self) {
        self.exit_ip = None;
        self.cc = None;
    }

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

/// 持久化在 SQLite `subscriptions` 表中的订阅源定义。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SubscriptionRecord {
    pub name: String,
    pub url: String,
    pub updated_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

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

pub fn expand_date_url(url: &str) -> String {
    expand_date_template(url, chrono::Local::now().date_naive())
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
    #[serde(default = "default_probe_batch_size")]
    pub probe_batch_size: usize,
    #[serde(default = "default_probe_max_batches")]
    pub probe_max_batches: usize,
    #[serde(default = "default_probe_concurrency")]
    pub probe_concurrency: usize,
    #[serde(default = "default_probe_timeout")]
    pub probe_timeout: u64,
    #[serde(default = "default_verify_timeout")]
    pub verify_timeout_secs: u64,
    #[serde(default = "default_probe_url")]
    pub probe_url: String,
    #[serde(default)]
    pub include_enabled: bool,
    #[serde(default)]
    pub include: Vec<String>,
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
fn default_listen_addr() -> String {
    "127.0.0.1".to_string()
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
    40
}
const fn default_probe_max_batches() -> usize {
    100
}
const fn default_probe_concurrency() -> usize {
    30
}
const fn default_probe_timeout() -> u64 {
    12
}
const fn default_verify_timeout() -> u64 {
    12
}
fn default_probe_url() -> String {
    "https://example.com/".to_string()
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

impl Default for Settings {
    fn default() -> Self {
        Self {
            auto_recover: true,
            recover_retry_secs: default_recover_retry_secs(),
            recover_max_retry_secs: default_recover_max_retry_secs(),
            auto_update: true,
            update_interval_hours: default_update_interval_hours(),
            update_on_exhausted: true,
            update_cooldown_secs: default_update_cooldown_secs(),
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
            verify_timeout_secs: default_verify_timeout(),
            probe_url: default_probe_url(),
            include_enabled: false,
            include: Vec::new(),
            countries: Vec::new(),
        }
    }
}

/// Server 默认配置整体补丁：缺省字段保持不变，整体校验后原子提交。
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct SettingsPatch {
    pub auto_recover: Option<bool>,
    pub recover_retry_secs: Option<u64>,
    pub recover_max_retry_secs: Option<u64>,
    pub auto_update: Option<bool>,
    pub update_interval_hours: Option<u64>,
    pub update_on_exhausted: Option<bool>,
    pub update_cooldown_secs: Option<u64>,
    pub test_concurrency: Option<usize>,
    pub page_size: Option<usize>,
    pub ip_api_url: Option<String>,
    pub listen_addr: Option<String>,
    pub watch_interval_secs: Option<u64>,
    pub watch_timeout_secs: Option<u64>,
    pub watch_fail_threshold: Option<usize>,
    pub watch_cooldown_secs: Option<u64>,
    pub replace_speed_ratio: Option<f64>,
    pub probe_batch_size: Option<usize>,
    pub probe_max_batches: Option<usize>,
    pub probe_concurrency: Option<usize>,
    pub probe_timeout: Option<u64>,
    pub verify_timeout_secs: Option<u64>,
    pub probe_url: Option<String>,
    pub include_enabled: Option<bool>,
    pub include: Option<Vec<String>>,
    pub countries: Option<Vec<String>>,
}

/// 持久 Proxy 的可空覆盖字段：None 表示继承 Server 默认值。
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ProxyPolicy {
    /// None=全部订阅；Some([])=不选任何订阅
    pub subscriptions: Option<Vec<String>>,
    /// None=继承 Server countries；Some([])=显式不限制
    pub countries: Option<Vec<String>>,
    /// None=继承 Server listen_addr
    pub listen_addr: Option<String>,
    pub filter: Option<String>,
    pub strategy: Option<String>,
    pub watch_interval_secs: Option<u64>,
    pub watch_timeout_secs: Option<u64>,
    pub watch_fail_threshold: Option<usize>,
    pub watch_cooldown_secs: Option<u64>,
    pub verify_url: Option<String>,
    pub verify_timeout_secs: Option<u64>,
    pub probe_concurrency: Option<usize>,
    pub probe_batch_size: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EffectivePolicy {
    pub subscriptions: Option<Vec<String>>,
    pub countries: Vec<String>,
    pub listen_addr: String,
    pub filter: Option<String>,
    pub strategy: String,
    pub watch_interval_secs: u64,
    pub watch_timeout_secs: u64,
    pub watch_fail_threshold: usize,
    pub watch_cooldown_secs: u64,
    pub verify_url: String,
    pub verify_timeout_secs: u64,
    pub probe_concurrency: usize,
    pub probe_batch_size: usize,
}

impl ProxyPolicy {
    /// 按 Server 当前默认值解析有效策略；每次对账/看护都重新解析，不落快照。
    pub fn resolve(&self, s: &Settings) -> EffectivePolicy {
        EffectivePolicy {
            subscriptions: self.subscriptions.clone(),
            countries: self
                .countries
                .clone()
                .unwrap_or_else(|| s.countries.clone()),
            listen_addr: self
                .listen_addr
                .clone()
                .unwrap_or_else(|| s.listen_addr.clone()),
            filter: self.filter.clone(),
            strategy: self.strategy.clone().unwrap_or_else(|| "score".to_string()),
            watch_interval_secs: self.watch_interval_secs.unwrap_or(s.watch_interval_secs),
            watch_timeout_secs: self.watch_timeout_secs.unwrap_or(s.watch_timeout_secs),
            watch_fail_threshold: self.watch_fail_threshold.unwrap_or(s.watch_fail_threshold),
            watch_cooldown_secs: self.watch_cooldown_secs.unwrap_or(s.watch_cooldown_secs),
            verify_url: self
                .verify_url
                .clone()
                .unwrap_or_else(|| s.probe_url.clone()),
            verify_timeout_secs: self.verify_timeout_secs.unwrap_or(s.verify_timeout_secs),
            probe_concurrency: self.probe_concurrency.unwrap_or(s.probe_concurrency),
            probe_batch_size: self.probe_batch_size.unwrap_or(s.probe_batch_size),
        }
    }
}

/// 更新补丁单字段：缺省=不修改，null=恢复继承，值=显式设置。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum PolicyField<T> {
    #[default]
    Unset,
    Inherit,
    Set(T),
}

impl<T> PolicyField<T> {
    pub const fn is_unset(&self) -> bool {
        matches!(self, Self::Unset)
    }
}

impl<T: Serialize> Serialize for PolicyField<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Unset => serializer.serialize_none(),
            Self::Inherit => serializer.serialize_none(),
            Self::Set(value) => value.serialize(serializer),
        }
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for PolicyField<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(match Option::<T>::deserialize(deserializer)? {
            Some(value) => Self::Set(value),
            None => Self::Inherit,
        })
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ProxyPolicyPatch {
    #[serde(skip_serializing_if = "PolicyField::is_unset")]
    pub subscriptions: PolicyField<Vec<String>>,
    #[serde(skip_serializing_if = "PolicyField::is_unset")]
    pub countries: PolicyField<Vec<String>>,
    #[serde(skip_serializing_if = "PolicyField::is_unset")]
    pub listen_addr: PolicyField<String>,
    #[serde(skip_serializing_if = "PolicyField::is_unset")]
    pub filter: PolicyField<String>,
    #[serde(skip_serializing_if = "PolicyField::is_unset")]
    pub strategy: PolicyField<String>,
    #[serde(skip_serializing_if = "PolicyField::is_unset")]
    pub watch_interval_secs: PolicyField<u64>,
    #[serde(skip_serializing_if = "PolicyField::is_unset")]
    pub watch_timeout_secs: PolicyField<u64>,
    #[serde(skip_serializing_if = "PolicyField::is_unset")]
    pub watch_fail_threshold: PolicyField<usize>,
    #[serde(skip_serializing_if = "PolicyField::is_unset")]
    pub watch_cooldown_secs: PolicyField<u64>,
    #[serde(skip_serializing_if = "PolicyField::is_unset")]
    pub verify_url: PolicyField<String>,
    #[serde(skip_serializing_if = "PolicyField::is_unset")]
    pub verify_timeout_secs: PolicyField<u64>,
    #[serde(skip_serializing_if = "PolicyField::is_unset")]
    pub probe_concurrency: PolicyField<usize>,
    #[serde(skip_serializing_if = "PolicyField::is_unset")]
    pub probe_batch_size: PolicyField<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProxyRecord {
    pub proxy_id: String,
    pub name: String,
    pub port: u16,
    pub enabled: bool,
    pub node_id: Option<String>,
    pub policy: ProxyPolicy,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ProxyKind {
    Persistent,
    Ephemeral,
}

impl fmt::Display for ProxyKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Persistent => "persistent",
            Self::Ephemeral => "ephemeral",
        })
    }
}

/// 运行态记录，唯一真源为 `running` 表；是否真实存活须经观测进程确认。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunningProxy {
    pub proxy_id: String,
    pub port: u16,
    pub node_id: String,
    pub pid: u32,
    /// /proc/<pid>/stat 第 22 列（进程启动时钟 ticks）
    pub process_start_time: u64,
    pub config_path: String,
    pub config_digest: String,
    pub log_path: String,
    pub kind: ProxyKind,
    pub started_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WatchStatus {
    #[serde(default)]
    pub last_ok: Option<bool>,
    #[serde(default)]
    pub last_check: Option<DateTime<Utc>>,
    #[serde(default)]
    pub fail_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyView {
    pub proxy_id: String,
    pub name: String,
    pub port: u16,
    pub kind: ProxyKind,
    pub enabled: bool,
    pub node_id: Option<String>,
    pub policy: ProxyPolicy,
    pub effective_policy: EffectivePolicy,
    pub running: Option<RunningProxy>,
    pub observed: String,
    pub proxy_ready: bool,
    pub watch: Option<WatchStatus>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AppState {
    #[serde(default)]
    pub subs: Vec<SubscriptionRecord>,
    #[serde(default)]
    pub nodes: Vec<Node>,
    #[serde(default)]
    pub running: Vec<RunningProxy>,
    #[serde(default)]
    pub proxies: Vec<ProxyRecord>,
    #[serde(default)]
    pub settings: Settings,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_patch_distinguishes_unset_null_and_value() {
        let p: ProxyPolicyPatch =
            serde_json::from_str(r#"{"countries":[],"filter":null,"strategy":"score"}"#).unwrap();
        assert_eq!(p.countries, PolicyField::Set(vec![]));
        assert_eq!(p.filter, PolicyField::Inherit);
        assert_eq!(p.strategy, PolicyField::Set("score".into()));
        assert_eq!(p.verify_url, PolicyField::Unset);
        let j = serde_json::to_string(&p).unwrap();
        assert!(j.contains(r#""countries":[]"#));
        assert!(j.contains(r#""filter":null"#));
        assert!(!j.contains("verify_url"));
    }

    #[test]
    fn effective_policy_keeps_explicit_empty_countries() {
        let s = Settings {
            countries: vec!["JP".into()],
            ..Settings::default()
        };
        let inherit = ProxyPolicy::default();
        assert_eq!(inherit.resolve(&s).countries, vec!["JP"]);
        let explicit = ProxyPolicy {
            countries: Some(vec![]),
            ..ProxyPolicy::default()
        };
        assert!(explicit.resolve(&s).countries.is_empty());
    }

    #[test]
    fn node_old_json_and_methods() {
        let old = r#"{"id":"abc","uri":"vless://u@1.1.1.1:443#t","type":"vless","addr":"1.1.1.1","port":443,"delay_ms":100,"alive":true,"ip":"9.9.9.9","cc":"US"}"#;
        let n: Node = serde_json::from_str(old).unwrap();
        assert_eq!(n.cred, "vless://u@1.1.1.1:443#t");
        assert_eq!(n.exit_ip.as_deref(), Some("9.9.9.9"));
        let mut dead = n.clone();
        dead.mark_dead();
        assert!(!dead.alive && dead.last_test_at.is_some());
    }

    #[test]
    fn date_template_passthrough() {
        let d = NaiveDate::from_ymd_opt(2026, 1, 5).unwrap();
        assert_eq!(expand_date_template("v{yyyyMMdd}", d), "v20260105");
        assert_eq!(expand_date_template("{token}", d), "{token}");
    }
}
