use std::collections::HashSet;
use std::net::IpAddr;

use anyhow::{Result, anyhow, bail};
use proxytool_protocol::model::{
    PolicyField, ProxyPolicy, ProxyPolicyPatch, ProxyRecord, Settings, SettingsPatch,
    expand_date_template,
};

pub const PROBE_PORT_OFFSET: u16 = 10000;
pub const MAX_PROXY_PORT: u16 = u16::MAX - PROBE_PORT_OFFSET;

pub fn validate_proxy_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 64 {
        bail!("非法 Proxy 名 {name:?}：长度必须为 1..=64");
    }
    if !name
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
    {
        bail!("非法 Proxy 名 {name:?}：必须以小写字母或数字开头");
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        bail!("非法 Proxy 名 {name:?}：仅允许小写字母、数字和连字符");
    }
    if name.starts_with("ephemeral-") {
        bail!("Proxy 名 {name:?} 属于保留命名空间 ephemeral-<port>，禁止持久使用");
    }
    Ok(())
}

pub fn validate_listen_addr(addr: &str) -> Result<IpAddr> {
    let trimmed = addr.trim();
    trimmed
        .parse::<IpAddr>()
        .map_err(|e| anyhow!("监听地址 {addr:?} 不是合法 IP：{e}"))
}

pub fn validate_http_url(label: &str, raw: &str) -> Result<url::Url> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        bail!("{label} 不能为空或包含控制字符");
    }
    let parsed =
        url::Url::parse(trimmed).map_err(|e| anyhow!("{label} URL 非法（{raw:?}）：{e}"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        bail!(
            "{label} 仅允许 http:// 或 https:// 协议，收到 {:?}",
            parsed.scheme()
        );
    }
    if parsed.host_str().is_none_or(str::is_empty) {
        bail!("{label} 缺少主机名：{raw:?}");
    }
    Ok(parsed)
}

pub fn validate_subscription_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 64 {
        bail!("非法订阅名 {name:?}：长度必须为 1..=64");
    }
    if !name
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric())
    {
        bail!("非法订阅名 {name:?}：必须以字母或数字开头");
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        bail!("非法订阅名 {name:?}：仅允许字母、数字、连字符、下划线和点");
    }
    Ok(())
}

/// 拆分并严格校验 `git+ssh://` 订阅参数：`ssh://[user@]host[:port]/repo.git#[ref]:<path>`。
pub fn parse_and_validate_git_spec(
    spec: &str,
    allowed_git_hosts: &[String],
) -> Result<(String, Option<String>, String)> {
    if spec.is_empty() || spec.chars().any(|c| c.is_control() || c.is_whitespace()) {
        bail!("git 订阅地址非法：包含空白或控制字符");
    }
    if spec.starts_with('-') {
        bail!("git 订阅地址禁止以 '-' 开头");
    }
    let (repo, frag) = spec
        .split_once('#')
        .ok_or_else(|| anyhow!("git 订阅缺少 #<ref>:<path> 片段: {spec}"))?;
    let (git_ref, raw_path) = frag
        .split_once(':')
        .ok_or_else(|| anyhow!("git 订阅片段应形如 <ref>:<path>（ref 可留空）: {spec}"))?;
    if !repo.starts_with("ssh://") {
        bail!("git 订阅仅允许 git+ssh:// 协议，拒绝：{repo:?}");
    }
    let parsed =
        url::Url::parse(repo).map_err(|e| anyhow!("git 仓库 URL 非法（{repo:?}）：{e}"))?;
    if parsed.scheme() != "ssh" {
        bail!("git 订阅协议必须为 ssh，拒绝 {:?}", parsed.scheme());
    }
    let Some(host) = parsed.host_str() else {
        bail!("git 订阅缺少主机名：{repo:?}");
    };
    let host_lc = host.to_ascii_lowercase();
    if host_lc.starts_with('-')
        || !host_lc
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
    {
        bail!("git 订阅主机名非法：{host:?}");
    }
    if allowed_git_hosts.is_empty() {
        bail!("未配置 PROXYTOOL_ALLOWED_GIT_HOSTS，已禁止 git+ssh:// 订阅");
    }
    if !allowed_git_hosts
        .iter()
        .any(|h| h.trim().eq_ignore_ascii_case(&host_lc))
    {
        bail!(
            "git 订阅主机 {host_lc:?} 不在允许列表 {:?} 中",
            allowed_git_hosts
        );
    }
    if !parsed.username().is_empty()
        && (parsed.username().starts_with('-')
            || !parsed
                .username()
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')))
    {
        bail!("git 订阅用户名非法：{:?}", parsed.username());
    }
    if parsed.password().is_some() || parsed.query().is_some() || parsed.fragment().is_some() {
        bail!("git 仓库 URL 不允许携带密码、查询串或额外片段");
    }
    let repo_path = parsed.path();
    if repo_path.is_empty()
        || repo_path == "/"
        || repo_path.contains("..")
        || repo_path.contains('\\')
    {
        bail!("git 仓库路径非法：{repo_path:?}");
    }
    let ref_opt = if git_ref.is_empty() {
        None
    } else {
        if git_ref.starts_with('-')
            || git_ref.starts_with('/')
            || git_ref.ends_with('/')
            || git_ref.contains("..")
            || git_ref.contains("@{")
            || git_ref.contains("//")
            || !git_ref
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/'))
        {
            bail!("git ref 非法：{git_ref:?}");
        }
        Some(git_ref.to_string())
    };
    if raw_path.is_empty()
        || raw_path.starts_with('/')
        || raw_path.starts_with('-')
        || raw_path.contains('\\')
        || raw_path
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        bail!("git 订阅文件路径非法（禁止绝对路径、空段、'.' 或 '..'）：{raw_path:?}");
    }
    Ok((repo.to_string(), ref_opt, raw_path.to_string()))
}

/// 计算规范化 Git 仓库身份的 SHA-256 缓存键，消除字符替换碰撞。
pub fn git_repo_cache_key(repo: &str) -> String {
    use sha2::{Digest, Sha256};
    let canonical = if let Ok(parsed) = url::Url::parse(repo) {
        let host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
        let port = parsed.port().unwrap_or(22);
        let path = parsed.path().strip_suffix(".git").unwrap_or(parsed.path());
        format!(
            "{}://{}@{host}:{port}{path}",
            parsed.scheme().to_ascii_lowercase(),
            parsed.username()
        )
    } else {
        repo.strip_suffix(".git").unwrap_or(repo).to_string()
    };
    let digest = Sha256::digest(canonical.as_bytes());
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// 校验订阅 URL：仅允许 `http://`、`https://` 与 `git+ssh://`；支持日期占位符先展开再校验。
pub fn validate_subscription_url(raw: &str, allowed_git_hosts: &[String]) -> Result<()> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        bail!("订阅 URL 不能为空或包含空白/控制字符");
    }
    if trimmed.starts_with('-') {
        bail!("订阅 URL 禁止以 '-' 开头");
    }
    let expanded = expand_date_template(
        trimmed,
        chrono::NaiveDate::from_ymd_opt(2026, 1, 1).unwrap(),
    );
    if let Some(spec) = expanded.strip_prefix("git+") {
        let _ = parse_and_validate_git_spec(spec, allowed_git_hosts)?;
        return Ok(());
    }
    let _ = validate_http_url("订阅", &expanded)?;
    Ok(())
}

pub fn validate_port(port: u16) -> Result<u16> {
    if port == 0 {
        bail!("端口必须在 1..={MAX_PROXY_PORT}");
    }
    let probe = port.checked_add(PROBE_PORT_OFFSET).ok_or_else(|| {
        anyhow!("端口 {port} 的派生探测端口 port+{PROBE_PORT_OFFSET} 超过 65535，拒绝创建")
    })?;
    Ok(probe)
}

pub fn reserved_ports(port: u16) -> Result<[u16; 2]> {
    Ok([port, validate_port(port)?])
}

pub fn ensure_port_available(port: u16, existing: &[(String, u16)]) -> Result<()> {
    let mine = reserved_ports(port)?;
    for (owner, used) in existing {
        let theirs = reserved_ports(*used)?;
        if mine.iter().any(|p| theirs.contains(p)) {
            return Err(anyhow!(
                "端口冲突：端口 {port}（含派生探测端口 {}）与 {owner}（端口 {used}，派生探测端口 {}）重叠",
                mine[1],
                theirs[1]
            ));
        }
    }
    Ok(())
}

pub fn validate_countries(countries: &[String]) -> Result<()> {
    for raw in countries {
        let c = raw.trim();
        if c.len() != 2 || !c.chars().all(|ch| ch.is_ascii_alphabetic()) {
            bail!("国家码 {raw:?} 非法（应为 ISO 两字母代码，如 JP）");
        }
    }
    Ok(())
}

pub fn validate_settings(s: &Settings) -> Result<()> {
    validate_listen_addr(&s.listen_addr)?;
    validate_http_url("ip_api_url", &s.ip_api_url)?;
    validate_http_url("probe_url", &s.probe_url)?;
    crate::config_gen::split_include(&s.include)?;
    validate_countries(&s.countries)?;
    if s.test_concurrency == 0
        || s.page_size == 0
        || s.probe_batch_size == 0
        || s.probe_max_batches == 0
        || s.probe_concurrency == 0
        || s.watch_fail_threshold == 0
    {
        bail!("并发/分页/批量/失败阈值必须大于 0");
    }
    if s.recover_retry_secs == 0
        || s.recover_max_retry_secs == 0
        || s.update_interval_hours == 0
        || s.update_cooldown_secs == 0
        || s.watch_interval_secs == 0
        || s.watch_timeout_secs == 0
        || s.watch_cooldown_secs == 0
        || s.probe_timeout == 0
        || s.verify_timeout_secs == 0
    {
        bail!("时间/冷却/超时参数必须大于 0");
    }
    if s.recover_retry_secs > s.recover_max_retry_secs {
        bail!(
            "recover_retry_secs ({}) 不能大于 recover_max_retry_secs ({})",
            s.recover_retry_secs,
            s.recover_max_retry_secs
        );
    }
    if !s.replace_speed_ratio.is_finite() || s.replace_speed_ratio < 1.0 {
        bail!(
            "replace_speed_ratio ({}) 必须是 >= 1.0 的有限数值",
            s.replace_speed_ratio
        );
    }
    Ok(())
}

/// Settings 变更影响面：按受影响范围精准触发测量失效、看护唤醒与 Proxy 对账，
/// 无实际影响的字段变更不会重启任何现役 Proxy。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SettingsDiff {
    pub invalidate_measure: bool,
    pub invalidate_ip: bool,
    pub reconcile_listen: bool,
    pub reconcile_include: bool,
    pub reconcile_countries: bool,
    pub wake_watch: bool,
}

impl SettingsDiff {
    pub fn between(old: &Settings, new: &Settings) -> Self {
        Self {
            invalidate_measure: old.probe_url != new.probe_url
                || old.probe_timeout != new.probe_timeout,
            invalidate_ip: old.ip_api_url != new.ip_api_url,
            reconcile_listen: old.listen_addr != new.listen_addr,
            reconcile_include: old.include_enabled != new.include_enabled
                || old.include != new.include,
            reconcile_countries: old.countries != new.countries,
            wake_watch: old.watch_interval_secs != new.watch_interval_secs
                || old.watch_timeout_secs != new.watch_timeout_secs
                || old.watch_fail_threshold != new.watch_fail_threshold
                || old.watch_cooldown_secs != new.watch_cooldown_secs
                || old.probe_url != new.probe_url
                || old.verify_timeout_secs != new.verify_timeout_secs
                || old.auto_recover != new.auto_recover
                || old.recover_retry_secs != new.recover_retry_secs
                || old.recover_max_retry_secs != new.recover_max_retry_secs,
        }
    }
}

/// 在副本上应用 `SettingsPatch` 并整体校验；任一字段非法则返回 Err，原值不受影响。
pub fn apply_settings_patch(
    current: &Settings,
    patch: &SettingsPatch,
) -> Result<(Settings, SettingsDiff)> {
    let mut next = current.clone();
    if let Some(v) = patch.auto_recover {
        next.auto_recover = v;
    }
    if let Some(v) = patch.recover_retry_secs {
        next.recover_retry_secs = v;
    }
    if let Some(v) = patch.recover_max_retry_secs {
        next.recover_max_retry_secs = v;
    }
    if let Some(v) = patch.auto_update {
        next.auto_update = v;
    }
    if let Some(v) = patch.update_interval_hours {
        next.update_interval_hours = v;
    }
    if let Some(v) = patch.update_on_exhausted {
        next.update_on_exhausted = v;
    }
    if let Some(v) = patch.update_cooldown_secs {
        next.update_cooldown_secs = v;
    }
    if let Some(v) = patch.test_concurrency {
        next.test_concurrency = v;
    }
    if let Some(v) = patch.page_size {
        next.page_size = v;
    }
    if let Some(v) = &patch.ip_api_url {
        next.ip_api_url = v.trim().to_string();
    }
    if let Some(v) = &patch.listen_addr {
        next.listen_addr = v.trim().to_string();
    }
    if let Some(v) = patch.watch_interval_secs {
        next.watch_interval_secs = v;
    }
    if let Some(v) = patch.watch_timeout_secs {
        next.watch_timeout_secs = v;
    }
    if let Some(v) = patch.watch_fail_threshold {
        next.watch_fail_threshold = v;
    }
    if let Some(v) = patch.watch_cooldown_secs {
        next.watch_cooldown_secs = v;
    }
    if let Some(v) = patch.replace_speed_ratio {
        next.replace_speed_ratio = v;
    }
    if let Some(v) = patch.probe_batch_size {
        next.probe_batch_size = v;
    }
    if let Some(v) = patch.probe_max_batches {
        next.probe_max_batches = v;
    }
    if let Some(v) = patch.probe_concurrency {
        next.probe_concurrency = v;
    }
    if let Some(v) = patch.probe_timeout {
        next.probe_timeout = v;
    }
    if let Some(v) = patch.verify_timeout_secs {
        next.verify_timeout_secs = v;
    }
    if let Some(v) = &patch.probe_url {
        next.probe_url = v.trim().to_string();
    }
    if let Some(v) = patch.include_enabled {
        next.include_enabled = v;
    }
    if let Some(v) = &patch.include {
        next.include = v.iter().map(|x| x.trim().to_string()).collect();
    }
    if let Some(v) = &patch.countries {
        next.countries = v
            .iter()
            .map(|x| x.trim().to_ascii_uppercase())
            .filter(|x| !x.is_empty())
            .collect();
    }
    validate_settings(&next)?;
    let diff = SettingsDiff::between(current, &next);
    Ok((next, diff))
}

/// 将指定字段重置为 `Settings::default()`；`fields` 为空时重置全部。
pub fn reset_settings_fields(
    current: &Settings,
    fields: &[String],
) -> Result<(Settings, SettingsDiff)> {
    let def = Settings::default();
    if fields.is_empty() {
        validate_settings(&def)?;
        let diff = SettingsDiff::between(current, &def);
        return Ok((def, diff));
    }
    let mut next = current.clone();
    for field in fields {
        match field.as_str() {
            "auto_recover" => next.auto_recover = def.auto_recover,
            "recover_retry_secs" => next.recover_retry_secs = def.recover_retry_secs,
            "recover_max_retry_secs" => next.recover_max_retry_secs = def.recover_max_retry_secs,
            "auto_update" => next.auto_update = def.auto_update,
            "update_interval_hours" => next.update_interval_hours = def.update_interval_hours,
            "update_on_exhausted" => next.update_on_exhausted = def.update_on_exhausted,
            "update_cooldown_secs" => next.update_cooldown_secs = def.update_cooldown_secs,
            "test_concurrency" => next.test_concurrency = def.test_concurrency,
            "page_size" => next.page_size = def.page_size,
            "ip_api_url" => next.ip_api_url = def.ip_api_url.clone(),
            "listen_addr" => next.listen_addr = def.listen_addr.clone(),
            "watch_interval_secs" => next.watch_interval_secs = def.watch_interval_secs,
            "watch_timeout_secs" => next.watch_timeout_secs = def.watch_timeout_secs,
            "watch_fail_threshold" => next.watch_fail_threshold = def.watch_fail_threshold,
            "watch_cooldown_secs" => next.watch_cooldown_secs = def.watch_cooldown_secs,
            "replace_speed_ratio" => next.replace_speed_ratio = def.replace_speed_ratio,
            "probe_batch_size" => next.probe_batch_size = def.probe_batch_size,
            "probe_max_batches" => next.probe_max_batches = def.probe_max_batches,
            "probe_concurrency" => next.probe_concurrency = def.probe_concurrency,
            "probe_timeout" => next.probe_timeout = def.probe_timeout,
            "verify_timeout_secs" => next.verify_timeout_secs = def.verify_timeout_secs,
            "probe_url" => next.probe_url = def.probe_url.clone(),
            "include_enabled" => next.include_enabled = def.include_enabled,
            "include" => next.include = def.include.clone(),
            "countries" => next.countries = def.countries.clone(),
            other => bail!("未知设置字段：{other}"),
        }
    }
    validate_settings(&next)?;
    let diff = SettingsDiff::between(current, &next);
    Ok((next, diff))
}

pub fn validate_policy(policy: &ProxyPolicy) -> Result<()> {
    if let Some(cs) = &policy.countries {
        validate_countries(cs)?;
    }
    if let Some(addr) = &policy.listen_addr {
        validate_listen_addr(addr)?;
    }
    if let Some(f) = &policy.filter {
        regex::Regex::new(f).map_err(|e| anyhow!("filter 正则非法：{e}"))?;
    }
    if let Some(s) = &policy.strategy
        && !matches!(s.as_str(), "score" | "least-latency" | "random")
    {
        bail!("不支持的 strategy {s:?}（仅支持 score/least-latency/random）");
    }
    if policy.watch_interval_secs == Some(0)
        || policy.watch_timeout_secs == Some(0)
        || policy.watch_fail_threshold == Some(0)
        || policy.watch_cooldown_secs == Some(0)
        || policy.verify_timeout_secs == Some(0)
    {
        bail!("策略中的时间/阈值/冷却不能为 0");
    }
    if policy.probe_concurrency == Some(0) || policy.probe_batch_size == Some(0) {
        bail!("probe_concurrency 与 probe_batch_size 必须大于 0");
    }
    if let Some(url) = &policy.verify_url {
        validate_http_url("verify_url", url)?;
    }
    if let Some(subs) = &policy.subscriptions {
        if subs.iter().any(|s| s.trim().is_empty()) {
            bail!("subscriptions 不能包含空名称");
        }
        let unique: HashSet<_> = subs.iter().collect();
        if unique.len() != subs.len() {
            bail!("subscriptions 不能包含重复名称");
        }
    }
    Ok(())
}

fn set_field<T: Clone>(slot: &mut Option<T>, field: &PolicyField<T>) {
    match field {
        PolicyField::Unset => {}
        PolicyField::Inherit => *slot = None,
        PolicyField::Set(v) => *slot = Some(v.clone()),
    }
}

pub fn apply_patch(policy: &mut ProxyPolicy, patch: &ProxyPolicyPatch) {
    set_field(&mut policy.subscriptions, &patch.subscriptions);
    set_field(&mut policy.countries, &patch.countries);
    set_field(&mut policy.listen_addr, &patch.listen_addr);
    set_field(&mut policy.filter, &patch.filter);
    set_field(&mut policy.strategy, &patch.strategy);
    set_field(&mut policy.watch_interval_secs, &patch.watch_interval_secs);
    set_field(&mut policy.watch_timeout_secs, &patch.watch_timeout_secs);
    set_field(
        &mut policy.watch_fail_threshold,
        &patch.watch_fail_threshold,
    );
    set_field(&mut policy.watch_cooldown_secs, &patch.watch_cooldown_secs);
    set_field(&mut policy.verify_url, &patch.verify_url);
    set_field(&mut policy.verify_timeout_secs, &patch.verify_timeout_secs);
    set_field(&mut policy.probe_concurrency, &patch.probe_concurrency);
    set_field(&mut policy.probe_batch_size, &patch.probe_batch_size);
}

/// 创建/重建 Proxy 记录，内部 proxy_id 由调用方注入。
pub fn new_proxy_record(
    proxy_id: String,
    name: String,
    port: u16,
    enabled: bool,
    node_id: Option<String>,
    policy: ProxyPolicy,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<ProxyRecord> {
    validate_proxy_name(&name)?;
    validate_port(port)?;
    validate_policy(&policy)?;
    Ok(ProxyRecord {
        proxy_id,
        name,
        port,
        enabled,
        node_id,
        policy,
        created_at: now,
        updated_at: now,
    })
}

pub fn new_proxy_id() -> String {
    use rand::RngExt;
    let mut rng = rand::rng();
    let bytes: [u8; 16] = rng.random();
    let mut out = String::from("p-");
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use proxytool_protocol::model::PolicyField;

    #[test]
    fn name_and_port_validation() {
        assert!(validate_proxy_name("default").is_ok());
        assert!(validate_proxy_name("jp-1").is_ok());
        assert!(validate_proxy_name("Default").is_err());
        assert!(validate_proxy_name("-default").is_err());
        assert!(validate_proxy_name("ephemeral-10808").is_err());
        assert_eq!(validate_port(55535).unwrap(), 65535);
        assert!(validate_port(55536).is_err());
        assert!(validate_port(0).is_err());
        assert!(reserved_ports(10808).is_ok());
        assert_eq!(reserved_ports(10808).unwrap(), [10808, 20808]);
    }

    #[test]
    fn port_overlap_includes_probe_ports() {
        let existing = vec![("a".to_string(), 10808u16)];
        assert!(ensure_port_available(10809, &existing).is_ok());
        assert!(ensure_port_available(10808, &existing).is_err());
        assert!(ensure_port_available(20808, &existing).is_err());
        let existing_probe = vec![("b".to_string(), 19808u16)];
        assert!(ensure_port_available(9808, &existing_probe).is_err());
    }

    #[test]
    fn patch_sets_inherits_and_preserves() {
        let mut p = ProxyPolicy {
            countries: Some(vec!["JP".into()]),
            filter: Some("x".into()),
            ..ProxyPolicy::default()
        };
        let patch = ProxyPolicyPatch {
            countries: PolicyField::Inherit,
            listen_addr: PolicyField::Set("0.0.0.0".into()),
            filter: PolicyField::Unset,
            strategy: PolicyField::Set("random".into()),
            ..ProxyPolicyPatch::default()
        };
        apply_patch(&mut p, &patch);
        assert_eq!(p.countries, None);
        assert_eq!(p.listen_addr.as_deref(), Some("0.0.0.0"));
        assert_eq!(p.filter.as_deref(), Some("x"));
        assert_eq!(p.strategy.as_deref(), Some("random"));
    }

    #[test]
    fn settings_patch_validates_atomically_and_computes_diff() {
        let base = Settings::default();
        assert_eq!(base.listen_addr, "127.0.0.1");

        // 非法补丁整体拒绝
        let bad = SettingsPatch {
            probe_timeout: Some(0),
            listen_addr: Some("0.0.0.0".into()),
            ..SettingsPatch::default()
        };
        assert!(apply_settings_patch(&base, &bad).is_err());
        let bad_ip = SettingsPatch {
            listen_addr: Some("not-an-ip".into()),
            ..SettingsPatch::default()
        };
        assert!(apply_settings_patch(&base, &bad_ip).is_err());
        let bad_ratio = SettingsPatch {
            replace_speed_ratio: Some(0.5),
            ..SettingsPatch::default()
        };
        assert!(apply_settings_patch(&base, &bad_ratio).is_err());

        // 仅修改并发与批量大小不得触发测量失效或 Proxy 对账
        let benign = SettingsPatch {
            probe_concurrency: Some(12),
            probe_batch_size: Some(25),
            ..SettingsPatch::default()
        };
        let (_, diff) = apply_settings_patch(&base, &benign).unwrap();
        assert_eq!(diff, SettingsDiff::default());

        let url_change = SettingsPatch {
            probe_url: Some("https://new.example/".into()),
            ..SettingsPatch::default()
        };
        let (_, diff) = apply_settings_patch(&base, &url_change).unwrap();
        assert!(diff.invalidate_measure);
        assert!(!diff.invalidate_ip);
        assert!(diff.wake_watch);

        let ip_change = SettingsPatch {
            ip_api_url: Some("https://ip.example/json".into()),
            ..SettingsPatch::default()
        };
        let (_, diff) = apply_settings_patch(&base, &ip_change).unwrap();
        assert!(!diff.invalidate_measure);
        assert!(diff.invalidate_ip);
    }

    #[test]
    fn subscription_url_rejects_injection_and_disallowed_schemes() {
        let hosts = vec!["github.com".to_string()];
        assert!(
            validate_subscription_url("git+ssh://git@github.com/u/r.git#main:dir/sub.txt", &hosts)
                .is_ok()
        );
        assert!(validate_subscription_url("https://example.com/sub.txt", &hosts).is_ok());
        // 空主机白名单必须 fail-closed 拒绝所有 git+ssh:// 订阅（F207）
        assert!(
            validate_subscription_url("git+ssh://git@github.com/u/r.git#main:dir/sub.txt", &[])
                .is_err()
        );
        // 规范化 SHA-256 缓存键不得碰撞（F208）
        let k1 = git_repo_cache_key("ssh://git@github.com/u/r.git");
        let k2 = git_repo_cache_key("ssh://git@github.com/u_r.git");
        let k3 = git_repo_cache_key("ssh://git@GITHUB.COM/u/r");
        assert_ne!(k1, k2);
        assert_eq!(k1, k3);
        assert_eq!(k1.len(), 64);
        for bad in [
            "file:///etc/passwd",
            "git+file:///tmp/repo",
            "git+http://github.com/u/r.git#main:a.txt",
            "git+ext::sh -c id#main:a.txt",
            "git+--upload-pack=id",
            "-oProxyCommand=id",
            "git+ssh://git@evil.example/u/r.git#main:a.txt",
            "git+ssh://git@github.com/u/r.git#--upload-pack=id:a.txt",
            "git+ssh://git@github.com/u/r.git#main:../secret",
            "git+ssh://git@github.com/u/r.git#main:/abs.txt",
            "git+ssh://git@github.com/u/r.git#main:-flag",
            "ftp://example.com/sub.txt",
        ] {
            assert!(
                validate_subscription_url(bad, &hosts).is_err(),
                "应拒绝恶意/非法订阅地址：{bad}"
            );
        }
    }
}
