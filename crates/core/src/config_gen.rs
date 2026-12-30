use anyhow::{Result, anyhow};
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::net::IpAddr;

use crate::{fmt, model::Node};

fn parse_query_map(q: Option<&str>) -> HashMap<String, String> {
    let mut m = HashMap::new();
    if let Some(q) = q {
        for kv in q.split('&') {
            if kv.is_empty() {
                continue;
            }
            let mut it = kv.splitn(2, '=');
            let k = it.next().unwrap_or("").to_ascii_lowercase();
            let v_enc = it.next().unwrap_or("");
            let v = urlencoding::decode(v_enc).unwrap_or_default().to_string();
            m.insert(k, v);
        }
    }
    m
}

fn build_transport(qm: &HashMap<String, String>) -> Value {
    let typ = qm
        .get("type")
        .map_or_else(|| "tcp".to_string(), |s| s.to_ascii_lowercase());
    match typ.as_str() {
        "ws" | "websocket" => {
            let path = qm.get("path").cloned().unwrap_or_else(|| "/".to_string());
            let host = qm
                .get("host")
                .or_else(|| qm.get("sni"))
                .cloned()
                .unwrap_or_default();
            if host.is_empty() {
                json!({"type": "ws", "path": path})
            } else {
                json!({"type": "ws", "path": path, "headers": {"Host": host}})
            }
        }
        "grpc" => {
            let svc = qm
                .get("servicename")
                .or_else(|| qm.get("serviceName"))
                .or_else(|| qm.get("path"))
                .cloned()
                .unwrap_or_default();
            json!({"type": "grpc", "service_name": svc})
        }
        "http" | "xhttp" | "h2" => {
            let path = qm.get("path").cloned().unwrap_or_else(|| "/".to_string());
            let host = qm.get("host").cloned().unwrap_or_default();
            json!({"type": "http", "path": path, "host": if host.is_empty() { json!([]) } else { json!([host]) }})
        }
        _ => json!({}),
    }
}

/// reality 客户端缺失 fp 时使用的 uTLS 指纹（sing-box 强制要求 utls，缺则启动失败）
const REALITY_DEFAULT_FP: &str = "chrome";

fn build_tls(qm: &HashMap<String, String>, default_sni: &str) -> Value {
    let sec = qm
        .get("security")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let sni = qm.get("sni").map_or(default_sni, String::as_str);
    let pbk = qm.get("pbk").map_or("", String::as_str);
    let sid = qm.get("sid").map_or("", String::as_str);
    let fp = qm.get("fp").map_or("", String::as_str);
    let alpn = qm.get("alpn").map_or("", String::as_str);
    let insecure = qm
        .get("insecure")
        .is_some_and(|s| s == "1" || s.eq_ignore_ascii_case("true"))
        || qm
            .get("allowinsecure")
            .is_some_and(|s| s == "1" || s.eq_ignore_ascii_case("true"));
    let need_tls =
        sec == "tls" || sec == "reality" || !pbk.is_empty() || (!sni.is_empty() && sec != "none");
    if !need_tls {
        return json!({});
    }
    let mut tls = Map::new();
    tls.insert("enabled".to_string(), json!(true));
    if !sni.is_empty() {
        tls.insert("server_name".to_string(), json!(sni));
    }
    if insecure {
        tls.insert("insecure".to_string(), json!(true));
    }
    if !alpn.is_empty() {
        let v: Vec<&str> = alpn
            .split(',')
            .map(str::trim)
            .filter(|x| !x.is_empty())
            .collect();
        if !v.is_empty() {
            tls.insert("alpn".to_string(), json!(v));
        }
    }
    let utls = |fp: &str| json!({"enabled": true, "fingerprint": fp});
    if !pbk.is_empty() {
        tls.insert(
            "reality".to_string(),
            json!({"enabled": true, "public_key": pbk, "short_id": sid}),
        );
        // sing-box 强制要求 reality 客户端带 uTLS：URI 缺 fp（常见）时补默认指纹，
        // 否则 sing-box 启动即 FATAL。xray/v2ray-core 自带默认指纹，故同一节点 v2rayN 能连
        tls.insert(
            "utls".to_string(),
            if fp.is_empty() {
                utls(REALITY_DEFAULT_FP)
            } else {
                utls(fp)
            },
        );
    } else if !fp.is_empty() {
        tls.insert("utls".to_string(), utls(fp));
    }
    Value::Object(tls)
}

#[allow(
    clippy::too_many_lines,
    reason = "每种协议有独立的 outbound 构建逻辑，拆分增加跳转成本"
)]
pub fn node_to_singbox_outbound(node: &Node) -> Result<Value> {
    // 按需从 cred 反解析，不依赖存储的 raw_*（精简存储）
    let info = fmt::parse_cred(&node.cred)
        .map_err(|error| anyhow!("解析节点凭证失败 {}: {error}", node.cred))?;
    match node.r#type {
        crate::model::NodeType::Vless => {
            let qm = parse_query_map(info.query.as_deref());
            let flow = qm.get("flow").cloned().unwrap_or_default();
            let tls = build_tls(&qm, "");
            let transport = build_transport(&qm);
            #[allow(
                clippy::option_if_let_else,
                reason = "None 分支含多步链式调用，map_or_else 可读性更差"
            )]
            let uuid2 = match info.userinfo.as_deref().filter(|s| !s.is_empty()) {
                Some(u) => u.to_string(),
                None => node
                    .cred
                    .split("://")
                    .nth(1)
                    .and_then(|s| s.split('@').next())
                    .unwrap_or("")
                    .to_string(),
            };
            Ok(json!({
                "type": "vless",
                "tag": "proxy",
                "server": node.addr,
                "server_port": node.port,
                "uuid": uuid2,
                "flow": flow,
                "tls": tls,
                "transport": transport
            }))
        }
        crate::model::NodeType::Vmess => {
            let qm = parse_query_map(info.query.as_deref());
            let tls = build_tls(&qm, "");
            let transport = build_transport(&qm);
            #[allow(clippy::option_if_let_else, reason = "同上")]
            let uuid2 = match info.userinfo.as_deref().filter(|s| !s.is_empty()) {
                Some(u) => u.to_string(),
                None => node
                    .cred
                    .split("://")
                    .nth(1)
                    .and_then(|s| s.split('@').next())
                    .and_then(|s| s.split('?').next())
                    .unwrap_or("")
                    .to_string(),
            };
            let security = qm.get("scy").cloned().unwrap_or_else(|| "auto".to_string());
            Ok(json!({
                "type": "vmess",
                "tag": "proxy",
                "server": node.addr,
                "server_port": node.port,
                "uuid": uuid2,
                "security": security,
                "tls": tls,
                "transport": transport
            }))
        }
        crate::model::NodeType::Trojan => {
            let qm = parse_query_map(info.query.as_deref());
            let tls = build_tls(&qm, &node.addr);
            let transport = build_transport(&qm);
            Ok(json!({
                "type": "trojan",
                "tag": "proxy",
                "server": node.addr,
                "server_port": node.port,
                "password": info.userinfo.unwrap_or_default(),
                "tls": if tls.as_object().is_none_or(Map::is_empty) { json!({"enabled": true, "server_name": node.addr}) } else { tls },
                "transport": transport
            }))
        }
        crate::model::NodeType::Shadowsocks => {
            let (method, password) = match info.userinfo.as_deref() {
                Some(s) if s.contains(':') => {
                    let mut it = s.splitn(2, ':');
                    (
                        it.next().unwrap_or("aes-256-gcm").to_string(),
                        it.next().unwrap_or("").to_string(),
                    )
                }
                Some(s) if !s.is_empty() => ("aes-256-gcm".to_string(), s.to_string()),
                _ => ("aes-256-gcm".to_string(), String::new()),
            };
            if method.is_empty() || password.is_empty() {
                return Err(anyhow!(
                    "Shadowsocks 节点缺少 method/password: {}",
                    node.cred
                ));
            }
            Ok(json!({
                "type": "shadowsocks",
                "tag": "proxy",
                "server": node.addr,
                "server_port": node.port,
                "method": method,
                "password": password
            }))
        }
        crate::model::NodeType::Hysteria2 => {
            let qm = parse_query_map(info.query.as_deref());
            let password = info.userinfo.unwrap_or_default();
            if password.is_empty() {
                return Err(anyhow!("Hysteria2 节点缺少密码: {}", node.cred));
            }
            let mut tls = build_tls(&qm, &node.addr);
            if tls.as_object().is_none_or(Map::is_empty) {
                tls = json!({"enabled": true, "server_name": node.addr});
            }
            Ok(json!({
                "type": "hysteria2",
                "tag": "proxy",
                "server": node.addr,
                "server_port": node.port,
                "password": password,
                "tls": tls
            }))
        }
        crate::model::NodeType::Socks => {
            let (username, password) = split_userinfo(info.userinfo.as_deref());
            let mut out = json!({
                "type": "socks",
                "tag": "proxy",
                "server": node.addr,
                "server_port": node.port
            });
            if let Some(obj) = out.as_object_mut() {
                if !username.is_empty() {
                    obj.insert("username".into(), json!(username));
                }
                if !password.is_empty() {
                    obj.insert("password".into(), json!(password));
                }
            }
            Ok(out)
        }
        crate::model::NodeType::Tuic => {
            let (uuid, password) = split_userinfo(info.userinfo.as_deref());
            if uuid.is_empty() || password.is_empty() {
                return Err(anyhow!("TUIC 节点缺少 uuid/password: {}", node.cred));
            }
            let qm = parse_query_map(info.query.as_deref());
            let tls = build_tls(&qm, &node.addr);
            let mut out = json!({
                "type": "tuic",
                "tag": "proxy",
                "server": node.addr,
                "server_port": node.port,
                "uuid": uuid,
                "password": password,
                "tls": tls
            });
            if let Some(obj) = out.as_object_mut() {
                for key in ["congestion_control", "udp_relay_mode", "zero_rtt_handshake"] {
                    if let Some(value) = qm.get(key) {
                        obj.insert(key.into(), json!(value));
                    }
                }
            }
            Ok(out)
        }
        crate::model::NodeType::AnyTls => {
            let password = info.userinfo.clone().unwrap_or_default();
            if password.is_empty() {
                return Err(anyhow!("AnyTLS 节点缺少密码: {}", node.cred));
            }
            let qm = parse_query_map(info.query.as_deref());
            Ok(json!({
                "type": "anytls",
                "tag": "proxy",
                "server": node.addr,
                "server_port": node.port,
                "password": password,
                "tls": build_tls(&qm, &node.addr)
            }))
        }
        crate::model::NodeType::Naive => {
            let (username, password) = split_userinfo(info.userinfo.as_deref());
            if username.is_empty() || password.is_empty() {
                return Err(anyhow!("Naive 节点缺少用户名/密码: {}", node.cred));
            }
            Ok(json!({
                "type": "naive",
                "tag": "proxy",
                "server": node.addr,
                "server_port": node.port,
                "username": username,
                "password": password,
                "tls": {"enabled": true, "server_name": node.addr}
            }))
        }
        crate::model::NodeType::Http => {
            let (username, password) = split_userinfo(info.userinfo.as_deref());
            let tls = if node.cred.to_ascii_lowercase().starts_with("https://") {
                json!({"enabled": true, "server_name": node.addr})
            } else {
                json!({})
            };
            let mut out = json!({
                "type": "http",
                "tag": "proxy",
                "server": node.addr,
                "server_port": node.port,
                "tls": tls
            });
            if let Some(obj) = out.as_object_mut() {
                if !username.is_empty() {
                    obj.insert("username".into(), json!(username));
                }
                if !password.is_empty() {
                    obj.insert("password".into(), json!(password));
                }
            }
            Ok(out)
        }
        crate::model::NodeType::Wireguard | crate::model::NodeType::Unknown(_) => Err(anyhow!(
            "不支持生成 sing-box outbound 的协议: {}",
            node.r#type.as_str()
        )),
    }
}

fn split_userinfo(userinfo: Option<&str>) -> (String, String) {
    let Some(value) = userinfo else {
        return (String::new(), String::new());
    };
    let mut parts = value.splitn(2, ':');
    (
        parts.next().unwrap_or_default().to_string(),
        parts.next().unwrap_or_default().to_string(),
    )
}

/// 探针端口相对业务端口的固定偏移；`port + 10000 > 65535` 在创建/校验时拒绝。
pub const PROBE_PORT_OFFSET: u16 = 10000;

/// 派生探测端口：仅允许 `<= 65535`，不再回退减偏移。
pub fn probe_port(business: u16) -> Result<u16> {
    business
        .checked_add(PROBE_PORT_OFFSET)
        .filter(|p| *p > 0)
        .ok_or_else(|| anyhow!("业务端口 {business} 的派生探测端口超过 65535"))
}

/// 生成单 Proxy 的 sing-box 配置：一个业务 mixed 入站 + 一个仅回环探测入站，单一节点出站。
/// include 非空时业务流量命中才走节点、其余直连；探测入站无条件走节点。
pub fn generate_proxy_config(
    node: &Node,
    port: u16,
    listen_addr: &str,
    include: &[String],
) -> Result<Value> {
    let probe = probe_port(port)?;
    let (domain_suffix, ip_cidr) = split_include(include)?;
    let in_tag = format!("in-{port}");
    let probe_tag = format!("probe-in-{probe}");
    let mut ob = node_to_singbox_outbound(node)?;
    if let Some(obj) = ob.as_object_mut() {
        obj.insert("tag".to_string(), Value::String("proxy".to_string()));
    }
    let mut rules = Vec::new();
    if !include.is_empty() {
        rules.push(json!({"action": "sniff"}));
        rules.push(json!({
            "inbound": in_tag,
            "domain_suffix": domain_suffix,
            "ip_cidr": ip_cidr,
            "outbound": "proxy"
        }));
    } else {
        rules.push(json!({"inbound": in_tag, "outbound": "proxy"}));
    }
    rules.push(json!({"inbound": probe_tag, "outbound": "proxy"}));
    Ok(json!({
        "log": {"level": "warn"},
        "inbounds": [
            {
                "type": "mixed",
                "tag": in_tag,
                "listen": listen_addr,
                "listen_port": port
            },
            {
                "type": "mixed",
                "tag": probe_tag,
                "listen": "127.0.0.1",
                "listen_port": probe
            }
        ],
        "outbounds": [
            ob,
            {"type": "direct", "tag": "direct"},
            {"type": "block", "tag": "block"}
        ],
        "route": {"rules": rules, "final": "direct"}
    }))
}

/// 规范化 JSON 字符串（对象键排序），用于稳定计算配置摘要。
pub fn canonical_json(value: &Value) -> String {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut out = String::from("{");
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String((*k).clone()).to_string());
                out.push(':');
                out.push_str(&canonical_json(&map[*k]));
            }
            out.push('}');
            out
        }
        Value::Array(items) => {
            let mut out = String::from("[");
            for (i, v) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&canonical_json(v));
            }
            out.push(']');
            out
        }
        other => other.to_string(),
    }
}

/// 配置摘要：规范化 JSON 的 SHA-256 十六进制串。
pub fn config_digest(value: &Value) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(canonical_json(value).as_bytes());
    format!("{:x}", hasher.finalize())
}

/// 从磁盘配置解析并计算摘要。
pub fn config_file_digest(path: &std::path::Path) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    let v: Value = serde_json::from_str(&text).ok()?;
    Some(config_digest(&v))
}

/// CIDR 校验：addr 解析为 IP 且前缀长度不超限（v4≤32 / v6≤128）。
fn is_valid_cidr(item: &str) -> bool {
    let Some((ip, prefix)) = item.split_once('/') else {
        return false;
    };
    let max = match ip.parse::<IpAddr>() {
        Ok(IpAddr::V4(_)) => 32,
        Ok(IpAddr::V6(_)) => 128,
        Err(_) => return false,
    };
    prefix.parse::<u8>().is_ok_and(|p| p <= max)
}

/// include 条目归一化：`*.x` 去掉 `*.` 与裸域同为后缀匹配（去重）；CIDR 单独归类。
pub fn split_include(entries: &[String]) -> Result<(Vec<String>, Vec<String>)> {
    let mut domain_suffix: Vec<String> = Vec::new();
    let mut ip_cidr: Vec<String> = Vec::new();
    for e in entries {
        let item = e.trim();
        if item.is_empty() {
            continue;
        }
        if item.contains('/') {
            if !is_valid_cidr(item) {
                return Err(anyhow!(
                    "include 条目非法 CIDR: \"{item}\"（示例 172.64.128.0/20）"
                ));
            }
            if !ip_cidr.iter().any(|x| x == item) {
                ip_cidr.push(item.to_string());
            }
        } else {
            let domain = item.strip_prefix("*.").unwrap_or(item).to_ascii_lowercase();
            if !domain_suffix.iter().any(|x| x == &domain) {
                domain_suffix.push(domain);
            }
        }
    }
    Ok((domain_suffix, ip_cidr))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fmt::parse_uri;

    fn node() -> Node {
        parse_uri("vless://uuid@1.1.1.1:443?security=tls#t", "1").unwrap()
    }

    #[test]
    fn generate_single_proxy_config_with_probe_inbound() {
        let n = node();
        let cfg = generate_proxy_config(&n, 10808, "127.0.0.1", &[]).unwrap();
        let inbounds = cfg["inbounds"].as_array().unwrap();
        assert_eq!(inbounds.len(), 2);
        assert_eq!(inbounds[0]["tag"], "in-10808");
        assert_eq!(inbounds[0]["listen_port"], 10808);
        assert_eq!(inbounds[1]["listen"], "127.0.0.1");
        assert_eq!(inbounds[1]["listen_port"], 20808);
        let outbounds = cfg["outbounds"].as_array().unwrap();
        let proxies: Vec<_> = outbounds
            .iter()
            .filter(|o| o["type"] != "direct" && o["type"] != "block")
            .collect();
        assert_eq!(proxies.len(), 1);
        assert_eq!(proxies[0]["tag"], "proxy");
        let rules = cfg["route"]["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[1]["inbound"], "probe-in-20808");
        assert_eq!(rules[1]["outbound"], "proxy");
    }

    #[test]
    fn include_mode_routes_business_only_when_matched() {
        let n = node();
        let include = vec![
            "github.com".into(),
            "*.github.com".into(),
            "172.64.128.0/20".into(),
        ];
        let cfg = generate_proxy_config(&n, 10808, "0.0.0.0", &include).unwrap();
        let rules = cfg["route"]["rules"].as_array().unwrap();
        assert_eq!(rules[0]["action"], "sniff");
        assert_eq!(rules[1]["inbound"], "in-10808");
        assert_eq!(rules[1]["domain_suffix"], json!(["github.com"]));
        assert_eq!(rules[1]["ip_cidr"], json!(["172.64.128.0/20"]));
        assert_eq!(rules[2]["inbound"], "probe-in-20808");
        assert_eq!(cfg["route"]["final"], "direct");
    }

    #[test]
    fn probe_port_rejects_overflow() {
        assert_eq!(probe_port(10808).unwrap(), 20808);
        assert!(probe_port(55535).is_ok());
        assert!(probe_port(55536).is_err());
    }

    #[test]
    fn digest_is_stable_and_key_order_independent() {
        let a: Value = serde_json::from_str(r#"{"a":1,"b":[2,3]}"#).unwrap();
        let b: Value = serde_json::from_str(r#"{"b":[2,3],"a":1}"#).unwrap();
        assert_eq!(config_digest(&a), config_digest(&b));
        let c: Value = serde_json::from_str(r#"{"a":2,"b":[2,3]}"#).unwrap();
        assert_ne!(config_digest(&a), config_digest(&c));
    }

    #[test]
    fn split_include_normalization() {
        let (d, c) = split_include(&[
            "github.com".into(),
            "  *.GitHub.COM  ".into(),
            String::new(),
            "172.64.128.0/20".into(),
        ])
        .unwrap();
        assert_eq!(d, vec!["github.com"]);
        assert_eq!(c, vec!["172.64.128.0/20"]);
        assert!(split_include(&["10.0.0.0/33".into()]).is_err());
    }

    #[test]
    fn ss_method_split_and_reality_default_fp() {
        let n = parse_uri(
            "ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpwYXNz@1.1.1.1:8388#t",
            "1",
        )
        .unwrap();
        let ob = node_to_singbox_outbound(&n).unwrap();
        assert_eq!(ob["method"].as_str(), Some("chacha20-ietf-poly1305"));
        assert_eq!(ob["password"].as_str(), Some("pass"));

        let r = parse_uri(
            "vless://u@1.1.1.1:443?encryption=none&security=reality&pbk=PUBKEY&sid=abc#r",
            "1",
        )
        .unwrap();
        let ob = node_to_singbox_outbound(&r).unwrap();
        assert_eq!(ob["tls"]["utls"]["fingerprint"].as_str(), Some("chrome"));
    }

    #[test]
    fn hysteria2_keeps_password_and_tls() {
        let n = parse_uri(
            "hysteria2://secret@1.1.1.1:443/?sni=example.com&insecure=1#hy",
            "1",
        )
        .unwrap();
        let ob = node_to_singbox_outbound(&n).unwrap();
        assert_eq!(ob["password"].as_str(), Some("secret"));
        assert_eq!(ob["tls"]["server_name"].as_str(), Some("example.com"));
    }
}
