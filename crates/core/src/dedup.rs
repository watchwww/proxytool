use proxytool_protocol::model::Node;
use std::collections::HashSet;

fn endpoint_key(n: &Node) -> Option<String> {
    let a = n.addr.trim().to_ascii_lowercase();
    if a.is_empty() || n.port == 0 {
        return None;
    }
    Some(format!("{}-{a}:{}", n.r#type.as_str(), n.port))
}

/// 按 协议-host:port 去重，保留首次出现顺序；addr 为空或 port==0 时按 cred 兜底不合并。
pub fn dedup_by_endpoint(nodes: Vec<Node>) -> (Vec<Node>, usize) {
    let total = nodes.len();
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(total);
    for n in nodes {
        let key = match endpoint_key(&n) {
            Some(k) => k,
            None => format!("uri:{}", n.cred),
        };
        if seen.insert(key) {
            out.push(n);
        }
    }
    let removed = total.saturating_sub(out.len());
    (out, removed)
}

/// 畸形节点判定：内网/保留地址、localhost、端口 0（入口过滤 + prune 共用）。
pub fn is_bogus_endpoint(addr: &str, port: u16) -> bool {
    if port == 0 {
        return true;
    }
    if addr.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match addr.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => {
            v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified()
        }
        Ok(std::net::IpAddr::V6(v6)) => v6.is_loopback() || v6.is_unspecified(),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proxytool_protocol::model::NodeType;

    fn mk(addr: &str, port: u16, cred: &str) -> Node {
        Node::new("1", NodeType::Vless, addr, port, cred)
    }

    #[test]
    fn dedup_keeps_first_and_cross_protocol() {
        let nodes = vec![
            mk("Example.COM", 443, "u1"),
            mk("example.com", 443, "u2"),
            Node::new("1", NodeType::Hysteria2, "example.com", 443, "u3"),
            mk("", 443, "u4"),
            mk("", 443, "u5"),
        ];
        let (out, removed) = dedup_by_endpoint(nodes);
        assert_eq!(out.len(), 4);
        assert_eq!(removed, 1);
        assert_eq!(out[0].cred, "u1");
    }

    #[test]
    fn bogus_endpoints() {
        assert!(is_bogus_endpoint("127.0.0.1", 443));
        assert!(is_bogus_endpoint("10.0.0.1", 443));
        assert!(is_bogus_endpoint("localhost", 443));
        assert!(is_bogus_endpoint("8.8.8.8", 0));
        assert!(!is_bogus_endpoint("8.8.8.8", 443));
    }
}
