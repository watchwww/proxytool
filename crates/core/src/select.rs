use anyhow::{Result, anyhow};

use crate::model::{EffectivePolicy, Node};

/// filter 正则匹配 sub/协议/地址/凭证。
pub fn node_matches(n: &Node, re: &regex::Regex) -> bool {
    re.is_match(&n.sub)
        || re.is_match(n.r#type.as_str())
        || re.is_match(&n.addr)
        || re.is_match(&n.cred)
}

/// 出口国家码是否命中白名单：空名单 = 不限；未测出国家（None）在开启过滤时不命中。
pub fn cc_allowed(cc: Option<&str>, countries: &[String]) -> bool {
    if countries.is_empty() {
        return true;
    }
    cc.is_some_and(|cc| countries.iter().any(|c| c.trim().eq_ignore_ascii_case(cc)))
}

pub fn country_allowed(n: &Node, countries: &[String]) -> bool {
    cc_allowed(n.cc.as_deref(), countries)
}

/// 探测候选预筛：已知出口国家不符的跳过；未测出国家（cc 为空）保留。
pub fn country_probe_candidate(n: &Node, countries: &[String]) -> bool {
    n.cc.is_none() || country_allowed(n, countries)
}

pub const SENTINEL_DELAY_MS: i32 = 99999;

pub const fn delay_rank(n: &Node) -> i32 {
    if n.alive && n.delay_ms > 0 {
        n.delay_ms
    } else {
        SENTINEL_DELAY_MS
    }
}

pub fn sort_nodes_by_delay(nodes: &mut [Node]) {
    nodes.sort_by_key(|n| (n.is_fallback_only(), delay_rank(n)));
}

pub fn validate_strategy(strategy: &str) -> Result<()> {
    match strategy {
        "score" | "least-latency" | "random" => Ok(()),
        other => Err(anyhow!(
            "不支持的 strategy: {other}（仅支持 score/least-latency/random）"
        )),
    }
}

pub fn validate_switch_selector(which: &str) -> Result<()> {
    match which {
        "next" | "prev" | "random" => Ok(()),
        value
            if value
                .strip_prefix("index:")
                .is_some_and(|index| index.parse::<usize>().is_ok()) =>
        {
            Ok(())
        }
        other => Err(anyhow!("不支持的 switch 选择器: {other}")),
    }
}

pub const SCORE_REF_MS: f64 = 1000.0;

pub fn node_score(n: &Node) -> f64 {
    let delay = if n.delay_ms > 0 {
        f64::from(n.delay_ms)
    } else {
        9999.0
    };
    n.speed_kbps.unwrap_or(0.0) * SCORE_REF_MS / (SCORE_REF_MS + delay)
}

pub fn should_replace(old_score: f64, new_score: f64, ratio: f64) -> bool {
    if new_score <= 0.0 {
        return false;
    }
    if old_score <= 0.0 {
        return true;
    }
    new_score > old_score * ratio.max(1.0)
}

pub fn sort_candidates_by_score(nodes: &mut [Node]) {
    nodes.sort_by(|a, b| {
        let ah = a.is_homepage_ok();
        let bh = b.is_homepage_ok();
        match (ah, bh) {
            (true, false) => std::cmp::Ordering::Less,
            (false, true) => std::cmp::Ordering::Greater,
            (true, true) => {
                let ord = node_score(b)
                    .partial_cmp(&node_score(a))
                    .unwrap_or(std::cmp::Ordering::Equal);
                if ord != std::cmp::Ordering::Equal {
                    return ord;
                }
                a.delay_ms.cmp(&b.delay_ms)
            }
            (false, false) => delay_rank(a).cmp(&delay_rank(b)),
        }
    });
}

pub fn pick_next_node(which: &str, alive: &[Node], cur_id: &str) -> Node {
    use rand::seq::IndexedRandom;
    let cur_pos = alive.iter().position(|x| x.id == cur_id);
    let node = match which {
        "prev" => {
            let pos = cur_pos.map_or(alive.len() - 1, |p| (p + alive.len() - 1) % alive.len());
            &alive[pos]
        }
        "random" => alive.choose(&mut rand::rng()).unwrap(),
        s if s.starts_with("index:") => {
            let idx: usize = s.strip_prefix("index:").unwrap_or(s).parse().unwrap_or(0);
            &alive[idx % alive.len()]
        }
        _ => {
            let pos = cur_pos.map_or(0, |p| (p + 1) % alive.len());
            &alive[pos]
        }
    };
    node.clone()
}

pub fn validate_policy_strategy(policy: &EffectivePolicy) -> Result<()> {
    validate_strategy(&policy.strategy)
}

/// 策略评估三态：明确违规（Denied）优先于测量证据缺失（Unknown）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyVerdict {
    Allowed,
    Unknown,
    Denied,
}

/// 评估节点是否符合 Proxy 有效策略（明确违规优先于国家未知）。
/// 注：`filter` 正则沿用 `node_matches` 语义，匹配主展示来源 `n.sub`/协议/地址/凭证。
pub fn evaluate_node_policy(n: &Node, p: &EffectivePolicy) -> PolicyVerdict {
    if let Some(subs) = &p.subscriptions
        && !subs.iter().any(|s| n.belongs_to_sub(s))
    {
        return PolicyVerdict::Denied;
    }
    if let Some(f) = &p.filter {
        let Ok(re) = regex::Regex::new(f) else {
            return PolicyVerdict::Denied;
        };
        if !node_matches(n, &re) {
            return PolicyVerdict::Denied;
        }
    }
    if !p.countries.is_empty() {
        match n.cc.as_deref() {
            Some(cc)
                if p.countries
                    .iter()
                    .any(|c| c.trim().eq_ignore_ascii_case(cc)) => {}
            Some(_) => return PolicyVerdict::Denied,
            None => return PolicyVerdict::Unknown,
        }
    }
    PolicyVerdict::Allowed
}

/// 新候选准入判断：仅 `Allowed` 才可被选为新候选（`Unknown` 暂不采用）。
pub fn node_allowed_by_policy(n: &Node, p: &EffectivePolicy) -> bool {
    evaluate_node_policy(n, p) == PolicyVerdict::Allowed
}

/// 从节点库按有效策略选出一个候选节点（只从 alive 节点中选）。
pub fn select_node_for_policy(nodes: &[Node], p: &EffectivePolicy) -> Option<Node> {
    let mut candidates: Vec<Node> = nodes
        .iter()
        .filter(|n| n.alive && node_allowed_by_policy(n, p))
        .cloned()
        .collect();
    match p.strategy.as_str() {
        "least-latency" => sort_nodes_by_delay(&mut candidates),
        "random" => {
            use rand::seq::IndexedRandom;
            let chosen = candidates.choose(&mut rand::rng()).cloned();
            return chosen;
        }
        _ => sort_candidates_by_score(&mut candidates),
    }
    candidates.into_iter().next()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::NodeType;

    fn tn(id: &str) -> Node {
        let mut n = Node::new(
            "s",
            NodeType::Vless,
            "1.1.1.1",
            443,
            &format!("vless://u@1.1.1.1:443#{id}"),
        );
        n.id = id.to_string();
        n.alive = true;
        n
    }

    #[test]
    fn sorting_and_country_filter() {
        let mut ok = tn("ok");
        ok.delay_ms = 500;
        ok.speed_kbps = Some(10.0);
        ok.probed = true;
        let mut fallback = tn("fallback");
        fallback.delay_ms = 10;
        fallback.probed = true;
        let mut v = vec![fallback, ok];
        sort_nodes_by_delay(&mut v);
        assert_eq!(v[0].id, "ok");
        assert_eq!(v[1].id, "fallback");

        let mut jp = tn("jp");
        jp.cc = Some("JP".into());
        let mut us = tn("us");
        us.cc = Some("US".into());
        assert!(country_allowed(&jp, &["jp".into()]));
        assert!(!country_allowed(&us, &["jp".into()]));
        assert!(country_allowed(&jp, &[]));
    }

    #[test]
    fn policy_select_respects_subscriptions_countries_filter_and_strategy() {
        let mut a = tn("a");
        a.sub = "sub1".into();
        a.sources = vec!["sub1".into()];
        a.cc = Some("JP".into());
        a.speed_kbps = Some(20.0);
        a.probed = true;
        a.delay_ms = 100;
        let mut b = tn("b");
        b.sub = "sub2".into();
        b.sources = vec!["sub2".into()];
        b.cc = Some("US".into());
        b.speed_kbps = Some(50.0);
        b.probed = true;
        b.delay_ms = 100;
        let nodes = vec![a.clone(), b.clone()];
        let p = EffectivePolicy {
            subscriptions: None,
            countries: vec!["JP".into()],
            listen_addr: "127.0.0.1".into(),
            filter: None,
            strategy: "score".into(),
            watch_interval_secs: 30,
            watch_timeout_secs: 10,
            watch_fail_threshold: 2,
            watch_cooldown_secs: 60,
            verify_url: "https://example.com".into(),
            verify_timeout_secs: 10,
            probe_concurrency: 5,
            probe_batch_size: 20,
        };
        assert_eq!(select_node_for_policy(&nodes, &p).unwrap().id, "a");
        let mut p2 = p.clone();
        p2.countries = vec![];
        p2.strategy = "least-latency".into();
        p2.subscriptions = Some(vec!["sub2".into()]);
        assert_eq!(select_node_for_policy(&nodes, &p2).unwrap().id, "b");
        let p3 = EffectivePolicy {
            subscriptions: Some(vec![]),
            ..p
        };
        assert!(select_node_for_policy(&nodes, &p3).is_none());
    }

    #[test]
    fn evaluate_node_policy_denied_beats_unknown() {
        let p = EffectivePolicy {
            subscriptions: Some(vec!["allowed".into()]),
            countries: vec!["JP".into()],
            listen_addr: "127.0.0.1".into(),
            filter: Some("vless".into()),
            strategy: "score".into(),
            watch_interval_secs: 30,
            watch_timeout_secs: 10,
            watch_fail_threshold: 2,
            watch_cooldown_secs: 60,
            verify_url: "https://example.com".into(),
            verify_timeout_secs: 10,
            probe_concurrency: 5,
            probe_batch_size: 20,
        };
        // 国家未知但订阅合法且 filter 命中 -> Unknown（新候选暂不采用）
        let mut unknown = tn("u");
        unknown.sub = "allowed".into();
        unknown.sources = vec!["allowed".into()];
        unknown.cc = None;
        assert_eq!(evaluate_node_policy(&unknown, &p), PolicyVerdict::Unknown);
        assert!(!node_allowed_by_policy(&unknown, &p));

        // 国家未知但订阅违规 -> Denied 优先于 Unknown
        let mut denied_sub = unknown.clone();
        denied_sub.sub = "deleted".into();
        denied_sub.sources = vec!["deleted".into()];
        assert_eq!(evaluate_node_policy(&denied_sub, &p), PolicyVerdict::Denied);

        // 国家未知但 filter 违规 -> Denied 优先于 Unknown
        let p_filter = EffectivePolicy {
            filter: Some("trojan".into()),
            ..p
        };
        assert_eq!(
            evaluate_node_policy(&unknown, &p_filter),
            PolicyVerdict::Denied
        );
    }
}
