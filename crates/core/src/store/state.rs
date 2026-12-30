use std::collections::HashMap;

use anyhow::Result;
use rusqlite::{Connection, params};

use super::ops::{load_settings_conn, parse_policy_row, save_settings_conn};
use super::{delete_missing, dt_to_str, in_txn, str_to_dt};
use crate::model::{AppState, Node, ProxyRecord, RunningProxy, SubscriptionRecord};

/// 写入节点与订阅来源关系（批量维护路径如 prune 使用）。Proxy 与 running 由各自 targeted 操作维护。
pub fn save_content_to_conn(conn: &Connection, st: &AppState) -> Result<()> {
    in_txn(conn, || {
        let node_ids: Vec<String> = st.nodes.iter().map(|n| n.id.clone()).collect();
        delete_missing(conn, "nodes", "id", &node_ids)?;
        delete_missing(conn, "node_sources", "node_id", &node_ids)?;
        let mut upsert_node = conn.prepare(
            "INSERT INTO nodes (id, sub, proto, addr, port, cred, delay_ms, alive, exit_ip, cc, speed_kbps, last_test_at, probed)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)
             ON CONFLICT(id) DO UPDATE SET
               sub=excluded.sub, proto=excluded.proto, addr=excluded.addr, port=excluded.port,
               cred=excluded.cred, delay_ms=excluded.delay_ms, alive=excluded.alive,
               exit_ip=excluded.exit_ip, cc=excluded.cc, speed_kbps=excluded.speed_kbps,
               last_test_at=excluded.last_test_at, probed=excluded.probed",
        )?;
        let mut ins_src =
            conn.prepare("INSERT OR IGNORE INTO node_sources (node_id, sub_name) VALUES (?1, ?2)")?;
        for n in &st.nodes {
            upsert_node.execute(params![
                n.id,
                n.sub,
                n.r#type.as_str(),
                n.addr,
                n.port,
                n.cred,
                n.delay_ms,
                i32::from(n.alive),
                n.exit_ip,
                n.cc,
                n.speed_kbps,
                dt_to_str(n.last_test_at.as_ref()),
                i32::from(n.probed),
            ])?;
            if n.sources.is_empty() {
                if !n.sub.is_empty() {
                    ins_src.execute(params![n.id, n.sub])?;
                }
            } else {
                for src in &n.sources {
                    if !src.is_empty() {
                        ins_src.execute(params![n.id, src])?;
                    }
                }
            }
        }
        delete_missing(
            conn,
            "subscriptions",
            "name",
            &st.subs.iter().map(|s| s.name.clone()).collect::<Vec<_>>(),
        )?;
        for s in &st.subs {
            super::ops::upsert_subscription_conn(conn, s)?;
        }
        Ok(())
    })
}

/// 全量同步（测试/离线工具使用）：settings、节点、订阅、Proxy 与 running 全量对齐。
pub fn save_state_to_conn(conn: &Connection, st: &AppState) -> Result<()> {
    save_settings_conn(conn, &st.settings)?;
    save_content_to_conn(conn, st)?;
    in_txn(conn, || {
        delete_missing(
            conn,
            "proxies",
            "proxy_id",
            &st.proxies
                .iter()
                .map(|p| p.proxy_id.clone())
                .collect::<Vec<_>>(),
        )?;
        for p in &st.proxies {
            super::ops::upsert_proxy_conn(conn, p)?;
        }
        delete_missing(
            conn,
            "running",
            "proxy_id",
            &st.running
                .iter()
                .map(|r| r.proxy_id.clone())
                .collect::<Vec<_>>(),
        )?;
        for r in &st.running {
            super::ops::set_running_conn(conn, r)?;
        }
        Ok(())
    })
}

pub fn load_state_from_conn(conn: &Connection) -> Result<AppState> {
    let mut st = AppState {
        settings: load_settings_conn(conn)?,
        ..AppState::default()
    };
    let mut sources_by_node: HashMap<String, Vec<String>> = HashMap::new();
    {
        let mut q =
            conn.prepare("SELECT node_id, sub_name FROM node_sources ORDER BY node_id, sub_name")?;
        let rows = q.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        for pair in rows {
            let (nid, sub) = pair?;
            sources_by_node.entry(nid).or_default().push(sub);
        }
    }
    {
        let mut q = conn.prepare(
            "SELECT id, sub, proto, addr, port, cred, delay_ms, alive, exit_ip, cc, speed_kbps, last_test_at, probed FROM nodes",
        )?;
        let rows = q.query_map([], |row| {
            let id: String = row.get(0)?;
            let sub: String = row.get(1)?;
            Ok(Node {
                sources: sources_by_node.remove(&id).unwrap_or_default(),
                id,
                sub,
                r#type: crate::model::NodeType::from_scheme(&row.get::<_, String>(2)?),
                addr: row.get(3)?,
                port: row.get::<_, i64>(4)? as u16,
                cred: row.get(5)?,
                delay_ms: row.get(6)?,
                alive: row.get::<_, i64>(7)? != 0,
                exit_ip: row.get(8)?,
                cc: row.get(9)?,
                speed_kbps: row.get(10)?,
                last_test_at: str_to_dt(row.get(11)?),
                probed: row.get::<_, i64>(12)? != 0,
            })
        })?;
        for n in rows {
            st.nodes.push(n?);
        }
    }
    {
        let mut q = conn
            .prepare("SELECT name, url, updated_at, created_at FROM subscriptions ORDER BY name")?;
        let rows = q.query_map([], |row| {
            let created: String = row.get(3)?;
            Ok(SubscriptionRecord {
                name: row.get(0)?,
                url: row.get(1)?,
                updated_at: str_to_dt(row.get::<_, Option<String>>(2)?),
                created_at: chrono::DateTime::parse_from_rfc3339(&created)
                    .map(|d| d.with_timezone(&chrono::Utc))
                    .unwrap_or_else(|_| chrono::Utc::now()),
            })
        })?;
        for s in rows {
            st.subs.push(s?);
        }
    }
    {
        let mut q = conn.prepare(
            "SELECT proxy_id, name, port, enabled, node_id,
                    subscriptions, countries, listen_addr, filter, strategy,
                    watch_interval_secs, watch_timeout_secs, watch_fail_threshold, watch_cooldown_secs,
                    verify_url, verify_timeout_secs, probe_concurrency, probe_batch_size,
                    created_at, updated_at
             FROM proxies",
        )?;
        let rows = q.query_map([], |row| {
            let created: String = row.get(18)?;
            let updated: String = row.get(19)?;
            Ok(ProxyRecord {
                proxy_id: row.get(0)?,
                name: row.get(1)?,
                port: row.get::<_, i64>(2)? as u16,
                enabled: row.get::<_, i64>(3)? != 0,
                node_id: row.get(4)?,
                policy: parse_policy_row(row, 5)?,
                created_at: chrono::DateTime::parse_from_rfc3339(&created)
                    .map(|d| d.with_timezone(&chrono::Utc))
                    .unwrap_or_else(|_| chrono::Utc::now()),
                updated_at: chrono::DateTime::parse_from_rfc3339(&updated)
                    .map(|d| d.with_timezone(&chrono::Utc))
                    .unwrap_or_else(|_| chrono::Utc::now()),
            })
        })?;
        for p in rows {
            st.proxies.push(p?);
        }
    }
    {
        let mut q = conn.prepare(
            "SELECT proxy_id, port, node_id, pid, process_start_time,
                    config_path, config_digest, log_path, kind, started_at
             FROM running",
        )?;
        let rows = q.query_map([], |row| {
            let kind: String = row.get(8)?;
            Ok(RunningProxy {
                proxy_id: row.get(0)?,
                port: row.get::<_, i64>(1)? as u16,
                node_id: row.get(2)?,
                pid: row.get::<_, i64>(3)? as u32,
                process_start_time: row.get::<_, i64>(4)? as u64,
                config_path: row.get(5)?,
                config_digest: row.get(6)?,
                log_path: row.get(7)?,
                kind: super::ops::parse_kind(&kind),
                started_at: str_to_dt(row.get(9)?),
            })
        })?;
        for r in rows {
            // 运行态不在加载期按 pid 过滤：必须由对账结合 OS 观测确认身份。
            st.running.push(r?);
        }
    }
    Ok(st)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{PolicyField, ProxyKind, ProxyPolicy, ProxyPolicyPatch, Settings};
    use crate::policy::{apply_patch, new_proxy_id, new_proxy_record};

    fn mk_proxy(name: &str, port: u16, enabled: bool) -> ProxyRecord {
        new_proxy_record(
            new_proxy_id(),
            name.into(),
            port,
            enabled,
            None,
            ProxyPolicy::default(),
            chrono::Utc::now(),
        )
        .unwrap()
    }

    #[test]
    fn proxy_policy_roundtrip_preserves_null_vs_explicit_empty() {
        let conn = Connection::open_in_memory().unwrap();
        super::super::init_schema(&conn).unwrap();
        let mut p = mk_proxy("default", 10808, true);
        p.policy.countries = Some(vec![]);
        p.policy.listen_addr = Some("0.0.0.0".into());
        p.policy.filter = Some("JP".into());
        p.policy.watch_interval_secs = Some(15);
        p.node_id = Some("node-1".into());
        super::super::ops::upsert_proxy_conn(&conn, &p).unwrap();
        let st = load_state_from_conn(&conn).unwrap();
        assert_eq!(st.proxies.len(), 1);
        let back = &st.proxies[0];
        assert_eq!(back.policy.countries, Some(vec![]));
        assert_eq!(back.policy.listen_addr.as_deref(), Some("0.0.0.0"));
        assert_eq!(back.policy.subscriptions, None);
        assert_eq!(back.policy.filter.as_deref(), Some("JP"));
        assert_eq!(back.policy.watch_interval_secs, Some(15));
        assert_eq!(back.node_id.as_deref(), Some("node-1"));
        assert!(back.enabled);
    }

    #[test]
    fn running_load_does_not_filter_dead_process() {
        let conn = Connection::open_in_memory().unwrap();
        super::super::init_schema(&conn).unwrap();
        let r = RunningProxy {
            proxy_id: "p-x".into(),
            port: 10808,
            node_id: "n1".into(),
            pid: 999_999,
            process_start_time: 42,
            config_path: "/tmp/a.json".into(),
            config_digest: "abc".into(),
            log_path: "/tmp/a.log".into(),
            kind: ProxyKind::Persistent,
            started_at: None,
        };
        super::super::ops::set_running_conn(&conn, &r).unwrap();
        let st = load_state_from_conn(&conn).unwrap();
        assert_eq!(st.running.len(), 1);
        assert_eq!(st.running[0].process_start_time, 42);
        assert_eq!(st.running[0].kind, ProxyKind::Persistent);
    }

    #[test]
    fn proxy_name_and_port_unique_and_patch() {
        let conn = Connection::open_in_memory().unwrap();
        super::super::init_schema(&conn).unwrap();
        let p1 = mk_proxy("default", 10808, false);
        super::super::ops::upsert_proxy_conn(&conn, &p1).unwrap();
        let p2 = mk_proxy("default", 10809, false);
        assert!(super::super::ops::upsert_proxy_conn(&conn, &p2).is_err());
        let p3 = mk_proxy("other", 10808, false);
        assert!(super::super::ops::upsert_proxy_conn(&conn, &p3).is_err());

        let mut p = p1.clone();
        let patch = ProxyPolicyPatch {
            countries: PolicyField::Set(vec!["JP".into()]),
            ..ProxyPolicyPatch::default()
        };
        apply_patch(&mut p.policy, &patch);
        super::super::ops::upsert_proxy_conn(&conn, &p).unwrap();
        let back = load_state_from_conn(&conn).unwrap().proxies.remove(0);
        assert_eq!(back.policy.countries, Some(vec!["JP".into()]));
        let _ = Settings::default();
    }

    #[test]
    fn corrupted_policy_columns_fail_instead_of_silently_inheriting() {
        let conn = Connection::open_in_memory().unwrap();
        super::super::init_schema(&conn).unwrap();
        let p = mk_proxy("bad", 10808, false);
        super::super::ops::upsert_proxy_conn(&conn, &p).unwrap();
        conn.execute(
            "UPDATE proxies SET countries = '{not-json' WHERE proxy_id = ?1",
            params![p.proxy_id],
        )
        .unwrap();
        let err = load_state_from_conn(&conn).unwrap_err().to_string();
        assert!(err.contains("countries"), "错误信息应指出损坏列：{err}");

        conn.execute(
            "UPDATE proxies SET countries = '[]', watch_interval_secs = -5 WHERE proxy_id = ?1",
            params![p.proxy_id],
        )
        .unwrap();
        let err = load_state_from_conn(&conn).unwrap_err().to_string();
        assert!(
            err.contains("watch_interval_secs"),
            "错误信息应指出非法数值列：{err}"
        );
    }
}
