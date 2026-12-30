use anyhow::Result;
use rusqlite::{Connection, params_from_iter};
use std::path::Path;

use crate::model::AppState;

mod ops;
mod schema;
mod state;

pub use ops::{
    InvalidateScope, apply_subscription_nodes_conn, delete_proxy_conn, delete_subscription_conn,
    invalidate_measurements_conn, load_settings_conn, mark_dead_conn, parse_kind, parse_policy_row,
    remove_running_conn, save_settings_conn, set_meta_conn, set_proxy_enabled_conn,
    set_proxy_node_conn, set_running_conn, upsert_nodes_conn, upsert_proxy_conn,
    upsert_subscription_conn,
};
pub use schema::{SCHEMA_VERSION, init_schema};
pub use state::{load_state_from_conn, save_content_to_conn, save_state_to_conn};

pub fn open_db_at(path: &Path) -> Result<Connection> {
    if let Some(parent) = path.parent() {
        crate::deployment::ensure_private_dir(parent)?;
    }
    let sidecars = [
        path.to_path_buf(),
        path.with_file_name(format!(
            "{}-wal",
            path.file_name().unwrap_or_default().to_string_lossy()
        )),
        path.with_file_name(format!(
            "{}-shm",
            path.file_name().unwrap_or_default().to_string_lossy()
        )),
    ];
    for p in &sidecars {
        crate::deployment::tighten_private_file(p)?;
    }
    let conn = Connection::open(path)?;
    conn.busy_timeout(std::time::Duration::from_millis(3000))?;
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "synchronous", "NORMAL")?;
    init_schema(&conn)?;
    for p in &sidecars {
        crate::deployment::tighten_private_file(p)?;
    }
    Ok(conn)
}

pub fn open_db(path: &Path) -> Result<Connection> {
    open_db_at(path)
}

pub fn in_txn(conn: &Connection, f: impl FnOnce() -> Result<()>) -> Result<()> {
    conn.execute_batch("BEGIN IMMEDIATE")?;
    match f() {
        Ok(()) => {
            conn.execute_batch("COMMIT")?;
            Ok(())
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK");
            Err(e)
        }
    }
}

pub fn dt_to_str(d: Option<&chrono::DateTime<chrono::Utc>>) -> Option<String> {
    d.map(chrono::DateTime::to_rfc3339)
}

pub fn delete_missing(
    conn: &Connection,
    table: &str,
    column: &str,
    values: &[String],
) -> Result<()> {
    if values.is_empty() {
        conn.execute(&format!("DELETE FROM {table}"), [])?;
        return Ok(());
    }
    let placeholders = std::iter::repeat_n("?", values.len())
        .collect::<Vec<_>>()
        .join(",");
    conn.execute(
        &format!("DELETE FROM {table} WHERE {column} NOT IN ({placeholders})"),
        params_from_iter(values),
    )?;
    Ok(())
}

pub fn str_to_dt(s: Option<String>) -> Option<chrono::DateTime<chrono::Utc>> {
    s.and_then(|x| {
        chrono::DateTime::parse_from_rfc3339(&x)
            .ok()
            .map(|d| d.with_timezone(&chrono::Utc))
    })
}

pub fn load_state_at(path: &Path) -> Result<AppState> {
    let conn = open_db_at(path)?;
    load_state_from_conn(&conn)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Node, NodeType, RunningProxy, Settings, SubscriptionRecord};

    fn test_node(id: &str, sub: &str, addr: &str) -> Node {
        let mut n = Node::new(
            sub,
            NodeType::Vless,
            addr,
            443,
            &format!("vless://{id}@{addr}:443"),
        );
        n.id = id.into();
        n.alive = true;
        n.delay_ms = 100;
        n
    }

    #[test]
    fn node_roundtrip_and_mark_dead() {
        let conn = Connection::open_in_memory().unwrap();
        init_schema(&conn).unwrap();
        let n = test_node("id1", "s", "1.1.1.1");
        upsert_nodes_conn(&conn, std::slice::from_ref(&n)).unwrap();
        let st = load_state_from_conn(&conn).unwrap();
        assert_eq!(st.nodes.len(), 1);
        assert_eq!(st.nodes[0].id, "id1");
        mark_dead_conn(&conn, "id1").unwrap();
        let back = &load_state_from_conn(&conn).unwrap().nodes[0];
        assert!(!back.alive && back.delay_ms == -1 && back.last_test_at.is_some());
    }

    #[test]
    fn endpoint_unique_partial() {
        let conn = Connection::open_in_memory().unwrap();
        init_schema(&conn).unwrap();
        upsert_nodes_conn(&conn, &[test_node("a", "s", "2.2.2.2")]).unwrap();
        upsert_nodes_conn(&conn, &[test_node("b", "s", "2.2.2.2")]).unwrap();
        assert_eq!(load_state_from_conn(&conn).unwrap().nodes.len(), 1);
    }

    #[test]
    fn multi_source_subscription_delete_keeps_shared_and_drops_orphans() {
        let conn = Connection::open_in_memory().unwrap();
        init_schema(&conn).unwrap();
        let now = chrono::Utc::now();
        upsert_subscription_conn(
            &conn,
            &SubscriptionRecord {
                name: "a".into(),
                url: "https://example.com/a".into(),
                updated_at: None,
                created_at: now,
            },
        )
        .unwrap();
        upsert_subscription_conn(
            &conn,
            &SubscriptionRecord {
                name: "b".into(),
                url: "https://example.com/b".into(),
                updated_at: None,
                created_at: now,
            },
        )
        .unwrap();

        let only_a = test_node("only-a", "a", "1.1.1.1");
        let shared = test_node("shared", "a", "2.2.2.2");
        let mut shared_b = test_node("shared-alt", "b", "2.2.2.2");
        shared_b.delay_ms = 999;

        apply_subscription_nodes_conn(&conn, "a", &[only_a, shared.clone()], now).unwrap();
        apply_subscription_nodes_conn(&conn, "b", &[shared_b], now).unwrap();

        let st = load_state_from_conn(&conn).unwrap();
        assert_eq!(st.nodes.len(), 2);
        let shared_loaded = st.nodes.iter().find(|n| n.id == "shared").unwrap();
        assert_eq!(shared_loaded.sources, vec!["a", "b"]);
        assert_eq!(shared_loaded.delay_ms, 100);

        let deleted = delete_subscription_conn(&conn, "a").unwrap();
        assert_eq!(deleted, vec!["only-a"]);
        let st = load_state_from_conn(&conn).unwrap();
        assert_eq!(st.subs.len(), 1);
        assert_eq!(st.nodes.len(), 1);
        assert_eq!(st.nodes[0].id, "shared");
        assert_eq!(st.nodes[0].sub, "b");
        assert_eq!(st.nodes[0].sources, vec!["b"]);
    }

    #[test]
    fn settings_roundtrip_and_measurement_invalidation() {
        let conn = Connection::open_in_memory().unwrap();
        init_schema(&conn).unwrap();
        let mut s = Settings::default();
        assert_eq!(s.listen_addr, "127.0.0.1");
        s.probe_url = "https://other.example/".into();
        s.countries = vec!["JP".into()];
        save_settings_conn(&conn, &s).unwrap();
        let back = load_settings_conn(&conn).unwrap();
        assert_eq!(back.probe_url, "https://other.example/");
        assert_eq!(back.countries, vec!["JP"]);

        let mut n = test_node("n1", "a", "1.1.1.1");
        n.exit_ip = Some("9.9.9.9".into());
        n.cc = Some("JP".into());
        n.speed_kbps = Some(88.0);
        n.probed = true;
        n.last_test_at = Some(chrono::Utc::now());
        upsert_nodes_conn(&conn, &[n]).unwrap();

        invalidate_measurements_conn(&conn, InvalidateScope::IpOnly).unwrap();
        let st = load_state_from_conn(&conn).unwrap();
        assert!(st.nodes[0].alive);
        assert_eq!(st.nodes[0].exit_ip, None);
        assert_eq!(st.nodes[0].cc, None);

        invalidate_measurements_conn(&conn, InvalidateScope::MeasureAndIp).unwrap();
        let st = load_state_from_conn(&conn).unwrap();
        assert!(st.nodes[0].is_unknown());
        assert_eq!(st.nodes[0].speed_kbps, None);
    }

    #[test]
    fn save_content_keeps_proxies_and_running() {
        let conn = Connection::open_in_memory().unwrap();
        init_schema(&conn).unwrap();
        let mut st = AppState::default();
        let p = crate::policy::new_proxy_record(
            "p-1".into(),
            "default".into(),
            10808,
            true,
            None,
            Default::default(),
            chrono::Utc::now(),
        )
        .unwrap();
        st.proxies.push(p.clone());
        st.running.push(RunningProxy {
            proxy_id: p.proxy_id.clone(),
            port: 10808,
            node_id: "n".into(),
            pid: 1,
            process_start_time: 2,
            config_path: "/tmp/x".into(),
            config_digest: "d".into(),
            log_path: "/tmp/l".into(),
            kind: crate::model::ProxyKind::Persistent,
            started_at: None,
        });
        save_state_to_conn(&conn, &st).unwrap();
        let next = AppState {
            nodes: vec![test_node("a", "s", "1.1.1.1")],
            ..Default::default()
        };
        save_content_to_conn(&conn, &next).unwrap();
        let back = load_state_from_conn(&conn).unwrap();
        assert_eq!(back.nodes.len(), 1);
        assert_eq!(back.proxies.len(), 1);
        assert_eq!(back.running.len(), 1);
    }
}
