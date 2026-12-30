use anyhow::Result;
use rusqlite::Connection;

use crate::model::Settings;

pub const SCHEMA_VERSION: i32 = 5;

fn has_column(conn: &Connection, table: &str, column: &str) -> bool {
    conn.prepare(&format!("PRAGMA table_info({table})"))
        .and_then(|mut q| {
            let mut stmt = q.query([])?;
            let mut found = false;
            while let Some(row) = stmt.next()? {
                let name: String = row.get(1)?;
                if name == column {
                    found = true;
                    break;
                }
            }
            Ok(found)
        })
        .unwrap_or(false)
}

/// 初始化/升级到 v5（SQLite 单一配置与状态真源）：
/// - 新增单行 `settings` 表，存放 Server 默认策略（默认 `listen_addr = 127.0.0.1`）；
/// - 新增 `subscriptions` 与 `node_sources` 表，支持订阅管理与多对多来源关系；
/// - `proxies` 新增可空 `listen_addr` 覆盖列；
/// - 清除已废弃的 `watch:*` / `shutdown_intent` / `server_generation` meta 条目。
pub fn init_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS settings (
            id INTEGER PRIMARY KEY CHECK(id = 1),
            auto_recover INTEGER NOT NULL,
            recover_retry_secs INTEGER NOT NULL,
            recover_max_retry_secs INTEGER NOT NULL,
            auto_update INTEGER NOT NULL,
            update_interval_hours INTEGER NOT NULL,
            update_on_exhausted INTEGER NOT NULL,
            update_cooldown_secs INTEGER NOT NULL,
            test_concurrency INTEGER NOT NULL,
            page_size INTEGER NOT NULL,
            ip_api_url TEXT NOT NULL,
            listen_addr TEXT NOT NULL,
            watch_interval_secs INTEGER NOT NULL,
            watch_timeout_secs INTEGER NOT NULL,
            watch_fail_threshold INTEGER NOT NULL,
            watch_cooldown_secs INTEGER NOT NULL,
            replace_speed_ratio REAL NOT NULL,
            probe_batch_size INTEGER NOT NULL,
            probe_max_batches INTEGER NOT NULL,
            probe_concurrency INTEGER NOT NULL,
            probe_timeout INTEGER NOT NULL,
            verify_timeout_secs INTEGER NOT NULL,
            probe_url TEXT NOT NULL,
            include_enabled INTEGER NOT NULL,
            include TEXT NOT NULL,
            countries TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS subscriptions (
            name TEXT PRIMARY KEY,
            url TEXT NOT NULL,
            updated_at TEXT,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS nodes (
            id TEXT PRIMARY KEY,
            sub TEXT NOT NULL DEFAULT '',
            proto TEXT NOT NULL,
            addr TEXT NOT NULL DEFAULT '',
            port INTEGER NOT NULL DEFAULT 0,
            cred TEXT NOT NULL DEFAULT '',
            delay_ms INTEGER NOT NULL DEFAULT -1,
            alive INTEGER NOT NULL DEFAULT 0,
            exit_ip TEXT,
            cc TEXT,
            speed_kbps REAL,
            last_test_at TEXT,
            probed INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS node_sources (
            node_id TEXT NOT NULL,
            sub_name TEXT NOT NULL,
            PRIMARY KEY (node_id, sub_name)
        );
        CREATE INDEX IF NOT EXISTS idx_node_sources_sub ON node_sources(sub_name);
        CREATE TABLE IF NOT EXISTS meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS proxies (
            proxy_id TEXT PRIMARY KEY,
            name TEXT NOT NULL UNIQUE,
            port INTEGER NOT NULL UNIQUE,
            enabled INTEGER NOT NULL DEFAULT 0,
            node_id TEXT,
            subscriptions TEXT,
            countries TEXT,
            listen_addr TEXT,
            filter TEXT,
            strategy TEXT,
            watch_interval_secs INTEGER,
            watch_timeout_secs INTEGER,
            watch_fail_threshold INTEGER,
            watch_cooldown_secs INTEGER,
            verify_url TEXT,
            verify_timeout_secs INTEGER,
            probe_concurrency INTEGER,
            probe_batch_size INTEGER,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        ",
    )?;

    if !has_column(conn, "nodes", "probed") {
        conn.execute_batch("ALTER TABLE nodes ADD COLUMN probed INTEGER NOT NULL DEFAULT 0;")?;
    }
    if !has_column(conn, "proxies", "listen_addr") {
        conn.execute_batch("ALTER TABLE proxies ADD COLUMN listen_addr TEXT;")?;
    }
    conn.execute_batch(
        "
        DROP INDEX IF EXISTS idx_nodes_endpoint;
        CREATE UNIQUE INDEX idx_nodes_endpoint
            ON nodes(proto, lower(addr), port) WHERE addr != '' AND port != 0;
        CREATE INDEX IF NOT EXISTS idx_nodes_alive_delay ON nodes(alive, delay_ms);
        INSERT OR IGNORE INTO node_sources (node_id, sub_name)
            SELECT id, sub FROM nodes WHERE sub != '';
        ",
    )?;

    // 若旧 `subs` 表存在且无 url，不保留旧无 URL 记录（由一次性迁移脚本写入 subscriptions）。
    if !has_column(conn, "running", "proxy_id") {
        conn.execute_batch("DROP TABLE IF EXISTS running;")?;
    }
    conn.execute_batch(
        "
        DROP TABLE IF EXISTS subs;
        CREATE TABLE IF NOT EXISTS running (
            proxy_id TEXT PRIMARY KEY,
            port INTEGER NOT NULL UNIQUE,
            node_id TEXT NOT NULL,
            pid INTEGER NOT NULL,
            process_start_time INTEGER NOT NULL DEFAULT 0,
            config_path TEXT NOT NULL,
            config_digest TEXT NOT NULL,
            log_path TEXT NOT NULL,
            kind TEXT NOT NULL CHECK(kind IN ('persistent', 'ephemeral')),
            started_at TEXT
        );
        DELETE FROM meta WHERE key LIKE 'watch:%' OR key LIKE 'watchstatus:%'
            OR key IN ('shutdown_intent', 'server_generation');
        ",
    )?;

    let has_settings: i64 =
        conn.query_row("SELECT COUNT(*) FROM settings WHERE id = 1", [], |r| {
            r.get(0)
        })?;
    if has_settings == 0 {
        super::ops::save_settings_conn(conn, &Settings::default())?;
    }
    conn.execute_batch("PRAGMA user_version = 5;")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migrate_v4_to_v5_seeds_settings_and_backfills_node_sources() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "
            PRAGMA user_version = 4;
            CREATE TABLE nodes (
                id TEXT PRIMARY KEY, sub TEXT NOT NULL DEFAULT '', proto TEXT NOT NULL,
                addr TEXT NOT NULL DEFAULT '', port INTEGER NOT NULL DEFAULT 0,
                cred TEXT NOT NULL DEFAULT '', delay_ms INTEGER NOT NULL DEFAULT -1,
                alive INTEGER NOT NULL DEFAULT 0, exit_ip TEXT, cc TEXT,
                speed_kbps REAL, last_test_at TEXT, probed INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE subs (name TEXT PRIMARY KEY, updated_at TEXT);
            CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE proxies (
                proxy_id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, port INTEGER NOT NULL UNIQUE,
                enabled INTEGER NOT NULL DEFAULT 0, node_id TEXT,
                subscriptions TEXT, countries TEXT, filter TEXT, strategy TEXT,
                watch_interval_secs INTEGER, watch_timeout_secs INTEGER,
                watch_fail_threshold INTEGER, watch_cooldown_secs INTEGER,
                verify_url TEXT, verify_timeout_secs INTEGER,
                probe_concurrency INTEGER, probe_batch_size INTEGER,
                created_at TEXT NOT NULL, updated_at TEXT NOT NULL
            );
            INSERT INTO nodes (id, sub, proto, addr, port, cred, delay_ms, alive)
                VALUES ('n1','sub-a','vless','1.1.1.1',443,'vless://u@1.1.1.1:443',100,1);
            INSERT INTO meta VALUES ('shutdown_intent', '{}'), ('server_generation', 'g1'), ('watch:10808', '{}');
            ",
        )
        .unwrap();

        init_schema(&conn).unwrap();
        let version: i32 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
        assert!(has_column(&conn, "proxies", "listen_addr"));
        let src: String = conn
            .query_row(
                "SELECT sub_name FROM node_sources WHERE node_id = 'n1'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(src, "sub-a");
        let meta_left: i64 = conn
            .query_row("SELECT COUNT(*) FROM meta", [], |r| r.get(0))
            .unwrap();
        assert_eq!(meta_left, 0);
        let s = super::super::ops::load_settings_conn(&conn).unwrap();
        assert_eq!(s.listen_addr, "127.0.0.1");
    }
}
