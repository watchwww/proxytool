use anyhow::{Result, anyhow};
use chrono::{DateTime, Utc};
use rusqlite::{Connection, OptionalExtension, params};

use super::{dt_to_str, in_txn};
use crate::model::{Node, ProxyKind, ProxyRecord, RunningProxy, Settings, SubscriptionRecord};

/// 测量失效范围：禁止用 bool 参数表达双语义。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvalidateScope {
    /// `probe_url` / `probe_timeout` 变更：清空全部共享测量字段并置为未知
    MeasureAndIp,
    /// `ip_api_url` 变更：仅清空出口 IP/国家码
    IpOnly,
}

fn policy_json(values: &Option<Vec<String>>) -> Option<String> {
    values
        .as_ref()
        .map(|v| serde_json::to_string(v).unwrap_or_default())
}

fn parse_list_strict(raw: &str, col_name: &str) -> rusqlite::Result<Vec<String>> {
    serde_json::from_str::<Vec<String>>(raw).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Text,
            format!("列 {col_name} JSON 非法（{raw:?}）：{e}").into(),
        )
    })
}

fn parse_list(raw: Option<String>, col_name: &str) -> rusqlite::Result<Option<Vec<String>>> {
    match raw {
        None => Ok(None),
        Some(s) => parse_list_strict(&s, col_name).map(Some),
    }
}

fn to_i64(v: impl TryInto<i64>) -> i64 {
    v.try_into().unwrap_or(i64::MAX)
}

fn parse_u64(v: i64, idx: usize, col: &str) -> rusqlite::Result<u64> {
    u64::try_from(v).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(
            idx,
            rusqlite::types::Type::Integer,
            format!("列 {col} 数值非法（{v}）：{e}").into(),
        )
    })
}

fn parse_usize(v: i64, idx: usize, col: &str) -> rusqlite::Result<usize> {
    usize::try_from(v).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(
            idx,
            rusqlite::types::Type::Integer,
            format!("列 {col} 数值非法（{v}）：{e}").into(),
        )
    })
}

pub fn save_settings_conn(conn: &Connection, s: &Settings) -> Result<()> {
    let include = serde_json::to_string(&s.include)?;
    let countries = serde_json::to_string(&s.countries)?;
    conn.execute(
        "INSERT INTO settings (
            id, auto_recover, recover_retry_secs, recover_max_retry_secs,
            auto_update, update_interval_hours, update_on_exhausted, update_cooldown_secs,
            test_concurrency, page_size, ip_api_url, listen_addr,
            watch_interval_secs, watch_timeout_secs, watch_fail_threshold, watch_cooldown_secs,
            replace_speed_ratio, probe_batch_size, probe_max_batches, probe_concurrency,
            probe_timeout, verify_timeout_secs, probe_url, include_enabled, include, countries
         ) VALUES (1,?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24,?25)
         ON CONFLICT(id) DO UPDATE SET
            auto_recover=excluded.auto_recover,
            recover_retry_secs=excluded.recover_retry_secs,
            recover_max_retry_secs=excluded.recover_max_retry_secs,
            auto_update=excluded.auto_update,
            update_interval_hours=excluded.update_interval_hours,
            update_on_exhausted=excluded.update_on_exhausted,
            update_cooldown_secs=excluded.update_cooldown_secs,
            test_concurrency=excluded.test_concurrency,
            page_size=excluded.page_size,
            ip_api_url=excluded.ip_api_url,
            listen_addr=excluded.listen_addr,
            watch_interval_secs=excluded.watch_interval_secs,
            watch_timeout_secs=excluded.watch_timeout_secs,
            watch_fail_threshold=excluded.watch_fail_threshold,
            watch_cooldown_secs=excluded.watch_cooldown_secs,
            replace_speed_ratio=excluded.replace_speed_ratio,
            probe_batch_size=excluded.probe_batch_size,
            probe_max_batches=excluded.probe_max_batches,
            probe_concurrency=excluded.probe_concurrency,
            probe_timeout=excluded.probe_timeout,
            verify_timeout_secs=excluded.verify_timeout_secs,
            probe_url=excluded.probe_url,
            include_enabled=excluded.include_enabled,
            include=excluded.include,
            countries=excluded.countries",
        params![
            i32::from(s.auto_recover),
            to_i64(s.recover_retry_secs),
            to_i64(s.recover_max_retry_secs),
            i32::from(s.auto_update),
            to_i64(s.update_interval_hours),
            i32::from(s.update_on_exhausted),
            to_i64(s.update_cooldown_secs),
            to_i64(s.test_concurrency),
            to_i64(s.page_size),
            s.ip_api_url,
            s.listen_addr,
            to_i64(s.watch_interval_secs),
            to_i64(s.watch_timeout_secs),
            to_i64(s.watch_fail_threshold),
            to_i64(s.watch_cooldown_secs),
            s.replace_speed_ratio,
            to_i64(s.probe_batch_size),
            to_i64(s.probe_max_batches),
            to_i64(s.probe_concurrency),
            to_i64(s.probe_timeout),
            to_i64(s.verify_timeout_secs),
            s.probe_url,
            i32::from(s.include_enabled),
            include,
            countries,
        ],
    )?;
    Ok(())
}

pub fn load_settings_conn(conn: &Connection) -> Result<Settings> {
    conn.query_row(
        "SELECT auto_recover, recover_retry_secs, recover_max_retry_secs,
                auto_update, update_interval_hours, update_on_exhausted, update_cooldown_secs,
                test_concurrency, page_size, ip_api_url, listen_addr,
                watch_interval_secs, watch_timeout_secs, watch_fail_threshold, watch_cooldown_secs,
                replace_speed_ratio, probe_batch_size, probe_max_batches, probe_concurrency,
                probe_timeout, verify_timeout_secs, probe_url, include_enabled, include, countries
         FROM settings WHERE id = 1",
        [],
        |row| {
            let include_raw: String = row.get(23)?;
            let countries_raw: String = row.get(24)?;
            Ok(Settings {
                auto_recover: row.get::<_, i64>(0)? != 0,
                recover_retry_secs: parse_u64(row.get(1)?, 1, "recover_retry_secs")?,
                recover_max_retry_secs: parse_u64(row.get(2)?, 2, "recover_max_retry_secs")?,
                auto_update: row.get::<_, i64>(3)? != 0,
                update_interval_hours: parse_u64(row.get(4)?, 4, "update_interval_hours")?,
                update_on_exhausted: row.get::<_, i64>(5)? != 0,
                update_cooldown_secs: parse_u64(row.get(6)?, 6, "update_cooldown_secs")?,
                test_concurrency: parse_usize(row.get(7)?, 7, "test_concurrency")?,
                page_size: parse_usize(row.get(8)?, 8, "page_size")?,
                ip_api_url: row.get(9)?,
                listen_addr: row.get(10)?,
                watch_interval_secs: parse_u64(row.get(11)?, 11, "watch_interval_secs")?,
                watch_timeout_secs: parse_u64(row.get(12)?, 12, "watch_timeout_secs")?,
                watch_fail_threshold: parse_usize(row.get(13)?, 13, "watch_fail_threshold")?,
                watch_cooldown_secs: parse_u64(row.get(14)?, 14, "watch_cooldown_secs")?,
                replace_speed_ratio: row.get(15)?,
                probe_batch_size: parse_usize(row.get(16)?, 16, "probe_batch_size")?,
                probe_max_batches: parse_usize(row.get(17)?, 17, "probe_max_batches")?,
                probe_concurrency: parse_usize(row.get(18)?, 18, "probe_concurrency")?,
                probe_timeout: parse_u64(row.get(19)?, 19, "probe_timeout")?,
                verify_timeout_secs: parse_u64(row.get(20)?, 20, "verify_timeout_secs")?,
                probe_url: row.get(21)?,
                include_enabled: row.get::<_, i64>(22)? != 0,
                include: parse_list_strict(&include_raw, "include")?,
                countries: parse_list_strict(&countries_raw, "countries")?,
            })
        },
    )
    .map_err(|e| anyhow!("读取 settings 表失败：{e}"))
}

pub fn upsert_subscription_conn(conn: &Connection, sub: &SubscriptionRecord) -> Result<()> {
    conn.execute(
        "INSERT INTO subscriptions (name, url, updated_at, created_at)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(name) DO UPDATE SET
            url=excluded.url,
            updated_at=excluded.updated_at",
        params![
            sub.name,
            sub.url,
            dt_to_str(sub.updated_at.as_ref()),
            sub.created_at.to_rfc3339(),
        ],
    )?;
    Ok(())
}

/// 删除订阅并精确清理仅属于该订阅的节点（即使正被使用），保留共享节点及其剩余来源。
/// 返回本次被删除的节点 ID 列表。
pub fn delete_subscription_conn(conn: &Connection, name: &str) -> Result<Vec<String>> {
    let mut deleted_ids = Vec::new();
    in_txn(conn, || {
        let changed = conn.execute("DELETE FROM subscriptions WHERE name=?1", params![name])?;
        if changed == 0 {
            return Err(anyhow!("订阅 {name:?} 不存在"));
        }
        conn.execute("DELETE FROM node_sources WHERE sub_name=?1", params![name])?;
        let mut q = conn.prepare(
            "SELECT id FROM nodes n
             WHERE NOT EXISTS (SELECT 1 FROM node_sources s WHERE s.node_id = n.id)",
        )?;
        let rows = q.query_map([], |r| r.get::<_, String>(0))?;
        for id in rows {
            deleted_ids.push(id?);
        }
        drop(q);
        for id in &deleted_ids {
            conn.execute("DELETE FROM nodes WHERE id=?1", params![id])?;
        }
        // 共享节点若主展示来源是被删除订阅，切换为剩余最小来源名。
        conn.execute(
            "UPDATE nodes
             SET sub = (SELECT MIN(sub_name) FROM node_sources WHERE node_id = nodes.id)
             WHERE sub = ?1
               AND EXISTS (SELECT 1 FROM node_sources WHERE node_id = nodes.id)",
            params![name],
        )?;
        Ok(())
    })?;
    Ok(deleted_ids)
}

/// 在单事务内替换某订阅的节点来源集合，保留仍存活节点健康并删除失去所有来源的节点。
pub fn apply_subscription_nodes_conn(
    conn: &Connection,
    sub_name: &str,
    incoming: &[Node],
    updated_at: DateTime<Utc>,
) -> Result<usize> {
    let mut removed_orphans = 0usize;
    in_txn(conn, || {
        let exists: Option<String> = conn
            .query_row(
                "SELECT name FROM subscriptions WHERE name=?1",
                params![sub_name],
                |r| r.get(0),
            )
            .optional()?;
        if exists.is_none() {
            return Err(anyhow!("订阅 {sub_name:?} 已删除，拒绝写入刷新结果"));
        }

        conn.execute(
            "DELETE FROM node_sources WHERE sub_name=?1",
            params![sub_name],
        )?;
        let mut ins_src =
            conn.prepare("INSERT OR IGNORE INTO node_sources (node_id, sub_name) VALUES (?1, ?2)")?;
        let mut ins_node = conn.prepare(
            "INSERT INTO nodes (id, sub, proto, addr, port, cred, delay_ms, alive, exit_ip, cc, speed_kbps, last_test_at, probed)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
        )?;

        for n in incoming {
            let existing_id: Option<String> = conn
                .query_row("SELECT id FROM nodes WHERE id=?1", params![n.id], |r| {
                    r.get(0)
                })
                .optional()?;
            let owner_id = if let Some(id) = existing_id {
                id
            } else if !n.addr.is_empty() && n.port != 0 {
                let by_ep: Option<String> = conn
                    .query_row(
                        "SELECT id FROM nodes WHERE proto=?1 AND lower(addr)=lower(?2) AND port=?3",
                        params![n.r#type.as_str(), n.addr, n.port],
                        |r| r.get(0),
                    )
                    .optional()?;
                if let Some(id) = by_ep {
                    id
                } else {
                    ins_node.execute(params![
                        n.id,
                        sub_name,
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
                    n.id.clone()
                }
            } else {
                ins_node.execute(params![
                    n.id,
                    sub_name,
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
                n.id.clone()
            };
            ins_src.execute(params![owner_id, sub_name])?;
        }
        drop(ins_src);
        drop(ins_node);

        removed_orphans = conn.execute(
            "DELETE FROM nodes
             WHERE NOT EXISTS (SELECT 1 FROM node_sources s WHERE s.node_id = nodes.id)",
            [],
        )?;
        conn.execute(
            "UPDATE nodes
             SET sub = (SELECT MIN(sub_name) FROM node_sources WHERE node_id = nodes.id)
             WHERE sub = ?1
               AND NOT EXISTS (SELECT 1 FROM node_sources WHERE node_id = nodes.id AND sub_name = ?1)
               AND EXISTS (SELECT 1 FROM node_sources WHERE node_id = nodes.id)",
            params![sub_name],
        )?;
        conn.execute(
            "UPDATE subscriptions SET updated_at=?2 WHERE name=?1",
            params![sub_name, updated_at.to_rfc3339()],
        )?;
        Ok(())
    })?;
    Ok(removed_orphans)
}

pub fn invalidate_measurements_conn(conn: &Connection, scope: InvalidateScope) -> Result<usize> {
    let changed = match scope {
        InvalidateScope::MeasureAndIp => conn.execute(
            "UPDATE nodes SET alive=0, delay_ms=-1, speed_kbps=NULL, exit_ip=NULL, cc=NULL,
             probed=0, last_test_at=NULL",
            [],
        )?,
        InvalidateScope::IpOnly => conn.execute("UPDATE nodes SET exit_ip=NULL, cc=NULL", [])?,
    };
    Ok(changed)
}

pub fn upsert_nodes_conn(conn: &Connection, nodes: &[Node]) -> Result<()> {
    in_txn(conn, || {
        let mut upd = conn.prepare(
            "UPDATE nodes SET sub=?2, proto=?3, addr=?4, port=?5, cred=?6, delay_ms=?7, alive=?8,
             exit_ip=?9, cc=?10, speed_kbps=?11, last_test_at=?12, probed=?13 WHERE id=?1",
        )?;
        let mut ins = conn.prepare(
            "INSERT INTO nodes (id, sub, proto, addr, port, cred, delay_ms, alive, exit_ip, cc, speed_kbps, last_test_at, probed)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13) ON CONFLICT DO NOTHING",
        )?;
        let mut ins_src =
            conn.prepare("INSERT OR IGNORE INTO node_sources (node_id, sub_name) VALUES (?1, ?2)")?;
        for n in nodes {
            let last_test = dt_to_str(n.last_test_at.as_ref());
            let changed = upd.execute(params![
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
                last_test,
                i32::from(n.probed),
            ])?;
            if changed == 0 {
                ins.execute(params![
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
                    last_test,
                    i32::from(n.probed),
                ])?;
            }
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
        Ok(())
    })
}

pub fn mark_dead_conn(conn: &Connection, id: &str) -> Result<()> {
    conn.execute(
        "UPDATE nodes SET alive=0, delay_ms=-1, speed_kbps=NULL, exit_ip=NULL, cc=NULL, probed=0,
         last_test_at=?2 WHERE id=?1",
        params![id, dt_to_str(Some(&chrono::Utc::now()))],
    )?;
    Ok(())
}

pub fn upsert_proxy_conn(conn: &Connection, p: &ProxyRecord) -> Result<()> {
    let pol = &p.policy;
    conn.execute(
        "INSERT INTO proxies (
            proxy_id, name, port, enabled, node_id,
            subscriptions, countries, listen_addr, filter, strategy,
            watch_interval_secs, watch_timeout_secs, watch_fail_threshold, watch_cooldown_secs,
            verify_url, verify_timeout_secs, probe_concurrency, probe_batch_size,
            created_at, updated_at
         ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20)
         ON CONFLICT(proxy_id) DO UPDATE SET
            name=excluded.name, port=excluded.port, enabled=excluded.enabled, node_id=excluded.node_id,
            subscriptions=excluded.subscriptions, countries=excluded.countries,
            listen_addr=excluded.listen_addr, filter=excluded.filter,
            strategy=excluded.strategy, watch_interval_secs=excluded.watch_interval_secs,
            watch_timeout_secs=excluded.watch_timeout_secs, watch_fail_threshold=excluded.watch_fail_threshold,
            watch_cooldown_secs=excluded.watch_cooldown_secs, verify_url=excluded.verify_url,
            verify_timeout_secs=excluded.verify_timeout_secs, probe_concurrency=excluded.probe_concurrency,
            probe_batch_size=excluded.probe_batch_size, updated_at=excluded.updated_at",
        params![
            p.proxy_id,
            p.name,
            i64::from(p.port),
            i32::from(p.enabled),
            p.node_id,
            policy_json(&pol.subscriptions),
            policy_json(&pol.countries),
            pol.listen_addr,
            pol.filter,
            pol.strategy,
            pol.watch_interval_secs.map(to_i64),
            pol.watch_timeout_secs.map(to_i64),
            pol.watch_fail_threshold.map(to_i64),
            pol.watch_cooldown_secs.map(to_i64),
            pol.verify_url,
            pol.verify_timeout_secs.map(to_i64),
            pol.probe_concurrency.map(to_i64),
            pol.probe_batch_size.map(to_i64),
            p.created_at.to_rfc3339(),
            p.updated_at.to_rfc3339(),
        ],
    )?;
    Ok(())
}

pub fn delete_proxy_conn(conn: &Connection, proxy_id: &str) -> Result<()> {
    conn.execute("DELETE FROM proxies WHERE proxy_id=?1", params![proxy_id])?;
    Ok(())
}

pub fn set_proxy_enabled_conn(conn: &Connection, proxy_id: &str, enabled: bool) -> Result<()> {
    conn.execute(
        "UPDATE proxies SET enabled=?2, updated_at=?3 WHERE proxy_id=?1",
        params![
            proxy_id,
            i32::from(enabled),
            chrono::Utc::now().to_rfc3339()
        ],
    )?;
    Ok(())
}

pub fn set_proxy_node_conn(conn: &Connection, proxy_id: &str, node_id: Option<&str>) -> Result<()> {
    conn.execute(
        "UPDATE proxies SET node_id=?2, updated_at=?3 WHERE proxy_id=?1",
        params![proxy_id, node_id, chrono::Utc::now().to_rfc3339()],
    )?;
    Ok(())
}

pub fn set_running_conn(conn: &Connection, r: &RunningProxy) -> Result<()> {
    conn.execute(
        "INSERT INTO running (
            proxy_id, port, node_id, pid, process_start_time,
            config_path, config_digest, log_path, kind, started_at
         ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)
         ON CONFLICT(proxy_id) DO UPDATE SET
            port=excluded.port, node_id=excluded.node_id, pid=excluded.pid,
            process_start_time=excluded.process_start_time, config_path=excluded.config_path,
            config_digest=excluded.config_digest, log_path=excluded.log_path,
            kind=excluded.kind, started_at=excluded.started_at",
        params![
            r.proxy_id,
            i64::from(r.port),
            r.node_id,
            i64::from(r.pid),
            to_i64(r.process_start_time),
            r.config_path,
            r.config_digest,
            r.log_path,
            r.kind.to_string(),
            dt_to_str(r.started_at.as_ref()),
        ],
    )?;
    Ok(())
}

pub fn remove_running_conn(conn: &Connection, proxy_id: &str) -> Result<()> {
    conn.execute("DELETE FROM running WHERE proxy_id=?1", params![proxy_id])?;
    Ok(())
}

pub fn set_meta_conn(conn: &Connection, key: &str, value: Option<&str>) -> Result<()> {
    match value {
        Some(v) => conn.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            params![key, v],
        )?,
        None => conn.execute("DELETE FROM meta WHERE key=?1", params![key])?,
    };
    Ok(())
}

pub fn parse_policy_row(
    row: &rusqlite::Row<'_>,
    base: usize,
) -> rusqlite::Result<crate::model::ProxyPolicy> {
    let list = |idx: usize, col: &str| -> rusqlite::Result<Option<Vec<String>>> {
        let raw: Option<String> = row.get(idx)?;
        parse_list(raw, col)
    };
    let opt_u64 = |idx: usize, col: &str| -> rusqlite::Result<Option<u64>> {
        let raw: Option<i64> = row.get(idx)?;
        raw.map(|v| parse_u64(v, idx, col)).transpose()
    };
    let opt_usize = |idx: usize, col: &str| -> rusqlite::Result<Option<usize>> {
        let raw: Option<i64> = row.get(idx)?;
        raw.map(|v| parse_usize(v, idx, col)).transpose()
    };
    Ok(crate::model::ProxyPolicy {
        subscriptions: list(base, "subscriptions")?,
        countries: list(base + 1, "countries")?,
        listen_addr: row.get(base + 2)?,
        filter: row.get(base + 3)?,
        strategy: row.get(base + 4)?,
        watch_interval_secs: opt_u64(base + 5, "watch_interval_secs")?,
        watch_timeout_secs: opt_u64(base + 6, "watch_timeout_secs")?,
        watch_fail_threshold: opt_usize(base + 7, "watch_fail_threshold")?,
        watch_cooldown_secs: opt_u64(base + 8, "watch_cooldown_secs")?,
        verify_url: row.get(base + 9)?,
        verify_timeout_secs: opt_u64(base + 10, "verify_timeout_secs")?,
        probe_concurrency: opt_usize(base + 11, "probe_concurrency")?,
        probe_batch_size: opt_usize(base + 12, "probe_batch_size")?,
    })
}

pub fn parse_kind(raw: &str) -> ProxyKind {
    match raw {
        "ephemeral" => ProxyKind::Ephemeral,
        _ => ProxyKind::Persistent,
    }
}
