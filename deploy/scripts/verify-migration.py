#!/usr/bin/env python3
"""校验一次性迁移后的 SQLite v5 数据库与旧部署业务语义完全一致。"""

import hashlib
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import tomllib

DEFAULT_SETTINGS = {
    "auto_recover": True,
    "recover_retry_secs": 10,
    "recover_max_retry_secs": 300,
    "auto_update": True,
    "update_interval_hours": 6,
    "update_on_exhausted": True,
    "update_cooldown_secs": 300,
    "test_concurrency": 32,
    "page_size": 1000,
    "ip_api_url": "https://api.ip.sb/geoip",
    "listen_addr": "127.0.0.1",
    "watch_interval_secs": 30,
    "watch_timeout_secs": 10,
    "watch_fail_threshold": 2,
    "watch_cooldown_secs": 60,
    "replace_speed_ratio": 1.10,
    "probe_batch_size": 40,
    "probe_max_batches": 100,
    "probe_concurrency": 30,
    "probe_timeout": 12,
    "verify_timeout_secs": 12,
    "probe_url": "https://example.com/",
    "include_enabled": False,
    "include": [],
    "countries": [],
}

BOOL_FIELDS = {"auto_recover", "auto_update", "update_on_exhausted", "include_enabled"}
LIST_FIELDS = {"include", "countries"}
STR_FIELDS = {"ip_api_url", "listen_addr", "probe_url"}
FLOAT_FIELDS = {"replace_speed_ratio"}
ORDERED_FIELDS = list(DEFAULT_SETTINGS.keys())
NODE_COLS = [
    "id",
    "sub",
    "proto",
    "addr",
    "port",
    "cred",
    "delay_ms",
    "alive",
    "exit_ip",
    "cc",
    "speed_kbps",
    "last_test_at",
    "probed",
]


def open_sqlite_snapshot(src: str, tmpdir: str, tag: str) -> sqlite3.Connection:
    work = os.path.join(tmpdir, f"{tag}.db")
    shutil.copyfile(src, work)
    for suffix in ("-wal", "-journal"):
        side = src + suffix
        if os.path.exists(side):
            shutil.copyfile(side, work + suffix)
    return sqlite3.connect(work)


def expected_settings(config_toml_path: str) -> dict:
    with open(config_toml_path, "rb") as fh:
        raw = tomllib.load(fh)
    out = dict(DEFAULT_SETTINGS)
    for key in ORDERED_FIELDS:
        if key not in raw:
            continue
        val = raw[key]
        if key == "countries":
            out[key] = [str(x).strip().upper() for x in val if str(x).strip()]
        elif key == "include":
            out[key] = [str(x).strip() for x in val]
        elif key in STR_FIELDS:
            out[key] = str(val).strip()
        elif key in BOOL_FIELDS:
            out[key] = bool(val)
        elif key in FLOAT_FIELDS:
            out[key] = float(val)
        else:
            out[key] = int(val)
    return out


def expected_subscriptions(subs_json_path: str) -> list[tuple[str, str]]:
    with open(subs_json_path, encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, list):
        raise SystemExit("subs.json 必须是数组")
    pairs = []
    for item in data:
        if not isinstance(item, dict) or not item.get("name") or not item.get("url"):
            raise SystemExit(f"subs.json 含非法条目：{item!r}")
        pairs.append((str(item["name"]).strip(), str(item["url"]).strip()))
    pairs.sort()
    return pairs


def nodes_digest(conn: sqlite3.Connection) -> tuple[int, str]:
    cols = [r[1] for r in conn.execute("PRAGMA table_info(nodes)")]
    sel = [c for c in NODE_COLS if c in cols]
    if "id" not in sel:
        raise SystemExit("nodes 表缺少 id 列")
    h = hashlib.sha256()
    count = 0
    for row in conn.execute(f"SELECT {','.join(sel)} FROM nodes ORDER BY id"):
        h.update(json.dumps(list(row), ensure_ascii=False, separators=(",", ":")).encode() + b"\n")
        count += 1
    return count, h.hexdigest()


def verify(old_db: str, new_db: str, config_toml: str, subs_json: str) -> None:
    tmpdir = tempfile.mkdtemp(prefix="proxytool-verify-mig-")
    try:
        old_conn = open_sqlite_snapshot(old_db, tmpdir, "old")
        new_conn = open_sqlite_snapshot(new_db, tmpdir, "new")
        try:
            chk = new_conn.execute("PRAGMA integrity_check").fetchone()
            if not chk or chk[0] != "ok":
                raise SystemExit(f"新 DB integrity_check 失败：{chk}")
            version = new_conn.execute("PRAGMA user_version").fetchone()[0]
            if version != 5:
                raise SystemExit(f"新 DB user_version={version}，预期 5")

            old_n, old_d = nodes_digest(old_conn)
            new_n, new_d = nodes_digest(new_conn)
            if (old_n, old_d) != (new_n, new_d):
                raise SystemExit(f"nodes 数量或逻辑摘要不一致：旧=({old_n}, {old_d}) 新=({new_n}, {new_d})")

            # 校验 node_sources 回填完整性（旧库所有 sub != '' 的节点必须存在对应来源）
            old_cols = {r[1] for r in old_conn.execute("PRAGMA table_info(nodes)")}
            if "sub" in old_cols:
                want_sources = {
                    (r[0], r[1])
                    for r in old_conn.execute("SELECT id, sub FROM nodes WHERE sub != ''")
                }
                got_sources = set(
                    new_conn.execute("SELECT node_id, sub_name FROM node_sources").fetchall()
                )
                missing_sources = want_sources - got_sources
                if missing_sources:
                    raise SystemExit(f"node_sources 回填缺失 {len(missing_sources)} 条来源关系")

            # 逐字段校验 settings 有效值
            rows = new_conn.execute(
                f"SELECT {','.join(ORDERED_FIELDS)} FROM settings WHERE id = 1"
            ).fetchall()
            if len(rows) != 1:
                raise SystemExit(f"settings 行数异常：{len(rows)}（预期 1）")
            row = rows[0]
            want_s = expected_settings(config_toml)
            for idx, field in enumerate(ORDERED_FIELDS):
                got_val = row[idx]
                if field in BOOL_FIELDS:
                    got_val = bool(got_val)
                elif field in LIST_FIELDS:
                    got_val = json.loads(got_val)
                elif field in FLOAT_FIELDS:
                    got_val = float(got_val)
                elif field in STR_FIELDS:
                    got_val = str(got_val)
                else:
                    got_val = int(got_val)
                exp_val = want_s[field]
                if field in FLOAT_FIELDS:
                    if abs(got_val - exp_val) > 1e-9:
                        raise SystemExit(f"settings.{field} 不一致：新={got_val!r} 预期={exp_val!r}")
                elif got_val != exp_val:
                    raise SystemExit(f"settings.{field} 不一致：新={got_val!r} 预期={exp_val!r}")

            # 逐项校验 subscriptions (name, url)
            want_subs = expected_subscriptions(subs_json)
            got_subs = sorted(
                (str(name), str(url))
                for name, url in new_conn.execute("SELECT name, url FROM subscriptions").fetchall()
            )
            if got_subs != want_subs:
                raise SystemExit(f"subscriptions 内容不一致：新={got_subs!r} 预期={want_subs!r}")
        finally:
            old_conn.close()
            new_conn.close()
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def apply_legacy_settings(db_path: str, config_toml: str) -> None:
    """在 Server 停机且 v5 schema 已由 Rust 初始化后，写入旧 config.toml 的有效 settings，
    避免经运行期 settings.set RPC 触发误失效并清空旧节点测量历史。"""
    want = expected_settings(config_toml)
    conn = sqlite3.connect(db_path)
    try:
        version = conn.execute("PRAGMA user_version").fetchone()[0]
        if version != 5:
            raise SystemExit(f"DB user_version={version}，预期 5")
        assignments = ", ".join(f"{f}=?" for f in ORDERED_FIELDS)
        vals = [
            (
                1
                if f in BOOL_FIELDS and want[f]
                else 0
                if f in BOOL_FIELDS
                else json.dumps(want[f], ensure_ascii=False)
                if f in LIST_FIELDS
                else want[f]
            )
            for f in ORDERED_FIELDS
        ]
        with conn:
            cur = conn.execute(f"UPDATE settings SET {assignments} WHERE id = 1", vals)
            if cur.rowcount != 1:
                raise SystemExit(f"更新 settings 影响行数异常：{cur.rowcount}（预期 1）")
        row = conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        if not row or row[0] != 0 or row[1] != row[2]:
            raise SystemExit(f"SQLite wal_checkpoint(TRUNCATE) 未完成：{row}")
    finally:
        conn.close()


def main() -> None:
    if len(sys.argv) == 4 and sys.argv[1] == "--apply-settings":
        apply_legacy_settings(sys.argv[2], sys.argv[3])
        print("已写入旧 config.toml 对应 settings（保留旧节点测量历史）")
        return
    if len(sys.argv) != 5:
        raise SystemExit(
            f"用法：{sys.argv[0]} <old.db> <new.db> <config.toml> <subs.json>\n"
            f"      {sys.argv[0]} --apply-settings <new.db> <config.toml>"
        )
    verify(sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4])
    print("迁移语义校验通过：integrity_check/user_version/nodes/node_sources/settings/subscriptions 均一致")


if __name__ == "__main__":
    main()
