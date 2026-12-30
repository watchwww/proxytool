#!/usr/bin/env python3
"""F209 回归测试：verify-migration.py 在业务语义不一致时必须拒绝放行。"""

import importlib.util
import json
import os
import shutil
import sqlite3
import tempfile

SPEC = importlib.util.spec_from_file_location(
    "verify_migration",
    os.path.join(os.path.dirname(__file__), "..", "deploy", "scripts", "verify-migration.py"),
)
MOD = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(MOD)


def make_fixture(tmpdir: str):
    old_db = os.path.join(tmpdir, "old.db")
    new_db = os.path.join(tmpdir, "new.db")
    cfg = os.path.join(tmpdir, "config.toml")
    subs = os.path.join(tmpdir, "subs.json")

    with open(cfg, "w", encoding="utf-8") as fh:
        fh.write(
            'listen_addr = "127.0.0.1"\n'
            'probe_timeout = 9\n'
            'countries = ["jp", "US"]\n'
        )
    with open(subs, "w", encoding="utf-8") as fh:
        json.dump(
            [{"name": "s1", "url": "git+ssh://git@github.com/u/r.git#main:sub.txt"}],
            fh,
        )

    oc = sqlite3.connect(old_db)
    oc.executescript(
        """
        PRAGMA user_version = 4;
        CREATE TABLE nodes (
            id TEXT PRIMARY KEY, sub TEXT, proto TEXT, addr TEXT, port INTEGER,
            cred TEXT, delay_ms INTEGER, alive INTEGER, exit_ip TEXT, cc TEXT,
            speed_kbps REAL, last_test_at TEXT, probed INTEGER
        );
        INSERT INTO nodes VALUES ('n1','s1','vless','1.1.1.1',443,'vless://u@1.1.1.1:443',100,1,'9.9.9.9','JP',20.0,'2026-01-01T00:00:00Z',1);
        """
    )
    oc.commit()
    oc.close()

    nc = sqlite3.connect(new_db)
    nc.executescript(
        """
        PRAGMA user_version = 5;
        CREATE TABLE settings (
            id INTEGER PRIMARY KEY, auto_recover INTEGER, recover_retry_secs INTEGER,
            recover_max_retry_secs INTEGER, auto_update INTEGER, update_interval_hours INTEGER,
            update_on_exhausted INTEGER, update_cooldown_secs INTEGER, test_concurrency INTEGER,
            page_size INTEGER, ip_api_url TEXT, listen_addr TEXT, watch_interval_secs INTEGER,
            watch_timeout_secs INTEGER, watch_fail_threshold INTEGER, watch_cooldown_secs INTEGER,
            replace_speed_ratio REAL, probe_batch_size INTEGER, probe_max_batches INTEGER,
            probe_concurrency INTEGER, probe_timeout INTEGER, verify_timeout_secs INTEGER,
            probe_url TEXT, include_enabled INTEGER, include TEXT, countries TEXT
        );
        CREATE TABLE subscriptions (name TEXT PRIMARY KEY, url TEXT NOT NULL, updated_at TEXT, created_at TEXT NOT NULL);
        CREATE TABLE nodes (
            id TEXT PRIMARY KEY, sub TEXT, proto TEXT, addr TEXT, port INTEGER,
            cred TEXT, delay_ms INTEGER, alive INTEGER, exit_ip TEXT, cc TEXT,
            speed_kbps REAL, last_test_at TEXT, probed INTEGER
        );
        CREATE TABLE node_sources (node_id TEXT NOT NULL, sub_name TEXT NOT NULL, PRIMARY KEY (node_id, sub_name));
        INSERT INTO nodes VALUES ('n1','s1','vless','1.1.1.1',443,'vless://u@1.1.1.1:443',100,1,'9.9.9.9','JP',20.0,'2026-01-01T00:00:00Z',1);
        INSERT INTO node_sources VALUES ('n1','s1');
        INSERT INTO subscriptions VALUES ('s1','git+ssh://git@github.com/u/r.git#main:sub.txt',NULL,'2026-01-01T00:00:00Z');
        """
    )
    vals = [1] + [
        (
            1
            if k in MOD.BOOL_FIELDS and v
            else 0
            if k in MOD.BOOL_FIELDS
            else json.dumps(v)
            if k in MOD.LIST_FIELDS
            else v
        )
        for k, v in (
            (f, MOD.expected_settings(cfg)[f]) for f in MOD.ORDERED_FIELDS
        )
    ]
    placeholders = ",".join("?" for _ in vals)
    nc.execute(f"INSERT INTO settings VALUES ({placeholders})", vals)
    nc.commit()
    nc.close()
    return old_db, new_db, cfg, subs


def expect_fail(fn, label: str) -> None:
    try:
        fn()
    except SystemExit:
        return
    raise AssertionError(f"{label} 应拒绝放行但通过了")


def main() -> None:
    tmpdir = tempfile.mkdtemp(prefix="proxytool-f209-")
    try:
        old_db, new_db, cfg, subs = make_fixture(tmpdir)
        MOD.verify(old_db, new_db, cfg, subs)

        # 篡改 settings.listen_addr
        bad_listen = os.path.join(tmpdir, "bad_listen.db")
        shutil.copyfile(new_db, bad_listen)
        c = sqlite3.connect(bad_listen)
        c.execute("UPDATE settings SET listen_addr = '0.0.0.0'")
        c.commit()
        c.close()
        expect_fail(lambda: MOD.verify(old_db, bad_listen, cfg, subs), "settings.listen_addr 篡改")

        # 篡改 subscriptions URL（ref/path）
        bad_sub = os.path.join(tmpdir, "bad_sub.db")
        shutil.copyfile(new_db, bad_sub)
        c = sqlite3.connect(bad_sub)
        c.execute("UPDATE subscriptions SET url = 'git+ssh://git@github.com/u/r.git#dev:sub.txt'")
        c.commit()
        c.close()
        expect_fail(lambda: MOD.verify(old_db, bad_sub, cfg, subs), "subscriptions URL 篡改")

        # 缺失 node_sources 回填
        bad_src = os.path.join(tmpdir, "bad_src.db")
        shutil.copyfile(new_db, bad_src)
        c = sqlite3.connect(bad_src)
        c.execute("DELETE FROM node_sources")
        c.commit()
        c.close()
        expect_fail(lambda: MOD.verify(old_db, bad_src, cfg, subs), "node_sources 缺失")

        # schema 版本不符
        bad_ver = os.path.join(tmpdir, "bad_ver.db")
        shutil.copyfile(new_db, bad_ver)
        c = sqlite3.connect(bad_ver)
        c.execute("PRAGMA user_version = 4")
        c.commit()
        c.close()
        expect_fail(lambda: MOD.verify(old_db, bad_ver, cfg, subs), "user_version 不符")

        # --apply-settings 覆盖默认 settings 但不改动旧 nodes 测量历史
        apply_db = os.path.join(tmpdir, "apply.db")
        shutil.copyfile(new_db, apply_db)
        c = sqlite3.connect(apply_db)
        c.execute("UPDATE settings SET probe_timeout = 12, probe_url = 'https://default.example/'")
        c.commit()
        c.close()
        MOD.apply_legacy_settings(apply_db, cfg)
        MOD.verify(old_db, apply_db, cfg, subs)

        print("F209 迁移语义校验反例测试全部通过")
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    main()
