#!/usr/bin/env python3
"""verify-f4-root.sh 假阳性反例与结果语义回归测试。

验证三处历史假阳性路径：
1. F407 崩溃恢复：旧断言在 `run` 失败无临时 Proxy、或持久 `default` 未运行时会误判 PASS；
   同时在持久进程 starttime 变化、临时进程仍存活或未就绪时必须拒绝。
2. F403/F404 回滚核对：仅看 `rolled_back` 和目标目录不存在会在旧服务未恢复、配置被改、
   数据库逻辑摘要变化或存在残留资源时误判 PASS；新断言必须拒绝。
3. F408 订阅与凭据：仅看 CLI 打印或串库不能通过；`NOT_TESTED` 不得被合并为 `PASS`。
"""

import json
import os
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(REPO_ROOT, "scripts", "verify-f4-root.sh")


def call_fn(fn: str, *args: str) -> subprocess.CompletedProcess:
    cmd = ["bash", "-c", 'source "$1"; shift; "$0" "$@"', fn, SCRIPT, *args]
    return subprocess.run(cmd, text=True, capture_output=True)


def expect_ok(proc: subprocess.CompletedProcess, label: str) -> str:
    if proc.returncode != 0:
        raise AssertionError(f"{label} 预期成功，实际 rc={proc.returncode} stderr={proc.stderr!r}")
    return proc.stdout


def expect_fail(proc: subprocess.CompletedProcess, label: str, must_contain: str = "") -> None:
    if proc.returncode == 0:
        raise AssertionError(f"{label} 预期拒绝（假阳性反例），却误通过：stdout={proc.stdout!r}")
    if must_contain and must_contain not in (proc.stderr + proc.stdout):
        raise AssertionError(
            f"{label} 失败原因不符合预期（需要 {must_contain!r}）：stderr={proc.stderr!r} stdout={proc.stdout!r}"
        )


def old_f407_assertion(before_persist: int, after_rows: list[dict]) -> bool:
    """逐字复现 dead85c 版本 verify-f4-root.sh 的 F407 断言，证明其会误通过。"""
    if any(x["kind"] == "ephemeral" for x in after_rows):
        return False
    if before_persist > 0:
        hit = [
            x
            for x in after_rows
            if x["name"] == "default"
            and x.get("running")
            and int(x["running"]["pid"]) == before_persist
        ]
        if not hit:
            return False
    return True


def write_fake_stat(proc_root: str, pid: int, starttime: int, comm: str = "sing-box (v1)") -> None:
    d = os.path.join(proc_root, str(pid))
    os.makedirs(d, exist_ok=True)
    # 模拟 /proc/<pid>/stat：含空格与括号的 comm，确保 rfind(')') 正确解析第 22 列 starttime。
    fields_after_comm = ["S"] + ["0"] * 18 + [str(starttime)] + ["0"] * 10
    with open(os.path.join(d, "stat"), "w", encoding="utf-8") as fh:
        fh.write(f"{pid} ({comm}) " + " ".join(fields_after_comm) + "\n")


def proxy_row(
    *,
    name: str,
    kind: str,
    port: int,
    pid: int,
    start_time: int,
    enabled: bool = True,
    observed: str = "confirmed",
    proxy_ready: bool = True,
) -> dict:
    return {
        "proxy_id": f"id-{name}",
        "name": name,
        "port": port,
        "kind": kind,
        "enabled": enabled,
        "effective_policy": {"listen_addr": "127.0.0.1"},
        "observed": observed,
        "proxy_ready": proxy_ready,
        "running": {
            "pid": pid,
            "process_start_time": start_time,
            "port": port,
            "kind": kind,
        },
    }


def make_test_db(path: str, *, node_id: str, sub: str, addr: str, port: int, delay_ms: int = 100) -> None:
    conn = sqlite3.connect(path)
    conn.executescript(
        """
        PRAGMA user_version = 5;
        CREATE TABLE nodes (
            id TEXT PRIMARY KEY, sub TEXT, proto TEXT, addr TEXT, port INTEGER,
            cred TEXT, delay_ms INTEGER, alive INTEGER, exit_ip TEXT, cc TEXT,
            speed_kbps REAL, last_test_at TEXT, probed INTEGER
        );
        CREATE TABLE node_sources (
            node_id TEXT NOT NULL, sub_name TEXT NOT NULL, PRIMARY KEY (node_id, sub_name)
        );
        """
    )
    conn.execute(
        "INSERT INTO nodes VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (node_id, sub, "vless", addr, port, f"vless://u@{addr}:{port}", delay_ms, 1, None, None, None, None, 1),
    )
    conn.execute("INSERT INTO node_sources VALUES (?,?)", (node_id, sub))
    conn.commit()
    conn.close()


def test_f407_counterexamples(tmpdir: str) -> None:
    proc_root = os.path.join(tmpdir, "proc")
    write_fake_stat(proc_root, 1001, 50001)
    write_fake_stat(proc_root, 2002, 60002)

    # 反例 1：崩溃前没有持久 default（before_persist=0）且临时未启动，旧断言会误通过。
    empty_rows: list[dict] = []
    assert old_f407_assertion(0, empty_rows) is True, "旧 F407 断言本应对空列表误通过"
    expect_fail(
        call_fn("f4_assert_crash_pre", json.dumps(empty_rows), "25000", proc_root, "1"),
        "F407 崩溃前缺少 default 与 ephemeral",
        "持久 Proxy 'default' 数量异常",
    )

    # 反例 2：崩溃前仅有 default，缺少临时 Proxy（如 `run || true` 吞掉失败）。
    only_persist = [proxy_row(name="default", kind="persistent", port=10808, pid=1001, start_time=50001)]
    assert old_f407_assertion(1001, only_persist) is True, "旧 F407 断言本应对缺失 ephemeral 误通过"
    expect_fail(
        call_fn("f4_assert_crash_pre", json.dumps(only_persist), "25000", proc_root, "1"),
        "F407 崩溃前缺少 ephemeral",
        "临时 Proxy（port=25000）数量异常",
    )

    # 正例：崩溃前持久与临时均真实就绪（OS starttime 匹配）。
    pre_rows = [
        proxy_row(name="default", kind="persistent", port=10808, pid=1001, start_time=50001),
        proxy_row(name="ephemeral-25000", kind="ephemeral", port=25000, pid=2002, start_time=60002),
    ]
    pre_json = expect_ok(
        call_fn("f4_assert_crash_pre", json.dumps(pre_rows), "25000", proc_root, "1"),
        "F407 合法崩溃前状态",
    )

    # 反例 3：崩溃前 ephemeral proxy_ready=False 必须拒绝。
    not_ready_pre = [
        proxy_row(name="default", kind="persistent", port=10808, pid=1001, start_time=50001),
        proxy_row(
            name="ephemeral-25000",
            kind="ephemeral",
            port=25000,
            pid=2002,
            start_time=60002,
            proxy_ready=False,
        ),
    ]
    expect_fail(
        call_fn("f4_assert_crash_pre", json.dumps(not_ready_pre), "25000", proc_root, "1"),
        "F407 崩溃前临时 Proxy 未就绪",
        "proxy_ready=False",
    )

    # 反例 4：崩溃后 RPC 仍报原 PID，但临时进程仍存活（旧断言只看 RPC 列表，会误通过）。
    assert old_f407_assertion(1001, only_persist) is True
    expect_fail(
        call_fn("f4_assert_crash_post", pre_json, json.dumps(only_persist), proc_root, "1"),
        "F407 崩溃后原临时 OS 进程仍存活",
        "原临时 Proxy 进程仍存活",
    )

    # 移除临时 OS 进程后，反例 5：持久 PID 相同但 process_start_time 变了（PID 复用/重启）。
    os.remove(os.path.join(proc_root, "2002", "stat"))
    reused_persist = [proxy_row(name="default", kind="persistent", port=10808, pid=1001, start_time=59999)]
    assert old_f407_assertion(1001, reused_persist) is True, "旧 F407 断言未核对 process_start_time，会误通过"
    expect_fail(
        call_fn("f4_assert_crash_post", pre_json, json.dumps(reused_persist), proc_root, "1"),
        "F407 崩溃后持久 starttime 变化",
        "process_start_time 变化",
    )

    # 反例 6：崩溃后持久未就绪（proxy_ready=False）——旧断言会误通过。
    unready_persist = [
        proxy_row(
            name="default", kind="persistent", port=10808, pid=1001, start_time=50001, proxy_ready=False
        )
    ]
    assert old_f407_assertion(1001, unready_persist) is True
    expect_fail(
        call_fn("f4_assert_crash_post", pre_json, json.dumps(unready_persist), proc_root, "1"),
        "F407 崩溃后持久 Proxy 未就绪",
        "proxy_ready=False",
    )

    # 崩溃后合法正例：临时进程被清理（或 PID 被不同 starttime 的新进程复用），持久原 PID/starttime/就绪。
    write_fake_stat(proc_root, 2002, 77777, comm="unrelated")
    expect_ok(
        call_fn("f4_assert_crash_post", pre_json, json.dumps(only_persist), proc_root, "1"),
        "F407 合法崩溃后状态（含临时 PID 被新进程复用）",
    )

    # 真实 SOCKS5 握手验证：端口未监听时必须拒绝；真实无认证 SOCKS5 握手时通过。
    def start_fake_socks(reply: bytes):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        port = srv.getsockname()[1]
        stop = threading.Event()

        def serve():
            srv.settimeout(0.2)
            while not stop.is_set():
                try:
                    conn, _ = srv.accept()
                except OSError:
                    continue
                with conn:
                    conn.recv(3)
                    conn.sendall(reply)

        t = threading.Thread(target=serve, daemon=True)
        t.start()
        return port, stop, t, srv

    closed_sock = socket.socket()
    closed_sock.bind(("127.0.0.1", 0))
    closed_port = closed_sock.getsockname()[1]
    closed_sock.close()
    bad_sock_pre = json.dumps(
        {
            "persist": {"pid": 1001, "start_time": 50001, "port": closed_port, "listen_addr": "127.0.0.1"},
            "ephem": {"pid": 2002, "start_time": 60002, "port": 25000, "listen_addr": "127.0.0.1"},
        }
    )
    bad_sock_after = [proxy_row(name="default", kind="persistent", port=closed_port, pid=1001, start_time=50001)]
    expect_fail(
        call_fn("f4_assert_crash_post", bad_sock_pre, json.dumps(bad_sock_after), proc_root, "0"),
        "F407 持久端口实际未监听（SOCKS5 握手失败）",
        "SOCKS5 握手",
    )

    ok_port, stop_ev, thr, srv = start_fake_socks(b"\x05\x00")
    try:
        ok_sock_pre = json.dumps(
            {
                "persist": {"pid": 1001, "start_time": 50001, "port": ok_port, "listen_addr": "127.0.0.1"},
                "ephem": {"pid": 2002, "start_time": 60002, "port": 25000, "listen_addr": "127.0.0.1"},
            }
        )
        ok_sock_after = [proxy_row(name="default", kind="persistent", port=ok_port, pid=1001, start_time=50001)]
        expect_ok(
            call_fn("f4_assert_crash_post", ok_sock_pre, json.dumps(ok_sock_after), proc_root, "0"),
            "F407 真实 SOCKS5 握手成功",
        )
    finally:
        stop_ev.set()
        thr.join(timeout=2)
        srv.close()

    # 检查 verify-f4-root.sh 源码不再含有吞掉临时 Proxy 失败的 `|| true`
    with open(SCRIPT, encoding="utf-8") as fh:
        src = fh.read()
    assert 'run --port "$eph_port" || true' not in src, "F407 不得再使用 || true 吞掉 run 失败"
    assert 'run --port "$EPH_PORT" || true' not in src, "F407 不得再使用 || true 吞掉 run 失败"


def test_f403_f404_counterexamples(tmpdir: str) -> None:
    # F403 故障注入日志反例：无预期关键字（例如 preflight 失败）必须拒绝。
    bad_log = os.path.join(tmpdir, "bad-f403.log")
    with open(bad_log, "w", encoding="utf-8") as fh:
        fh.write("错误：未找到旧系统级单元\n")
    expect_fail(call_fn("f4_assert_f403_fault_log", bad_log), "F403 非预期失败日志", "缺少关键片段")

    good_log = os.path.join(tmpdir, "good-f403.log")
    with open(good_log, "w", encoding="utf-8") as fh:
        fh.write(
            '错误：git 订阅主机 "evil.example" 不在允许列表 ["github.com"] 中\n'
            "错误：main 导入订阅 f403-evil 失败（若为非 github.com 的 git+ssh 主机，请先在 unit 中配置 PROXYTOOL_ALLOWED_GIT_HOSTS）\n"
        )
    expect_ok(call_fn("f4_assert_f403_fault_log", good_log), "F403 预期故障注入日志")

    # 快照一致性与回滚核对反例。
    db1 = os.path.join(tmpdir, "db1.db")
    db2 = os.path.join(tmpdir, "db2.db")
    make_test_db(db1, node_id="n1", sub="s1", addr="198.51.100.1", port=443)
    make_test_db(db2, node_id="n1", sub="s1", addr="198.51.100.1", port=443)
    snap1 = json.loads(expect_ok(call_fn("f4_sqlite_snapshot_json", db1), "SQLite 快照 db1"))
    # 执行无语义影响的 VACUUM 改变文件字节，验证逻辑快照仍一致（不依赖文件字节）。
    c = sqlite3.connect(db2)
    c.execute("VACUUM")
    c.close()
    snap2 = json.loads(expect_ok(call_fn("f4_sqlite_snapshot_json", db2), "SQLite 快照 db2"))
    assert snap1 == snap2, "逻辑一致的 DB 经过 VACUUM 后摘要必须仍一致"

    before = {
        "system_units": {
            "proxytool-server.service": {
                "LoadState": "loaded",
                "UnitFileState": "enabled",
                "ActiveState": "active",
                "unit_file": {"exists": True, "kind": "file", "sha256": "aaa"},
            }
        },
        "user_units": {
            "proxytool-server.service": {
                "LoadState": "loaded",
                "UnitFileState": "enabled",
                "ActiveState": "active",
                "unit_file": {"exists": True, "kind": "file", "sha256": "bbb"},
            }
        },
        "configs": {
            "/var/lib/proxytool/config/subs.json": {"exists": True, "kind": "file", "sha256": "ccc"}
        },
        "dbs": {"system": snap1, "user": snap1},
        "new_paths_exist": {"/var/lib/proxytool/main": False, "/run/proxytool/main": False},
        "new_users_exist": {"proxytool-main": False},
        "new_groups_exist": {"proxytool-main": False},
        "new_units_active": {"proxytool-server@main.service": "inactive"},
    }
    before_path = os.path.join(tmpdir, "before.json")
    with open(before_path, "w", encoding="utf-8") as fh:
        json.dump(before, fh)

    # 正例：快照完全一致。
    after_ok = os.path.join(tmpdir, "after_ok.json")
    with open(after_ok, "w", encoding="utf-8") as fh:
        json.dump(before, fh)
    expect_ok(call_fn("f4_verify_legacy_restored", before_path, after_ok), "回滚后完全一致")

    # 反例 1：旧服务回滚后未恢复 active（旧脚本仅看目标目录不存在，会误通过）。
    bad_unit = json.loads(json.dumps(before))
    bad_unit["system_units"]["proxytool-server.service"]["ActiveState"] = "inactive"
    bad_unit_path = os.path.join(tmpdir, "bad_unit.json")
    with open(bad_unit_path, "w", encoding="utf-8") as fh:
        json.dump(bad_unit, fh)
    expect_fail(
        call_fn("f4_verify_legacy_restored", before_path, bad_unit_path),
        "回滚后旧服务未恢复 active",
        "system_units.proxytool-server.service",
    )

    # 反例 2：DB 逻辑摘要漂移（节点延迟/数据变更）必须拒绝。
    db_drift = os.path.join(tmpdir, "db_drift.db")
    make_test_db(db_drift, node_id="n1", sub="s1", addr="198.51.100.1", port=443, delay_ms=999)
    snap_drift = json.loads(expect_ok(call_fn("f4_sqlite_snapshot_json", db_drift), "SQLite 快照 db_drift"))
    bad_db = json.loads(json.dumps(before))
    bad_db["dbs"]["system"] = snap_drift
    bad_db_path = os.path.join(tmpdir, "bad_db.json")
    with open(bad_db_path, "w", encoding="utf-8") as fh:
        json.dump(bad_db, fh)
    expect_fail(
        call_fn("f4_verify_legacy_restored", before_path, bad_db_path),
        "回滚后 DB 逻辑摘要不一致",
        "数据库 system 逻辑快照不一致",
    )

    # 反例 3：新部署用户/运行目录残留或新单元仍 active。
    bad_leftover = json.loads(json.dumps(before))
    bad_leftover["new_users_exist"]["proxytool-main"] = True
    bad_leftover["new_units_active"]["proxytool-server@main.service"] = "active"
    bad_leftover_path = os.path.join(tmpdir, "bad_leftover.json")
    with open(bad_leftover_path, "w", encoding="utf-8") as fh:
        json.dump(bad_leftover, fh)
    expect_fail(
        call_fn("f4_verify_legacy_restored", before_path, bad_leftover_path),
        "回滚后有用户与单元残留",
        "残留迁移资源 new_users_exist.proxytool-main",
    )


def test_f408_and_summary_semantics(tmpdir: str) -> None:
    main_db = os.path.join(tmpdir, "main.db")
    make_test_db(main_db, node_id="m1", sub="f408-local-main", addr="198.51.100.1", port=443)
    good_list = json.dumps([{"addr": "198.51.100.1", "port": 443, "sub": "f408-local-main", "sources": ["f408-local-main"]}])
    expect_ok(
        call_fn("f4_assert_sub_node_in_db", main_db, "f408-local-main", "198.51.100.1", "443", "198.51.100.2", good_list),
        "F408 节点正确写入各自数据库",
    )

    # 反例 1：RPC list 声称有节点，但数据库里缺失 node_sources 记录（仅看 CLI 输出会误通过）。
    empty_db = os.path.join(tmpdir, "empty.db")
    make_test_db(empty_db, node_id="other", sub="other", addr="203.0.113.9", port=443)
    expect_fail(
        call_fn("f4_assert_sub_node_in_db", empty_db, "f408-local-main", "198.51.100.1", "443", "198.51.100.2", good_list),
        "F408 RPC 有节点但 DB 未写入",
        "未找到订阅 'f408-local-main' 写入的节点",
    )

    # 反例 2：数据库串入另一部署的测试节点必须拒绝。
    c = sqlite3.connect(main_db)
    c.execute(
        "INSERT INTO nodes VALUES ('x','f408-local-backup','vless','198.51.100.2',443,'vless://u@198.51.100.2:443',100,1,NULL,NULL,NULL,NULL,1)"
    )
    c.commit()
    c.close()
    expect_fail(
        call_fn("f4_assert_sub_node_in_db", main_db, "f408-local-main", "198.51.100.1", "443", "198.51.100.2", good_list),
        "F408 数据库串入另一部署节点",
        "串入了另一部署的测试节点",
    )

    # 结果语义：NOT_TESTED 独立计数，不得计入 PASS；非法状态必须拒绝；空结果必须拒绝。
    fake_sbin = os.path.join(tmpdir, "server")
    fake_cbin = os.path.join(tmpdir, "cli")
    for p, content in ((fake_sbin, b"s"), (fake_cbin, b"c")):
        with open(p, "wb") as fh:
            fh.write(content)
    tsv = os.path.join(tmpdir, "results.tsv")
    out_json = os.path.join(tmpdir, "summary.json")
    with open(tsv, "w", encoding="utf-8") as fh:
        fh.write("F408-http\tPASS\tok\nF408-git-ssh\tNOT_TESTED\toffline\n")
    expect_ok(call_fn("write_summary", tsv, out_json, fake_sbin, fake_cbin), "summary PASS+NOT_TESTED")
    summary = json.load(open(out_json, encoding="utf-8"))
    assert (summary["passed"], summary["failed"], summary["not_tested"]) == (1, 0, 1), summary

    with open(tsv, "w", encoding="utf-8") as fh:
        fh.write("F407\tFAIL\tbad\nF408-git-ssh\tNOT_TESTED\toffline\n")
    expect_fail(call_fn("write_summary", tsv, out_json, fake_sbin, fake_cbin), "summary 含 FAIL 返回非零")

    with open(tsv, "w", encoding="utf-8") as fh:
        fh.write("F408\tSKIP\tbad-status\n")
    expect_fail(call_fn("write_summary", tsv, out_json, fake_sbin, fake_cbin), "summary 非法状态拒绝", "状态非法")

    with open(tsv, "w", encoding="utf-8") as fh:
        fh.write("")
    expect_fail(call_fn("write_summary", tsv, out_json, fake_sbin, fake_cbin), "summary 空结果拒绝", "为空")


def main() -> None:
    tmpdir = tempfile.mkdtemp(prefix="proxytool-f4-assert-")
    try:
        test_f407_counterexamples(tmpdir)
        test_f403_f404_counterexamples(tmpdir)
        test_f408_and_summary_semantics(tmpdir)
        print("verify-f4-root.sh 假阳性反例与结果语义测试全部通过")
    finally:
        import shutil

        shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    main()
