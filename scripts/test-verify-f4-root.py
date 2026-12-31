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

    # 反例 3：新部署用户/运行目录残留、tmpfiles.d 残留或新单元仍 active。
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

    # 反例 4：回滚后 tmpfiles.d 配置文件残留必须拒绝。
    before_tf = json.loads(json.dumps(before))
    before_tf["new_paths_exist"]["/etc/tmpfiles.d/proxytool-main.conf"] = False
    before_tf_path = os.path.join(tmpdir, "before_tf.json")
    with open(before_tf_path, "w", encoding="utf-8") as fh:
        json.dump(before_tf, fh)
    after_tf = json.loads(json.dumps(before_tf))
    after_tf["new_paths_exist"]["/etc/tmpfiles.d/proxytool-main.conf"] = True
    after_tf_path = os.path.join(tmpdir, "after_tf.json")
    with open(after_tf_path, "w", encoding="utf-8") as fh:
        json.dump(after_tf, fh)
    expect_fail(
        call_fn("f4_verify_legacy_restored", before_tf_path, after_tf_path),
        "回滚后 tmpfiles.d 配置残留",
        "残留迁移资源 new_paths_exist./etc/tmpfiles.d/proxytool-main.conf",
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


def test_f4_contract_and_isolation_counterexamples(tmpdir: str) -> None:
    import grp
    import pwd
    import stat

    cur_user = pwd.getpwuid(os.getuid()).pw_name
    cur_group = grp.getgrgid(os.getgid()).gr_name
    other_group = "root" if cur_group != "root" else "nogroup"
    other_user = "root" if cur_user != "root" else "nobody"

    # 1. tmpfiles.d 与运行目录契约（正例 + 放宽权限/属主/属组/缺规则/符号链接反例）
    run_dir = os.path.join(tmpdir, "run-main")
    os.makedirs(run_dir, mode=0o700)
    os.chmod(run_dir, 0o2750)
    tf_conf = os.path.join(tmpdir, "proxytool-main.conf")
    with open(tf_conf, "w", encoding="utf-8") as fh:
        fh.write(
            f"d /run/proxytool 0755 root root -\n"
            f"d {run_dir} 2750 {cur_user} {cur_group} -\n"
        )
    if stat.S_IMODE(os.lstat(run_dir).st_mode) == 0o2750:
        expect_ok(
            call_fn("f4_assert_tmpfiles_and_rundir", "main", run_dir, tf_conf, cur_user, cur_group, run_dir),
            "tmpfiles.d 与 2750 运行目录正例",
        )
    for bad_mode, label in ((0o0750, "运行目录缺少 setgid 位"), (0o0777, "运行目录权限放宽为 0777")):
        os.chmod(run_dir, bad_mode)
        expect_fail(
            call_fn("f4_assert_tmpfiles_and_rundir", "main", run_dir, tf_conf, cur_user, cur_group, run_dir),
            label,
            "运行目录权限异常",
        )
    os.chmod(run_dir, 0o2750)
    if stat.S_IMODE(os.lstat(run_dir).st_mode) == 0o2750:
        tf_wrong_owner = os.path.join(tmpdir, "tf-wrong-owner.conf")
        with open(tf_wrong_owner, "w", encoding="utf-8") as fh:
            fh.write(f"d {run_dir} 2750 {other_user} {cur_group} -\n")
        expect_fail(
            call_fn("f4_assert_tmpfiles_and_rundir", "main", run_dir, tf_wrong_owner, other_user, cur_group, run_dir),
            "运行目录属主错误",
            "属主/属组异常",
        )
        tf_wrong_group = os.path.join(tmpdir, "tf-wrong-group.conf")
        with open(tf_wrong_group, "w", encoding="utf-8") as fh:
            fh.write(f"d {run_dir} 2750 {cur_user} {other_group} -\n")
        expect_fail(
            call_fn("f4_assert_tmpfiles_and_rundir", "main", run_dir, tf_wrong_group, cur_user, other_group, run_dir),
            "运行目录属组错误",
            "属主/属组异常",
        )
    bad_tf = os.path.join(tmpdir, "bad-tmpfiles.conf")
    with open(bad_tf, "w", encoding="utf-8") as fh:
        fh.write(f"d {run_dir} 0755 {cur_user} {cur_group} -\n")
    expect_fail(
        call_fn("f4_assert_tmpfiles_and_rundir", "main", run_dir, bad_tf, cur_user, cur_group, run_dir),
        "tmpfiles.d 规则权限错误",
        "缺少预期规则",
    )
    run_link = os.path.join(tmpdir, "run-link")
    os.symlink(run_dir, run_link)
    expect_fail(
        call_fn("f4_assert_tmpfiles_and_rundir", "main", run_link, tf_conf, cur_user, cur_group, run_dir),
        "运行目录为符号链接",
        "真实目录",
    )

    # 2. Server 零 capability 与 systemd 沙箱契约
    proc_root = os.path.join(tmpdir, "proc-sandbox")
    pid_dir = os.path.join(proc_root, "4242")
    os.makedirs(pid_dir, exist_ok=True)
    good_status = (
        "Name:\tproxytool-server\n"
        "CapInh:\t0000000000000000\n"
        "CapPrm:\t0000000000000000\n"
        "CapEff:\t0000000000000000\n"
        "CapAmb:\t0000000000000000\n"
    )
    with open(os.path.join(pid_dir, "status"), "w", encoding="utf-8") as fh:
        fh.write(good_status)
    good_props = (
        "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK\n"
        "NoNewPrivileges=yes\n"
        "UMask=0077\n"
    )
    expect_ok(
        call_fn("f4_assert_server_sandbox", "4242", good_props, proc_root),
        "Server 零 capability 与沙箱属性正例",
    )
    for field in ("CapEff", "CapAmb"):
        with open(os.path.join(pid_dir, "status"), "w", encoding="utf-8") as fh:
            fh.write(good_status.replace(f"{field}:\t0000000000000000", f"{field}:\t0000000000001000"))
        expect_fail(
            call_fn("f4_assert_server_sandbox", "4242", good_props, proc_root),
            f"Server 存在非预期 {field}",
            f"非预期 capability：{field}",
        )
    with open(os.path.join(pid_dir, "status"), "w", encoding="utf-8") as fh:
        fh.write(good_status)
    expect_fail(
        call_fn(
            "f4_assert_server_sandbox",
            "4242",
            good_props.replace("AF_NETLINK", ""),
            proc_root,
        ),
        "RestrictAddressFamilies 缺少 AF_NETLINK",
        "AF_NETLINK",
    )
    expect_fail(
        call_fn("f4_assert_server_sandbox", "4242", good_props.replace("UMask=0077", "UMask=0022"), proc_root),
        "UMask 过宽",
        "UMask='0022'",
    )
    expect_fail(
        call_fn(
            "f4_assert_server_sandbox",
            "4242",
            good_props.replace("NoNewPrivileges=yes", "NoNewPrivileges=no"),
            proc_root,
        ),
        "NoNewPrivileges 未启用",
        "NoNewPrivileges='no'",
    )

    # 3. 非授权 UID 实际 RPC 拒绝检查（连接成功并完成 hello 交互必须拒绝）
    sock_path = os.path.join(tmpdir, "unauth.sock")
    fake_db = os.path.join(tmpdir, "fake-state.db")
    with open(fake_db, "wb") as fh:
        fh.write(b"secret")
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(sock_path)
    srv.listen(2)
    stop_ev = threading.Event()

    def serve_rpc() -> None:
        srv.settimeout(0.2)
        while not stop_ev.is_set():
            try:
                conn, _ = srv.accept()
            except OSError:
                continue
            with conn:
                conn.recv(4096)
                conn.sendall(b'{"id":1,"status":"applied"}\n')

    thr = threading.Thread(target=serve_rpc, daemon=True)
    thr.start()
    try:
        expect_fail(
            call_fn("f4_assert_unauthorized_access_denied", sock_path, fake_db, "unauth"),
            "非授权 UID 实际 RPC 连接成功",
            "实际连接成功",
        )
        if os.geteuid() != 0:
            os.chmod(sock_path, 0o000)
            expect_fail(
                call_fn("f4_assert_unauthorized_access_denied", sock_path, fake_db, "unauth"),
                "非授权 UID Socket 被拒但数据库可读",
                "不应读取",
            )
            os.chmod(fake_db, 0o000)
            expect_ok(
                call_fn("f4_assert_unauthorized_access_denied", sock_path, fake_db, "unauth"),
                "非授权 UID Socket 与数据库均被 PermissionError 拒绝",
            )
    finally:
        stop_ev.set()
        thr.join(timeout=2)
        srv.close()
        try:
            os.chmod(fake_db, 0o600)
        except OSError:
            pass

    # 4. migrate-systemd.sh：预存 tmpfiles.d 配置拒绝覆盖且不破坏哨兵；默认不复制个人私钥
    migrate_path = os.path.join(REPO_ROOT, "deploy", "scripts", "migrate-systemd.sh")
    with open(migrate_path, encoding="utf-8") as fh:
        migrate_src = fh.read()
    migrate_funcs = migrate_src.split("# ---------------- 入口 ----------------", 1)[0]
    migrate_lib = os.path.join(tmpdir, "migrate-funcs.sh")
    with open(migrate_lib, "w", encoding="utf-8") as fh:
        fh.write(migrate_funcs)

    fake_root = os.path.join(tmpdir, "fake-root")
    for rel in (
        "etc/tmpfiles.d",
        "etc/systemd/system",
        "var/lib/proxytool/config",
        "var/lib/proxytool/data",
        "var/lib/proxytool/.ssh",
        "home/tester/.config/systemd/user",
        "home/tester/.config/proxytool",
        "home/tester/.local/share/proxytool",
        "home/tester/.ssh",
    ):
        os.makedirs(os.path.join(fake_root, rel), exist_ok=True)
    sentinel_tf = os.path.join(fake_root, "etc/tmpfiles.d/proxytool-main.conf")
    with open(sentinel_tf, "w", encoding="utf-8") as fh:
        fh.write("# sentinel-tmpfiles\n")
    for rel, content in (
        ("etc/systemd/system/proxytool-server.service", "[Unit]\n"),
        ("etc/systemd/system/proxytool.service", "[Unit]\n"),
        ("home/tester/.config/systemd/user/proxytool-server.service", "[Unit]\n"),
        ("home/tester/.config/systemd/user/proxytool.service", "[Unit]\n"),
        ("var/lib/proxytool/config/config.toml", ""),
        ("var/lib/proxytool/config/subs.json", "[]"),
        ("var/lib/proxytool/data/state.db", ""),
        ("home/tester/.config/proxytool/config.toml", ""),
        ("home/tester/.config/proxytool/subs.json", '[{"name":"s","url":"git+ssh://git@github.com/u/r.git#main:x.txt"}]'),
        ("home/tester/.local/share/proxytool/state.db", ""),
    ):
        with open(os.path.join(fake_root, rel), "w", encoding="utf-8") as fh:
            fh.write(content)

    # 重写 SCRIPT_DIR 以正确 source deploy/scripts/lib.sh
    real_lib = os.path.join(REPO_ROOT, "deploy", "scripts", "lib.sh")
    patched_funcs = migrate_funcs.replace('source "$SCRIPT_DIR/lib.sh"', f'source "{real_lib}"')
    with open(migrate_lib, "w", encoding="utf-8") as fh:
        fh.write(patched_funcs)

    def run_migrate_preflight(extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
        env = os.environ.copy()
        env["PROXYTOOL_ROOT"] = fake_root
        env["PROXYTOOL_SYSTEMCTL"] = "true"
        if extra_env:
            env.update(extra_env)
        script = (
            f'source "{migrate_lib}"; '
            f'LOGIN_USER="{cur_user}"; LOGIN_HOME="{fake_root}/home/tester"; '
            f'LOGIN_UID="{os.getuid()}"; LOGIN_GID="{os.getgid()}"; '
            'OLD_USER_CONFIG="$LOGIN_HOME/.config/proxytool"; '
            'OLD_USER_DATA="$LOGIN_HOME/.local/share/proxytool"; '
            'OLD_USER_DB="$OLD_USER_DATA/state.db"; '
            'OLD_USER_SUBS="$OLD_USER_CONFIG/subs.json"; '
            'OLD_USER_CONFIG_TOML="$OLD_USER_CONFIG/config.toml"; '
            'OLD_USER_UNIT_DIR="$LOGIN_HOME/.config/systemd/user"; '
            'OLD_USER_UNIT="$OLD_USER_UNIT_DIR/proxytool-server.service"; '
            'OLD_USER_PROXY_UNIT="$OLD_USER_UNIT_DIR/proxytool.service"; '
            'preflight'
        )
        return subprocess.run(["bash", "-c", script], env=env, text=True, capture_output=True)

    expect_fail(run_migrate_preflight(), "preflight 拒绝预存 tmpfiles.d 配置", "proxytool-main.conf")
    assert open(sentinel_tf, encoding="utf-8").read() == "# sentinel-tmpfiles\n", "哨兵 tmpfiles.d 被修改"

    os.remove(sentinel_tf)
    expect_fail(
        run_migrate_preflight(),
        "未指定 --login-key 且含 git+ssh:// 时拒绝默认复制个人私钥",
        "不再默认复制登录用户个人 SSH 私钥",
    )
    # 若 backup 旧订阅全部为 HTTP/HTTPS 且未传 --login-key，preflight 应放过 SSH 检查（不再要求 id_ed25519）。
    with open(os.path.join(fake_root, "home/tester/.config/proxytool/subs.json"), "w", encoding="utf-8") as fh:
        fh.write('[{"name":"http-only","url":"https://raw.githubusercontent.com/u/r/main/s.txt"}]')
    res_http_only = run_migrate_preflight()
    assert "不再默认复制登录用户个人 SSH 私钥" not in (res_http_only.stderr + res_http_only.stdout)
    assert "SSH 私钥不存在" not in (res_http_only.stderr + res_http_only.stdout)
    assert "LoadState=" in (res_http_only.stderr + res_http_only.stdout), (
        f"HTTP-only 订阅在无 id_ed25519 时应通过 SSH 检查并进入单元状态检查：{res_http_only.stderr!r}"
    )

    # 5. install-server.sh：安装失败回滚同时恢复旧 tmpfiles.d 与旧运行目录属性
    inst_path = os.path.join(REPO_ROOT, "deploy", "scripts", "install-server.sh")
    with open(inst_path, encoding="utf-8") as fh:
        inst_src = fh.read()
    m_start = inst_src.index("return_rollback() {")
    m_end = inst_src.index("\n# 创建/确认系统用户与组", m_start)
    rollback_fn = inst_src[m_start:m_end]
    rb_workdir = os.path.join(tmpdir, "inst-workdir")
    rb_root = os.path.join(tmpdir, "inst-root")
    rb_tf_dir = os.path.join(rb_root, "etc/tmpfiles.d")
    rb_run_dir = os.path.join(rb_root, "run/proxytool/main")
    os.makedirs(rb_workdir, mode=0o700)
    os.makedirs(rb_tf_dir, exist_ok=True)
    os.makedirs(rb_run_dir, exist_ok=True)
    rb_tf = os.path.join(rb_tf_dir, "proxytool-main.conf")
    with open(os.path.join(rb_workdir, "old.tmpfiles.conf"), "w", encoding="utf-8") as fh:
        fh.write("# old-tmpfiles\n")
    with open(rb_tf, "w", encoding="utf-8") as fh:
        fh.write("# mutated-tmpfiles\n")
    os.chmod(rb_run_dir, 0o777)
    rb_script = (
        f'{rollback_fn}\n'
        'install() { local src dst; while [[ $# -gt 0 ]]; do case "$1" in -o|-g|-m) shift 2;; *) src="$1"; dst="$2"; break;; esac; done; cp -f "$src" "$dst"; }\n'
        'chown() { :; }\n'
        f'ROOT="{rb_root}"; SYSTEMCTL="true"; SERVER="main"; UNIT_INSTANCE="proxytool-server@main.service"; '
        f'WORKDIR="{rb_workdir}"; TMPFILES_CONF="{rb_tf}"; RUN_ROOT="{rb_root}/run/proxytool"; '
        f'SYSTEMD_UNIT_DIR="{rb_root}/etc/systemd/system"; SERVER_UNIT_TEMPLATE="{rb_root}/etc/systemd/system/proxytool-server@.service"; '
        f'SERVER_BIN="{rb_root}/bin/s"; SING_BOX_DST="{rb_root}/bin/sb"; CLI_BINARY=""; '
        f'BASE_DIR="{rb_root}/var/lib/proxytool/main"; SERVER_BIN_DIR="{rb_root}/libexec/main"; '
        f'TMPFILES_EXISTED=1; CREATED_RUN_DIR=0; OLD_RUN_DIR_META="{os.getuid()} {os.getgid()} 750"; '
        'UNIT_EXISTED=0; UNIT_TEMPLATE_EXISTED=0; SERVER_BIN_EXISTED=0; SING_BOX_EXISTED=0; '
        'CREATED_BASE=0; CREATED_BIN_DIR=0; CREATED_USER=0; '
        'return_rollback'
    )
    expect_ok(subprocess.run(["bash", "-c", rb_script], text=True, capture_output=True), "install-server return_rollback 恢复")
    assert open(rb_tf, encoding="utf-8").read() == "# old-tmpfiles\n", "回滚未恢复旧 tmpfiles.d 配置"
    assert stat.S_IMODE(os.lstat(rb_run_dir).st_mode) == 0o750, "回滚未恢复旧运行目录权限 0750"

    # 6. verify-f4-root.sh 源码契约核对
    with open(SCRIPT, encoding="utf-8") as fh:
        f4_src = fh.read()
    for token in (
        "/etc/tmpfiles.d/proxytool-main.conf",
        "/etc/tmpfiles.d/proxytool-backup.conf",
        "F409c",
        "f4_assert_tmpfiles_and_rundir",
        "f4_assert_server_sandbox",
        "f4_assert_unauthorized_access_denied",
    ):
        assert token in f4_src, f"verify-f4-root.sh 缺少契约校验：{token}"
    assert "clone_key（默认不复制个人私钥，符合 ADR-0006）" in f4_src
    assert 'record F408-git-ssh PASS' not in f4_src, "F408-git-ssh 不得在无实测时标为 PASS"


def main() -> None:
    tmpdir = tempfile.mkdtemp(prefix="proxytool-f4-assert-")
    try:
        test_f407_counterexamples(tmpdir)
        test_f403_f404_counterexamples(tmpdir)
        test_f408_and_summary_semantics(tmpdir)
        test_f4_contract_and_isolation_counterexamples(tmpdir)
        print("verify-f4-root.sh 假阳性反例、契约同步与结果语义测试全部通过")
    finally:
        import shutil

        shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    main()
