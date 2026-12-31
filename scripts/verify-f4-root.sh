#!/usr/bin/env bash
# F401-F409 root 级隔离验收脚本（仅限独立 Linux/systemd 虚拟机或测试机执行，严禁在生产宿主机运行）
#
# 用法：
#   sudo scripts/verify-f4-root.sh --i-am-isolated-test-host \
#     --server-binary target/release/proxytool-server \
#     --cli-binary target/release/proxytool \
#     --sing-box /path/to/sing-box \
#     --login-user <普通测试用户> \
#     [--out-dir /tmp/proxytool-f4-report-<ts>]
#
# 结果语义：
#   PASS       前置条件成立，实际执行且断言通过
#   FAIL       操作失败、断言失败或前置条件不成立
#   NOT_TESTED 因环境限制未执行（严禁合并为 PASS）
#
# 输出：<out-dir>/summary.json 与各用例日志；任一用例 FAIL 会记录在 summary.json 并返回非零。
set -euo pipefail

# ---------------- 公共记录与断言函数（可被 test-verify-f4-root.py 直接 source 测试） ----------------

record() {
	local id="$1" status="$2" note="$3"
	case "$status" in
	PASS | FAIL | NOT_TESTED) ;;
	*)
		echo "内部错误：非法验收状态 '$status'（仅允许 PASS/FAIL/NOT_TESTED）" >&2
		return 1
		;;
	esac
	printf '%s\t%s\t%s\n' "$id" "$status" "$note" >>"$RESULTS_TSV"
	printf '[%s] %s - %s\n' "$id" "$status" "$note"
}

run_case_log() {
	local id="$1"
	shift
	"$@" >"$OUT_DIR/$id.log" 2>&1
}

write_summary() {
	local tsv="${1:-$RESULTS_TSV}"
	local out="${2:-$OUT_DIR/summary.json}"
	local sbin="${3:-$SERVER_BIN}"
	local cbin="${4:-$CLI_BIN}"
	python3 - "$tsv" "$out" "$sbin" "$cbin" <<'PY'
import hashlib, json, sys

ALLOWED = {"PASS", "FAIL", "NOT_TESTED"}
tsv, out, sbin, cbin = sys.argv[1:5]

def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

cases = []
with open(tsv, encoding="utf-8") as fh:
    for lineno, line in enumerate(fh, 1):
        line = line.rstrip("\n")
        if not line:
            continue
        parts = line.split("\t", 2)
        if len(parts) != 3:
            raise SystemExit(f"results.tsv 第 {lineno} 行格式非法：{line!r}")
        cid, status, note = parts
        if status not in ALLOWED:
            raise SystemExit(f"results.tsv 第 {lineno} 行状态非法：{status!r}")
        cases.append({"id": cid, "status": status, "note": note})

if not cases:
    raise SystemExit("results.tsv 为空，拒绝生成空报告")

passed = sum(1 for c in cases if c["status"] == "PASS")
failed = sum(1 for c in cases if c["status"] == "FAIL")
not_tested = sum(1 for c in cases if c["status"] == "NOT_TESTED")
summary = {
    "server_sha256": sha(sbin),
    "cli_sha256": sha(cbin),
    "passed": passed,
    "failed": failed,
    "not_tested": not_tested,
    "cases": cases,
}
with open(out, "w", encoding="utf-8") as fh:
    json.dump(summary, fh, ensure_ascii=False, indent=2)
    fh.write("\n")
print(f"报告已写入：{out}（通过 {passed}，失败 {failed}，未测 {not_tested}）")
raise SystemExit(1 if failed else 0)
PY
}

f4_assert_f403_fault_log() {
	local log_path="$1"
	python3 - "$log_path" <<'PY'
import sys

with open(sys.argv[1], encoding="utf-8", errors="replace") as fh:
    text = fh.read()
required = [
    "f403-evil",
    "evil.example",
    "不在允许列表",
    "导入订阅 f403-evil 失败",
]
missing = [k for k in required if k not in text]
if missing:
    raise SystemExit(f"F403 日志未命中预期故障注入失败，缺少关键片段：{missing}")
PY
}

f4_sqlite_snapshot_json() {
	local db_path="$1" as_user="${2:-}"
	local py='
import hashlib, json, sqlite3, sys

NODE_COLS = [
    "id", "sub", "proto", "addr", "port", "cred",
    "delay_ms", "alive", "exit_ip", "cc", "speed_kbps", "last_test_at", "probed",
]
db_path = sys.argv[1]
src = sqlite3.connect(db_path)
mem = sqlite3.connect(":memory:")
try:
    src.backup(mem)
    chk = mem.execute("PRAGMA integrity_check").fetchone()
    if not chk or chk[0] != "ok":
        raise SystemExit(f"{db_path} integrity_check 失败：{chk}")
    version = int(mem.execute("PRAGMA user_version").fetchone()[0])
    cols = [r[1] for r in mem.execute("PRAGMA table_info(nodes)")]
    sel = [c for c in NODE_COLS if c in cols]
    if "id" not in sel:
        raise SystemExit(f"{db_path} nodes 表缺少 id 列")
    h = hashlib.sha256()
    count = 0
    cols_sql = ",".join(sel)
    for row in mem.execute(f"SELECT {cols_sql} FROM nodes ORDER BY id"):
        h.update(json.dumps(list(row), ensure_ascii=False, separators=(",", ":")).encode() + b"\n")
        count += 1
    print(json.dumps({
        "integrity_check": "ok",
        "user_version": version,
        "nodes_cols": sel,
        "nodes_count": count,
        "nodes_digest": h.hexdigest(),
    }, ensure_ascii=False))
finally:
    mem.close()
    src.close()
'
	if [[ -n "$as_user" ]]; then
		runuser -u "$as_user" -- python3 -c "$py" "$db_path"
	else
		python3 -c "$py" "$db_path"
	fi
}

f4_capture_legacy_snapshot() {
	local out_json="$1" login_user="$2" login_home="$3" login_uid="$4"
	local sys_db_snap user_db_snap
	sys_db_snap="$(f4_sqlite_snapshot_json /var/lib/proxytool/data/state.db)"
	# 以登录用户身份对用户级 DB 执行 Online Backup，避免在用户家目录留下 root 属主的 -shm/-wal。
	user_db_snap="$(f4_sqlite_snapshot_json "$login_home/.local/share/proxytool/state.db" "$login_user")"
	python3 - "$out_json" "$login_user" "$login_home" "$login_uid" "$sys_db_snap" "$user_db_snap" <<'PY'
import grp, hashlib, json, os, pwd, subprocess, sys

out_json, login_user, login_home, login_uid, sys_db_raw, user_db_raw = sys.argv[1:7]

def file_sig(path):
    if os.path.islink(path):
        return {"exists": True, "kind": "symlink", "target": os.readlink(path)}
    if os.path.isfile(path):
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        return {"exists": True, "kind": "file", "sha256": h.hexdigest()}
    if os.path.exists(path):
        return {"exists": True, "kind": "other"}
    return {"exists": False}

def unit_props(cmd_prefix, unit):
    out = subprocess.check_output(
        cmd_prefix + ["show", unit, "-p", "LoadState", "-p", "UnitFileState", "-p", "ActiveState"],
        text=True,
    )
    kv = {}
    for line in out.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            kv[k] = v
    return {
        "LoadState": kv.get("LoadState", ""),
        "UnitFileState": kv.get("UnitFileState", ""),
        "ActiveState": kv.get("ActiveState", ""),
    }

def user_exists(name):
    try:
        pwd.getpwnam(name)
        return True
    except KeyError:
        return False

def group_exists(name):
    try:
        grp.getgrnam(name)
        return True
    except KeyError:
        return False

user_ctl = [
    "runuser", "-u", login_user, "--", "env",
    f"HOME={login_home}",
    f"XDG_RUNTIME_DIR=/run/user/{login_uid}",
    f"DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{login_uid}/bus",
    "systemctl", "--user",
]

sys_units = {}
for u in ("proxytool-server.service", "proxytool.service", "proxytool-tun.service"):
    entry = unit_props(["systemctl"], u)
    entry["unit_file"] = file_sig(f"/etc/systemd/system/{u}")
    sys_units[u] = entry

user_units = {}
for u in ("proxytool-server.service", "proxytool.service"):
    entry = unit_props(user_ctl, u)
    entry["unit_file"] = file_sig(f"{login_home}/.config/systemd/user/{u}")
    user_units[u] = entry

config_paths = [
    "/var/lib/proxytool/config/config.toml",
    "/var/lib/proxytool/config/subs.json",
    f"{login_home}/.config/proxytool/config.toml",
    f"{login_home}/.config/proxytool/subs.json",
    "/etc/proxytool/tun.json",
]
configs = {p: file_sig(p) for p in config_paths}

new_paths = [
    "/var/lib/proxytool/main",
    "/var/lib/proxytool/backup",
    "/usr/local/libexec/proxytool/main",
    "/usr/local/libexec/proxytool/backup",
    "/run/proxytool/main",
    "/run/proxytool/backup",
    "/etc/tmpfiles.d/proxytool-main.conf",
    "/etc/tmpfiles.d/proxytool-backup.conf",
    "/etc/systemd/system/proxytool-server@.service",
    "/etc/systemd/system/proxytool-server@main.service",
    "/etc/systemd/system/proxytool-server@backup.service",
]
new_units_active = {}
for u in ("proxytool-server@main.service", "proxytool-server@backup.service"):
    new_units_active[u] = unit_props(["systemctl"], u)["ActiveState"]

snap = {
    "system_units": sys_units,
    "user_units": user_units,
    "configs": configs,
    "dbs": {
        "system": json.loads(sys_db_raw),
        "user": json.loads(user_db_raw),
    },
    "new_paths_exist": {p: (os.path.exists(p) or os.path.islink(p)) for p in new_paths},
    "new_users_exist": {u: user_exists(u) for u in ("proxytool-main", "proxytool-backup")},
    "new_groups_exist": {g: group_exists(g) for g in ("proxytool-main", "proxytool-backup", "proxytool-client")},
    "new_units_active": new_units_active,
}
with open(out_json, "w", encoding="utf-8") as fh:
    json.dump(snap, fh, ensure_ascii=False, indent=2)
    fh.write("\n")
PY
}

f4_verify_legacy_restored() {
	local before_json="$1" after_json="$2"
	python3 - "$before_json" "$after_json" <<'PY'
import json, sys

before = json.load(open(sys.argv[1], encoding="utf-8"))
after = json.load(open(sys.argv[2], encoding="utf-8"))
errors = []

for section in ("system_units", "user_units"):
    b_map = before.get(section, {})
    a_map = after.get(section, {})
    for unit, b_val in sorted(b_map.items()):
        a_val = a_map.get(unit)
        if a_val != b_val:
            errors.append(f"{section}.{unit} 未恢复一致：before={b_val!r} after={a_val!r}")

for path, b_val in sorted(before.get("configs", {}).items()):
    a_val = after.get("configs", {}).get(path)
    if a_val != b_val:
        errors.append(f"配置 {path} 未恢复一致：before={b_val!r} after={a_val!r}")

for db_name, b_val in sorted(before.get("dbs", {}).items()):
    a_val = after.get("dbs", {}).get(db_name)
    if not a_val or a_val.get("integrity_check") != "ok":
        errors.append(f"数据库 {db_name} integrity_check 异常：{a_val!r}")
        continue
    if a_val != b_val:
        errors.append(f"数据库 {db_name} 逻辑快照不一致：before={b_val!r} after={a_val!r}")

for field in ("new_paths_exist", "new_users_exist", "new_groups_exist"):
    b_map = before.get(field, {})
    a_map = after.get(field, {})
    for key, existed_before in sorted(b_map.items()):
        if not existed_before and a_map.get(key, False):
            errors.append(f"残留迁移资源 {field}.{key}（迁移前不存在，回滚后仍存在）")

for unit, active_state in sorted(after.get("new_units_active", {}).items()):
    if active_state == "active":
        errors.append(f"新实例单元 {unit} 在回滚后仍处于 active 状态")

if errors:
    raise SystemExit("回滚后状态核对失败：\n- " + "\n- ".join(errors))
PY
}

f4_assert_crash_pre() {
	local proxy_list_json="$1" eph_port="$2" proc_root="${3:-/proc}" skip_socks="${4:-0}"
	python3 - "$proxy_list_json" "$eph_port" "$proc_root" "$skip_socks" <<'PY'
import json, os, socket, sys

rows = json.loads(sys.argv[1])
eph_port = int(sys.argv[2])
proc_root = sys.argv[3]
skip_socks = sys.argv[4] == "1"

def read_starttime(pid):
    try:
        with open(os.path.join(proc_root, str(pid), "stat"), encoding="utf-8", errors="replace") as fh:
            raw = fh.read()
    except OSError:
        return None
    rparen = raw.rfind(")")
    if rparen < 0:
        return None
    rest = raw[rparen + 2 :].split()
    if len(rest) <= 19:
        return None
    return int(rest[19])

def probe_target(listen_addr):
    addr = (listen_addr or "127.0.0.1").strip()
    if addr == "0.0.0.0":
        return "127.0.0.1"
    if addr == "::":
        return "::1"
    return addr

def socks5_ready(listen_addr, port):
    target = probe_target(listen_addr)
    with socket.create_connection((target, port), timeout=1.0) as sock:
        sock.settimeout(1.0)
        sock.sendall(b"\x05\x01\x00")
        resp = b""
        while len(resp) < 2:
            chunk = sock.recv(2 - len(resp))
            if not chunk:
                break
            resp += chunk
        return resp == b"\x05\x00"

def check_row(row, label):
    if row is None:
        raise SystemExit(f"崩溃前缺少 {label} Proxy")
    if row.get("observed") != "confirmed":
        raise SystemExit(f"崩溃前 {label} observed={row.get('observed')!r}，预期 'confirmed'")
    if row.get("proxy_ready") is not True:
        raise SystemExit(f"崩溃前 {label} proxy_ready={row.get('proxy_ready')!r}，预期 True")
    running = row.get("running")
    if not isinstance(running, dict):
        raise SystemExit(f"崩溃前 {label} 缺少 running 记录")
    pid = running.get("pid")
    start_time = running.get("process_start_time")
    port = row.get("port")
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        raise SystemExit(f"崩溃前 {label} pid 非法：{pid!r}")
    if not isinstance(start_time, int) or isinstance(start_time, bool) or start_time <= 0:
        raise SystemExit(f"崩溃前 {label} process_start_time 非法：{start_time!r}")
    if not isinstance(port, int) or isinstance(port, bool) or port <= 0:
        raise SystemExit(f"崩溃前 {label} port 非法：{port!r}")
    os_start = read_starttime(pid)
    if os_start != start_time:
        raise SystemExit(
            f"崩溃前 {label} OS 进程 starttime 不匹配：pid={pid} os={os_start!r} recorded={start_time!r}"
        )
    listen_addr = (row.get("effective_policy") or {}).get("listen_addr") or "127.0.0.1"
    if not skip_socks:
        try:
            ok = socks5_ready(listen_addr, port)
        except OSError as exc:
            raise SystemExit(f"崩溃前 {label} SOCKS5 握手异常（{listen_addr}:{port}）：{exc}")
        if not ok:
            raise SystemExit(f"崩溃前 {label} SOCKS5 握手未就绪（{listen_addr}:{port}）")
    return {"pid": pid, "start_time": start_time, "port": port, "listen_addr": listen_addr}

persist_rows = [r for r in rows if r.get("kind") == "persistent" and r.get("name") == "default"]
if len(persist_rows) != 1:
    raise SystemExit(f"崩溃前持久 Proxy 'default' 数量异常：{len(persist_rows)}（预期 1）")
if persist_rows[0].get("enabled") is not True:
    raise SystemExit("崩溃前持久 Proxy 'default' 未启用")

ephem_rows = [r for r in rows if r.get("kind") == "ephemeral" and r.get("port") == eph_port]
if len(ephem_rows) != 1:
    raise SystemExit(f"崩溃前临时 Proxy（port={eph_port}）数量异常：{len(ephem_rows)}（预期 1）")

print(json.dumps({
    "persist": check_row(persist_rows[0], "持久 default"),
    "ephem": check_row(ephem_rows[0], f"临时 ephemeral-{eph_port}"),
}, ensure_ascii=False))
PY
}

f4_assert_crash_post() {
	local pre_json="$1" after_proxy_list_json="$2" proc_root="${3:-/proc}" skip_socks="${4:-0}"
	python3 - "$pre_json" "$after_proxy_list_json" "$proc_root" "$skip_socks" <<'PY'
import json, os, socket, sys

pre = json.loads(sys.argv[1])
rows = json.loads(sys.argv[2])
proc_root = sys.argv[3]
skip_socks = sys.argv[4] == "1"

def read_starttime(pid):
    try:
        with open(os.path.join(proc_root, str(pid), "stat"), encoding="utf-8", errors="replace") as fh:
            raw = fh.read()
    except OSError:
        return None
    rparen = raw.rfind(")")
    if rparen < 0:
        return None
    rest = raw[rparen + 2 :].split()
    if len(rest) <= 19:
        return None
    return int(rest[19])

def probe_target(listen_addr):
    addr = (listen_addr or "127.0.0.1").strip()
    if addr == "0.0.0.0":
        return "127.0.0.1"
    if addr == "::":
        return "::1"
    return addr

def socks5_ready(listen_addr, port):
    target = probe_target(listen_addr)
    with socket.create_connection((target, port), timeout=1.0) as sock:
        sock.settimeout(1.0)
        sock.sendall(b"\x05\x01\x00")
        resp = b""
        while len(resp) < 2:
            chunk = sock.recv(2 - len(resp))
            if not chunk:
                break
            resp += chunk
        return resp == b"\x05\x00"

p_pre = pre["persist"]
e_pre = pre["ephem"]

ephem_left = [r for r in rows if r.get("kind") == "ephemeral" or r.get("port") == e_pre["port"]]
if ephem_left:
    raise SystemExit(f"崩溃重启后临时 Proxy 仍存在：{ephem_left!r}")

ephem_os_start = read_starttime(e_pre["pid"])
if ephem_os_start == e_pre["start_time"]:
    raise SystemExit(
        f"崩溃重启后原临时 Proxy 进程仍存活：pid={e_pre['pid']} starttime={ephem_os_start}"
    )

persist_rows = [r for r in rows if r.get("kind") == "persistent" and r.get("name") == "default"]
if len(persist_rows) != 1:
    raise SystemExit(f"崩溃重启后持久 Proxy 'default' 数量异常：{len(persist_rows)}（预期 1）")
row = persist_rows[0]
if row.get("observed") != "confirmed":
    raise SystemExit(f"崩溃重启后持久 default observed={row.get('observed')!r}，预期 'confirmed'")
if row.get("proxy_ready") is not True:
    raise SystemExit(f"崩溃重启后持久 default proxy_ready={row.get('proxy_ready')!r}，预期 True")
running = row.get("running")
if not isinstance(running, dict):
    raise SystemExit("崩溃重启后持久 default 缺少 running 记录")
if running.get("pid") != p_pre["pid"]:
    raise SystemExit(
        f"崩溃重启后持久 default PID 变化：before={p_pre['pid']} after={running.get('pid')!r}"
    )
if running.get("process_start_time") != p_pre["start_time"]:
    raise SystemExit(
        "崩溃重启后持久 default process_start_time 变化："
        f"before={p_pre['start_time']} after={running.get('process_start_time')!r}"
    )
persist_os_start = read_starttime(p_pre["pid"])
if persist_os_start != p_pre["start_time"]:
    raise SystemExit(
        "崩溃重启后持久 default OS 进程 starttime 不匹配："
        f"pid={p_pre['pid']} os={persist_os_start!r} expected={p_pre['start_time']}"
    )
listen_addr = (row.get("effective_policy") or {}).get("listen_addr") or p_pre["listen_addr"]
if not skip_socks:
    try:
        ok = socks5_ready(listen_addr, p_pre["port"])
    except OSError as exc:
        raise SystemExit(f"崩溃重启后持久 default SOCKS5 握手异常（{listen_addr}:{p_pre['port']}）：{exc}")
    if not ok:
        raise SystemExit(f"崩溃重启后持久 default SOCKS5 握手未就绪（{listen_addr}:{p_pre['port']}）")
PY
}

f4_assert_tmpfiles_and_rundir() {
	local server="$1" run_dir="$2" tmpfiles_conf="$3" want_user="$4" want_group="$5" rule_path="${6:-/run/proxytool/$server}"
	python3 - "$run_dir" "$tmpfiles_conf" "$want_user" "$want_group" "$rule_path" <<'PY'
import grp, os, pwd, stat, sys

run_dir, conf_path, want_user, want_group, rule_path = sys.argv[1:6]
if not os.path.exists(conf_path) or os.path.islink(conf_path) or not os.path.isfile(conf_path):
    raise SystemExit(f"tmpfiles.d 配置缺失或非法（符号链接/非常规文件）：{conf_path}")
with open(conf_path, encoding="utf-8", errors="replace") as fh:
    lines = [line.strip() for line in fh if line.strip() and not line.strip().startswith("#")]
want_line = f"d {rule_path} 2750 {want_user} {want_group} -"
if want_line not in lines:
    raise SystemExit(f"tmpfiles.d 缺少预期规则 {want_line!r}，实际内容：{lines!r}")

try:
    st = os.lstat(run_dir)
except OSError as exc:
    raise SystemExit(f"运行目录不可访问 {run_dir}：{exc}")
if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
    raise SystemExit(f"运行目录必须是真实目录（非符号链接）：{run_dir}")
mode = stat.S_IMODE(st.st_mode)
if mode != 0o2750:
    raise SystemExit(f"运行目录权限异常：{run_dir} mode={oct(mode)}，预期 0o2750")
got_user = pwd.getpwuid(st.st_uid).pw_name
got_group = grp.getgrgid(st.st_gid).gr_name
if got_user != want_user or got_group != want_group:
    raise SystemExit(
        f"运行目录属主/属组异常：{run_dir} {got_user}:{got_group}，预期 {want_user}:{want_group}"
    )
PY
}

f4_assert_server_sandbox() {
	local main_pid="$1" unit_props="$2" proc_root="${3:-/proc}"
	python3 - "$main_pid" "$unit_props" "$proc_root" <<'PY'
import os, sys

pid, props_raw, proc_root = sys.argv[1:4]
if not pid.isdigit() or int(pid) <= 0:
    raise SystemExit(f"Server MainPID 非法：{pid!r}")
status_path = os.path.join(proc_root, pid, "status")
try:
    with open(status_path, encoding="utf-8", errors="replace") as fh:
        status_raw = fh.read()
except OSError as exc:
    raise SystemExit(f"读取 {status_path} 失败：{exc}")

caps = {}
for line in status_raw.splitlines():
    if ":" not in line:
        continue
    k, v = line.split(":", 1)
    if k in ("CapInh", "CapPrm", "CapEff", "CapAmb"):
        caps[k] = v.strip().lower()
for k in ("CapInh", "CapPrm", "CapEff", "CapAmb"):
    val = caps.get(k)
    if val != "0000000000000000":
        raise SystemExit(f"Server 进程 {pid} 存在非预期 capability：{k}={val!r}")

props = {}
for line in props_raw.splitlines():
    if "=" in line:
        k, v = line.split("=", 1)
        props[k.strip()] = v.strip()

if props.get("NoNewPrivileges") != "yes":
    raise SystemExit(f"NoNewPrivileges={props.get('NoNewPrivileges')!r}，预期 'yes'")
if props.get("UMask") != "0077":
    raise SystemExit(f"UMask={props.get('UMask')!r}，预期 '0077'")
families = set(props.get("RestrictAddressFamilies", "").split())
required = {"AF_UNIX", "AF_INET", "AF_INET6", "AF_NETLINK"}
missing = sorted(required - families)
if missing:
    raise SystemExit(f"RestrictAddressFamilies 缺少 {missing}，实际：{sorted(families)}")
PY
}

f4_assert_unauthorized_access_denied() {
	local sock_path="$1" db_path="$2" label="$3" as_user="${4:-}"
	local py='
import json, socket, sys

sock_path, db_path, label = sys.argv[1:4]
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(2.0)
try:
    try:
        sock.connect(sock_path)
    except PermissionError:
        pass
    else:
        # 连接若意外成功，继续发起真实 hello RPC 并明确报错拒绝。
        req = json.dumps({"id": 1, "method": "hello", "params": {"protocol_version": 1}}) + "\n"
        try:
            sock.sendall(req.encode())
            resp = sock.recv(4096).decode("utf-8", errors="replace").strip()
        except OSError as exc:
            resp = f"<send/recv 异常：{exc}>"
        raise SystemExit(f"{label} 不应连上 {sock_path}（实际连接成功，RPC 响应：{resp!r}）")
finally:
    sock.close()

try:
    with open(db_path, "rb"):
        pass
except PermissionError:
    pass
else:
    raise SystemExit(f"{label} 不应读取 {db_path}")
'
	if [[ -n "$as_user" ]]; then
		runuser -u "$as_user" -- python3 -c "$py" "$sock_path" "$db_path" "$label"
	else
		python3 -c "$py" "$sock_path" "$db_path" "$label"
	fi
}

f4_assert_user_isolated_from_groups() {
	local user="$1"
	shift
	python3 - "$user" "$@" <<'PY'
import grp, os, pwd, sys

user = sys.argv[1]
forbidden = sys.argv[2:]
pw = pwd.getpwnam(user)
user_gids = set(os.getgrouplist(user, pw.pw_gid))
for gname in forbidden:
    try:
        gr = grp.getgrnam(gname)
    except KeyError:
        continue
    if gr.gr_gid in user_gids or user in gr.gr_mem:
        raise SystemExit(f"非授权测试用户 {user} 不得属于组 {gname}")
PY
}

f4_assert_sub_node_in_db() {
	local db_path="$1" sub_name="$2" want_addr="$3" want_port="$4" forbid_addr="$5" list_json="$6"
	python3 - "$db_path" "$sub_name" "$want_addr" "$want_port" "$forbid_addr" "$list_json" <<'PY'
import json, sqlite3, sys

db_path, sub_name, want_addr, want_port_raw, forbid_addr, list_json = sys.argv[1:7]
want_port = int(want_port_raw)
nodes = json.loads(list_json)

matched_rpc = [
    n for n in nodes
    if n.get("addr") == want_addr
    and int(n.get("port", -1)) == want_port
    and (n.get("sub") == sub_name or sub_name in (n.get("sources") or []))
]
if not matched_rpc:
    raise SystemExit(f"RPC list --json 未找到订阅 {sub_name!r} 的节点 {want_addr}:{want_port}")
forbid_rpc = [n for n in nodes if n.get("addr") == forbid_addr]
if forbid_rpc:
    raise SystemExit(f"RPC list --json 串入了另一部署的测试节点 {forbid_addr!r}")

src = sqlite3.connect(db_path)
mem = sqlite3.connect(":memory:")
try:
    src.backup(mem)
    hits = mem.execute(
        """
        SELECT n.id, n.addr, n.port, ns.sub_name
        FROM nodes n
        JOIN node_sources ns ON ns.node_id = n.id
        WHERE n.addr = ? AND n.port = ? AND ns.sub_name = ?
        """,
        (want_addr, want_port, sub_name),
    ).fetchall()
    if not hits:
        raise SystemExit(
            f"数据库 {db_path} 未找到订阅 {sub_name!r} 写入的节点 {want_addr}:{want_port}"
        )
    forbid_db = mem.execute(
        "SELECT id, addr, port, sub FROM nodes WHERE addr = ?",
        (forbid_addr,),
    ).fetchall()
    if forbid_db:
        raise SystemExit(f"数据库 {db_path} 串入了另一部署的测试节点：{forbid_db!r}")
finally:
    mem.close()
    src.close()
PY
}

# ---------------- 主验收流程 ----------------

usage() {
	cat <<'USAGE'
用法：sudo scripts/verify-f4-root.sh --i-am-isolated-test-host [选项]

必需选项：
  --i-am-isolated-test-host  明确确认当前为隔离测试机/VM（禁止用于生产宿主机）
  --server-binary <path>     冻结提交构建的 proxytool-server
  --cli-binary <path>        冻结提交构建的 proxytool
  --sing-box <path>          sing-box (>= 1.14.0)
  --login-user <user>        具有活跃 systemd --user 的普通测试用户

可选：
  --out-dir <dir>            报告与日志输出目录（默认 /tmp/proxytool-f4-report-<时间戳>）
USAGE
}

main() {
	CONFIRMED_ISOLATED=0
	SERVER_BIN=""
	CLI_BIN=""
	SING_BOX=""
	LOGIN_USER=""
	OUT_DIR=""

	SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
	SCRIPT_SELF="$SCRIPT_DIR/$(basename "${BASH_SOURCE[0]}")"
	REPO_ROOT="$(dirname "$SCRIPT_DIR")"
	MIGRATE_SH="$REPO_ROOT/deploy/scripts/migrate-systemd.sh"

	while [[ $# -gt 0 ]]; do
		case "$1" in
		--i-am-isolated-test-host)
			CONFIRMED_ISOLATED=1
			shift
			;;
		--server-binary)
			SERVER_BIN="${2:?}"
			shift 2
			;;
		--cli-binary)
			CLI_BIN="${2:?}"
			shift 2
			;;
		--sing-box)
			SING_BOX="${2:?}"
			shift 2
			;;
		--login-user)
			LOGIN_USER="${2:?}"
			shift 2
			;;
		--out-dir)
			OUT_DIR="${2:?}"
			shift 2
			;;
		-h | --help)
			usage
			exit 0
			;;
		*)
			echo "未知参数：$1" >&2
			exit 1
			;;
		esac
	done

	[[ $(id -u) -eq 0 ]] || {
		echo "错误：请使用 sudo 在隔离测试机上运行" >&2
		exit 1
	}
	((CONFIRMED_ISOLATED)) || {
		echo "错误：必须显式传入 --i-am-isolated-test-host" >&2
		exit 1
	}
	[[ -x "$SERVER_BIN" && -x "$CLI_BIN" && -x "$SING_BOX" && -n "$LOGIN_USER" ]] || {
		usage
		exit 1
	}
	id -u "$LOGIN_USER" >/dev/null 2>&1 || {
		echo "错误：用户不存在：$LOGIN_USER" >&2
		exit 1
	}

	OUT_DIR="${OUT_DIR:-/tmp/proxytool-f4-report-$(date +%Y%m%d-%H%M%S)}"
	mkdir -p "$OUT_DIR"
	chmod 0700 "$OUT_DIR"
	RESULTS_TSV="$OUT_DIR/results.tsv"
	: >"$RESULTS_TSV"

	LOGIN_UID="$(id -u "$LOGIN_USER")"
	LOGIN_HOME="$(getent passwd "$LOGIN_USER" | cut -d: -f6)"
	OLD_SYS_SUBS="/var/lib/proxytool/config/subs.json"

	MIGRATE_ARGS=(
		--server-binary "$SERVER_BIN"
		--cli-binary "$CLI_BIN"
		--sing-box "$SING_BOX"
		--login-user "$LOGIN_USER"
	)

	# 确认不会误触真实旧环境之外的已有独立部署
	if [[ -e /var/lib/proxytool/main || -e /var/lib/proxytool/backup || -e /etc/tmpfiles.d/proxytool-main.conf || -e /etc/tmpfiles.d/proxytool-backup.conf || -L /etc/tmpfiles.d/proxytool-main.conf || -L /etc/tmpfiles.d/proxytool-backup.conf ]]; then
		echo "错误：测试机已存在 /var/lib/proxytool/{main,backup} 或 /etc/tmpfiles.d/proxytool-{main,backup}.conf，请先使用干净 VM 快照运行" >&2
		exit 1
	fi

	HTTP_PID=""
	ORIG_SYS_SUBS_BAK=""
	cleanup() {
		set +e
		if [[ -n "$HTTP_PID" ]]; then
			kill "$HTTP_PID" >/dev/null 2>&1 || true
			wait "$HTTP_PID" >/dev/null 2>&1 || true
		fi
		if [[ -n "$ORIG_SYS_SUBS_BAK" && -f "$ORIG_SYS_SUBS_BAK" ]]; then
			cp -a "$ORIG_SYS_SUBS_BAK" "$OLD_SYS_SUBS" >/dev/null 2>&1 || true
		fi
	}
	trap cleanup EXIT

	# 独立采集迁移前快照（不依赖 migrate-systemd.sh 自身状态报告）
	PRE_SNAP="$OUT_DIR/legacy-before.json"
	f4_capture_legacy_snapshot "$PRE_SNAP" "$LOGIN_USER" "$LOGIN_HOME" "$LOGIN_UID"

	# F401：dry-run 不修改系统状态
	if run_case_log F401 bash "$MIGRATE_SH" --dry-run "${MIGRATE_ARGS[@]}" &&
		[[ ! -e /var/lib/proxytool/main && ! -e /var/lib/proxytool/backup && ! -e /var/lib/proxytool-migration/independent.json ]]; then
		record F401 PASS "dry-run 未创建目标目录与迁移状态文件"
	else
		record F401 FAIL "详见 $OUT_DIR/F401.log"
	fi

	# F409a：已有目标目录时明确拒绝，且不删除原有哨兵文件
	mkdir -p /var/lib/proxytool/main
	echo "sentinel" >/var/lib/proxytool/main/keep.me
	if ! run_case_log F409a bash "$MIGRATE_SH" "${MIGRATE_ARGS[@]}" &&
		grep -q "目标路径已存在，拒绝覆盖" "$OUT_DIR/F409a.log" &&
		[[ "$(cat /var/lib/proxytool/main/keep.me 2>/dev/null)" == "sentinel" ]]; then
		record F409a PASS "已有目标目录拒绝迁移且未损坏哨兵文件"
	else
		record F409a FAIL "详见 $OUT_DIR/F409a.log"
	fi
	rm -rf /var/lib/proxytool/main

	# F409c：已有 tmpfiles.d 配置时明确拒绝，且不覆盖原有哨兵文件
	printf '# sentinel-tmpfiles\n' >/etc/tmpfiles.d/proxytool-main.conf
	if ! run_case_log F409c bash "$MIGRATE_SH" "${MIGRATE_ARGS[@]}" &&
		grep -q "目标路径已存在，拒绝覆盖" "$OUT_DIR/F409c.log" &&
		grep -q "proxytool-main.conf" "$OUT_DIR/F409c.log" &&
		[[ "$(cat /etc/tmpfiles.d/proxytool-main.conf 2>/dev/null)" == "# sentinel-tmpfiles" ]]; then
		record F409c PASS "已有 tmpfiles.d 配置拒绝迁移且未损坏哨兵文件"
	else
		record F409c FAIL "详见 $OUT_DIR/F409c.log"
	fi
	rm -f /etc/tmpfiles.d/proxytool-main.conf

	# F403：向旧 subs.json 临时注入未授权主机，触发部分导入失败并自动回滚
	ORIG_SYS_SUBS_BAK="$OUT_DIR/old-sys-subs.json.bak"
	cp -a "$OLD_SYS_SUBS" "$ORIG_SYS_SUBS_BAK"
	python3 - "$OLD_SYS_SUBS" <<'PY'
import json, sys
p = sys.argv[1]
data = json.load(open(p, encoding="utf-8"))
data.append({"name": "f403-evil", "url": "git+ssh://git@evil.example/u/r.git#main:x.txt"})
with open(p, "w", encoding="utf-8") as fh:
    json.dump(data, fh)
PY
	INJECTED_SUBS_SHA="$(sha256sum "$OLD_SYS_SUBS" | awk '{print $1}')"
	F403_RC=0
	run_case_log F403 bash "$MIGRATE_SH" "${MIGRATE_ARGS[@]}" || F403_RC=$?
	F403_SUBS_AFTER_SHA="$(sha256sum "$OLD_SYS_SUBS" 2>/dev/null | awk '{print $1}' || true)"
	cp -a "$ORIG_SYS_SUBS_BAK" "$OLD_SYS_SUBS"
	ORIG_SYS_SUBS_BAK=""
	F403_AFTER_SNAP="$OUT_DIR/legacy-after-f403.json"
	if ((F403_RC != 0)) &&
		[[ "$F403_SUBS_AFTER_SHA" == "$INJECTED_SUBS_SHA" ]] &&
		f4_assert_f403_fault_log "$OUT_DIR/F403.log" >>"$OUT_DIR/F403.log" 2>&1 &&
		python3 -c 'import json; assert json.load(open("/var/lib/proxytool-migration/independent.json"))["status"] == "rolled_back"' >>"$OUT_DIR/F403.log" 2>&1 &&
		f4_capture_legacy_snapshot "$F403_AFTER_SNAP" "$LOGIN_USER" "$LOGIN_HOME" "$LOGIN_UID" >>"$OUT_DIR/F403.log" 2>&1 &&
		f4_verify_legacy_restored "$PRE_SNAP" "$F403_AFTER_SNAP" >>"$OUT_DIR/F403.log" 2>&1; then
		record F403 PASS "故障注入命中预期失败，自动回滚后旧单元/配置/数据/enabled/active 均恢复且无残留"
	else
		record F403 FAIL "详见 $OUT_DIR/F403.log"
	fi

	# F402：完整迁移（含 tmpfiles.d、运行目录 2750、零 capability 与沙箱地址族契约）
	BACKUP_DIR=""
	if run_case_log F402 bash "$MIGRATE_SH" "${MIGRATE_ARGS[@]}" &&
		[[ "$(systemctl is-active proxytool-server@main.service)" == "active" ]] &&
		[[ "$(systemctl is-active proxytool-server@backup.service)" == "active" ]] &&
		python3 -c '
import sqlite3
for p in ("/var/lib/proxytool/main/data/state.db", "/var/lib/proxytool/backup/data/state.db"):
    c = sqlite3.connect(p)
    v = c.execute("PRAGMA user_version").fetchone()[0]
    c.close()
    assert v == 5, (p, v)
' >>"$OUT_DIR/F402.log" 2>&1 &&
		bash -c '
set -euo pipefail
source "$1"
for server in main backup; do
    f4_assert_tmpfiles_and_rundir "$server" "/run/proxytool/$server" "/etc/tmpfiles.d/proxytool-$server.conf" "proxytool-$server" "proxytool-client"
    unit="proxytool-server@$server.service"
    pid="$(systemctl show "$unit" -p MainPID --value)"
    props="$(systemctl show "$unit" -p RestrictAddressFamilies -p NoNewPrivileges -p UMask)"
    f4_assert_server_sandbox "$pid" "$props"
done
' _ "$SCRIPT_SELF" >>"$OUT_DIR/F402.log" 2>&1; then
		BACKUP_DIR="$(python3 -c 'import json; print(json.load(open("/var/lib/proxytool-migration/independent.json"))["backup_dir"])')"
		record F402 PASS "完整迁移通过，main/backup active、DB 为 v5，且 tmpfiles.d/2750/零 capability/沙箱属性均符合契约，backup_dir=$BACKUP_DIR"
	else
		record F402 FAIL "详见 $OUT_DIR/F402.log"
		write_summary
		exit 1
	fi

	# F409b：重复迁移明确拒绝
	if ! run_case_log F409b bash "$MIGRATE_SH" "${MIGRATE_ARGS[@]}" &&
		grep -q "拒绝重复迁移" "$OUT_DIR/F409b.log" &&
		[[ "$(systemctl is-active proxytool-server@main.service)" == "active" ]] &&
		[[ "$(systemctl is-active proxytool-server@backup.service)" == "active" ]]; then
		record F409b PASS "重复迁移被拒绝且 main/backup 现役服务不受影响"
	else
		record F409b FAIL "详见 $OUT_DIR/F409b.log"
	fi

	# F405：跨部署权限隔离、运行目录 2750 与非授权 UID 实际 RPC 拒绝
	if run_case_log F405 bash -c '
set -euo pipefail
source "$1"
LOGIN_USER="$2"
LOGIN_HOME="$3"

for server in main backup; do
    f4_assert_tmpfiles_and_rundir "$server" "/run/proxytool/$server" "/etc/tmpfiles.d/proxytool-$server.conf" "proxytool-$server" "proxytool-client"
done
f4_assert_user_isolated_from_groups proxytool-main proxytool-client proxytool-backup
f4_assert_user_isolated_from_groups proxytool-backup proxytool-client proxytool-main
f4_assert_user_isolated_from_groups nobody proxytool-client proxytool-main proxytool-backup

f4_assert_unauthorized_access_denied /run/proxytool/backup/server.sock /var/lib/proxytool/backup/data/state.db proxytool-main proxytool-main
f4_assert_unauthorized_access_denied /run/proxytool/main/server.sock /var/lib/proxytool/main/data/state.db proxytool-backup proxytool-backup
for server in main backup; do
    f4_assert_unauthorized_access_denied "/run/proxytool/$server/server.sock" "/var/lib/proxytool/$server/data/state.db" "nobody->$server" nobody
done

runuser -u "$LOGIN_USER" -- env HOME="$LOGIN_HOME" /usr/local/bin/proxytool --server main status >/dev/null
runuser -u "$LOGIN_USER" -- env HOME="$LOGIN_HOME" /usr/local/bin/proxytool --server backup status >/dev/null
runuser -u "$LOGIN_USER" -- python3 -c "
for d in (\"/var/lib/proxytool/main/data\", \"/var/lib/proxytool/backup/data\"):
    try: open(d + \"/state.db\", \"rb\")
    except PermissionError: pass
    else: raise SystemExit(\"普通成员不应读取 \" + d + \"/state.db\")
"
' _ "$SCRIPT_SELF" "$LOGIN_USER" "$LOGIN_HOME"; then
		record F405 PASS "运行目录 2750、跨部署隔离、非授权 UID（nobody）RPC 拒绝与普通成员免 sudo RPC 均通过"
	else
		record F405 FAIL "详见 $OUT_DIR/F405.log"
	fi

	# F408-http：main 与 backup 均通过各自 Server 完成真实本地 HTTP 订阅刷新并写入各自数据库
	F408_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
	python3 - "$F408_PORT" >"$OUT_DIR/f408-http.log" 2>&1 <<'PY' &
import http.server, sys
port = int(sys.argv[1])
ROUTES = {
    "/main.txt": b"vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443#f408-main-node\n",
    "/backup.txt": b"vless://22222222-2222-2222-2222-222222222222@198.51.100.2:443#f408-backup-node\n",
}
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = ROUTES.get(self.path)
        if body is None:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args): pass
http.server.HTTPServer(("127.0.0.1", port), H).serve_forever()
PY
	HTTP_PID=$!
	sleep 0.3
	# F408-http：独立 bash 子进程执行以保证 set -euo pipefail 不被父 shell 的 if 上下文屏蔽
	if run_case_log F408-http bash -c '
set -euo pipefail
source "$1"
LOGIN_USER="$2"
LOGIN_HOME="$3"
F408_PORT="$4"
trap "runuser -u \"$LOGIN_USER\" -- env HOME=\"$LOGIN_HOME\" /usr/local/bin/proxytool --server main sub remove f408-local-main >/dev/null 2>&1 || true; runuser -u \"$LOGIN_USER\" -- env HOME=\"$LOGIN_HOME\" /usr/local/bin/proxytool --server backup sub remove f408-local-backup >/dev/null 2>&1 || true" EXIT

runuser -u "$LOGIN_USER" -- env HOME="$LOGIN_HOME" /usr/local/bin/proxytool --server main sub add f408-local-main "http://127.0.0.1:${F408_PORT}/main.txt"
runuser -u "$LOGIN_USER" -- env HOME="$LOGIN_HOME" /usr/local/bin/proxytool --server main sub update --name f408-local-main
main_list="$(runuser -u "$LOGIN_USER" -- env HOME="$LOGIN_HOME" /usr/local/bin/proxytool --server main list --json)"
f4_assert_sub_node_in_db /var/lib/proxytool/main/data/state.db f408-local-main 198.51.100.1 443 198.51.100.2 "$main_list"

runuser -u "$LOGIN_USER" -- env HOME="$LOGIN_HOME" /usr/local/bin/proxytool --server backup sub add f408-local-backup "http://127.0.0.1:${F408_PORT}/backup.txt"
runuser -u "$LOGIN_USER" -- env HOME="$LOGIN_HOME" /usr/local/bin/proxytool --server backup sub update --name f408-local-backup
backup_list="$(runuser -u "$LOGIN_USER" -- env HOME="$LOGIN_HOME" /usr/local/bin/proxytool --server backup list --json)"
f4_assert_sub_node_in_db /var/lib/proxytool/backup/data/state.db f408-local-backup 198.51.100.2 443 198.51.100.1 "$backup_list"

runuser -u "$LOGIN_USER" -- env HOME="$LOGIN_HOME" /usr/local/bin/proxytool --server main sub remove f408-local-main
runuser -u "$LOGIN_USER" -- env HOME="$LOGIN_HOME" /usr/local/bin/proxytool --server backup sub remove f408-local-backup
trap - EXIT
' _ "$SCRIPT_SELF" "$LOGIN_USER" "$LOGIN_HOME" "$F408_PORT"; then
		record F408-http PASS "main 与 backup 均通过各自 Server 完成本地 HTTP 订阅刷新并写入各自数据库"
	else
		record F408-http FAIL "详见 $OUT_DIR/F408-http.log"
	fi
	kill "$HTTP_PID" >/dev/null 2>&1 || true
	wait "$HTTP_PID" >/dev/null 2>&1 || true
	HTTP_PID=""

	# F408-git-ssh：默认不再复制个人 SSH 私钥；本地 HTTP 刷新不代表 git+ssh 通过，无外网环境明确标记 NOT_TESTED
	if [[ ! -e /var/lib/proxytool/backup/.ssh/clone_key ]]; then
		record F408-git-ssh NOT_TESTED "未配置 backup clone_key（默认不复制个人私钥，符合 ADR-0006）；无外网未执行真实 git+ssh 订阅刷新，不得视为 PASS"
	elif run_case_log F408-git-ssh runuser -u proxytool-backup -- ssh-keygen -y -P "" -f /var/lib/proxytool/backup/.ssh/clone_key; then
		record F408-git-ssh NOT_TESTED "仅验证显式 clone_key 非交互可读；无外网未执行真实 git+ssh 订阅刷新，不得视为 PASS"
	else
		record F408-git-ssh FAIL "backup clone_key 不可非交互读取，详见 $OUT_DIR/F408-git-ssh.log"
	fi

	# F407：systemd SIGKILL 崩溃恢复（崩溃前持久与临时均真实就绪；崩溃后持久保持原 PID/starttime/就绪，临时消失且不复活）
	# F407：独立 bash 子进程执行以保证 set -euo pipefail 不被父 shell 的 if 上下文屏蔽
	if run_case_log F407 bash -c '
set -euo pipefail
source "$1"
LOGIN_USER="$2"
LOGIN_HOME="$3"
eph_port="$(python3 -c '\''
import socket
for p in range(20000, 45000):
    if p in (10808, 11808):
        continue
    s1 = socket.socket()
    s2 = socket.socket()
    try:
        s1.bind(("127.0.0.1", p))
        s2.bind(("127.0.0.1", p + 10000))
        print(p)
        break
    except OSError:
        continue
    finally:
        s1.close()
        s2.close()
else:
    raise SystemExit("未找到可用临时端口")
'\'')"
old_main_pid="$(systemctl show proxytool-server@main.service -p MainPID --value)"
[[ "$old_main_pid" =~ ^[0-9]+$ && "$old_main_pid" -gt 0 ]] || {
    echo "崩溃前 MainPID 非法：$old_main_pid" >&2
    exit 1
}
# 严禁吞掉临时 Proxy 启动失败；前置条件不成立直接判定 FAIL
runuser -u "$LOGIN_USER" -- env HOME="$LOGIN_HOME" /usr/local/bin/proxytool --server main run --port "$eph_port"
pre_list="$(runuser -u "$LOGIN_USER" -- env HOME="$LOGIN_HOME" /usr/local/bin/proxytool --server main proxy list --json)"
echo "=== PRE ==="
echo "$pre_list"
pre_json="$(f4_assert_crash_pre "$pre_list" "$eph_port")"
echo "PRE_CHECK=$pre_json"

kill -9 "$old_main_pid"
new_pid="0"
for _ in $(seq 1 60); do
    new_pid="$(systemctl show proxytool-server@main.service -p MainPID --value)"
    if [[ "$new_pid" != "0" && "$new_pid" != "$old_main_pid" && "$(systemctl is-active proxytool-server@main.service)" == "active" ]]; then
        break
    fi
    sleep 0.5
done
[[ "$new_pid" != "0" && "$new_pid" != "$old_main_pid" && "$(systemctl is-active proxytool-server@main.service)" == "active" ]] || {
    echo "SIGKILL 后 systemd 未恢复 active 或 MainPID 未切换（old=$old_main_pid new=$new_pid）" >&2
    exit 1
}

settled=0
after_list="[]"
for _ in $(seq 1 60); do
    after_list="$(runuser -u "$LOGIN_USER" -- env HOME="$LOGIN_HOME" /usr/local/bin/proxytool --server main proxy list --json)"
    if f4_assert_crash_post "$pre_json" "$after_list" >/dev/null 2>&1; then
        settled=1
        break
    fi
    sleep 0.5
done
echo "=== POST ==="
echo "$after_list"
((settled)) || f4_assert_crash_post "$pre_json" "$after_list"
' _ "$SCRIPT_SELF" "$LOGIN_USER" "$LOGIN_HOME"; then
		record F407 PASS "崩溃前持久与临时均真实就绪；SIGKILL 重启后持久保持原 PID/starttime/就绪，临时进程消失且未复活"
	else
		record F407 FAIL "详见 $OUT_DIR/F407.log"
	fi

	# F406：systemd 正常停止无残留 sing-box
	if run_case_log F406 bash -c '
set -euo pipefail
systemctl stop proxytool-server@main.service
sleep 0.5
if pgrep -u proxytool-main sing-box >/dev/null 2>&1; then
    pgrep -a -u proxytool-main sing-box
    exit 1
fi
'; then
		record F406 PASS "systemctl stop 后 proxytool-main 无残留 sing-box"
	else
		record F406 FAIL "详见 $OUT_DIR/F406.log"
	fi

	# F404：主动回滚（独立核对迁移前快照与回滚后状态，不依赖迁移脚本自身报告）
	F404_AFTER_SNAP="$OUT_DIR/legacy-after-f404.json"
	if [[ -n "$BACKUP_DIR" ]] &&
		run_case_log F404 bash "$MIGRATE_SH" --rollback --backup-dir "$BACKUP_DIR" &&
		f4_capture_legacy_snapshot "$F404_AFTER_SNAP" "$LOGIN_USER" "$LOGIN_HOME" "$LOGIN_UID" >>"$OUT_DIR/F404.log" 2>&1 &&
		f4_verify_legacy_restored "$PRE_SNAP" "$F404_AFTER_SNAP" >>"$OUT_DIR/F404.log" 2>&1; then
		record F404 PASS "主动回滚后独立核对旧单元/配置/数据/enabled/active 均与迁移前快照一致且无残留"
	else
		record F404 FAIL "详见 $OUT_DIR/F404.log"
	fi

	write_summary
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
	main "$@"
fi
