#!/usr/bin/env bash
# F401-F409 root 级隔离验收脚本（仅限独立 Fedora 虚拟机/测试机执行，严禁在生产宿主机运行）
#
# 用法：
#   sudo scripts/verify-f4-root.sh --i-am-isolated-test-host \
#     --server-binary target/release/proxytool-server \
#     --cli-binary target/release/proxytool \
#     --sing-box /path/to/sing-box \
#     --login-user <普通测试用户> \
#     [--out-dir /tmp/proxytool-f4-report-<ts>]
#
# 输出：<out-dir>/summary.json 与各用例日志；任一用例失败会记录在 summary.json 并返回非零。
set -euo pipefail

CONFIRMED_ISOLATED=0
SERVER_BIN=""
CLI_BIN=""
SING_BOX=""
LOGIN_USER=""
OUT_DIR=""

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(dirname "$SCRIPT_DIR")"
MIGRATE_SH="$REPO_ROOT/deploy/scripts/migrate-systemd.sh"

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

[[ $(id -u) -eq 0 ]] || { echo "错误：请使用 sudo 在隔离测试机上运行" >&2; exit 1; }
((CONFIRMED_ISOLATED)) || { echo "错误：必须显式传入 --i-am-isolated-test-host" >&2; exit 1; }
[[ -x "$SERVER_BIN" && -x "$CLI_BIN" && -x "$SING_BOX" && -n "$LOGIN_USER" ]] || {
	usage
	exit 1
}
id -u "$LOGIN_USER" >/dev/null 2>&1 || { echo "错误：用户不存在：$LOGIN_USER" >&2; exit 1; }

OUT_DIR="${OUT_DIR:-/tmp/proxytool-f4-report-$(date +%Y%m%d-%H%M%S)}"
mkdir -p "$OUT_DIR"
chmod 0700 "$OUT_DIR"
RESULTS_TSV="$OUT_DIR/results.tsv"
: >"$RESULTS_TSV"

LOGIN_HOME="$(getent passwd "$LOGIN_USER" | cut -d: -f6)"
OLD_SYS_SUBS="/var/lib/proxytool/config/subs.json"

record() {
	local id="$1" status="$2" note="$3"
	printf '%s\t%s\t%s\n' "$id" "$status" "$note" >>"$RESULTS_TSV"
	printf '[%s] %s - %s\n' "$id" "$status" "$note"
}

run_case_log() {
	local id="$1"
	shift
	"$@" >"$OUT_DIR/$id.log" 2>&1
}

write_summary() {
	python3 - "$RESULTS_TSV" "$OUT_DIR/summary.json" "$SERVER_BIN" "$CLI_BIN" <<'PY'
import hashlib, json, subprocess, sys
tsv, out, sbin, cbin = sys.argv[1:5]
def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()
cases = []
failed = 0
with open(tsv, encoding="utf-8") as fh:
    for line in fh:
        parts = line.rstrip("\n").split("\t", 2)
        if len(parts) != 3:
            continue
        cases.append({"id": parts[0], "status": parts[1], "note": parts[2]})
        if parts[1] != "PASS":
            failed += 1
summary = {
    "server_sha256": sha(sbin),
    "cli_sha256": sha(cbin),
    "passed": sum(1 for c in cases if c["status"] == "PASS"),
    "failed": failed,
    "cases": cases,
}
with open(out, "w", encoding="utf-8") as fh:
    json.dump(summary, fh, ensure_ascii=False, indent=2)
    fh.write("\n")
print(f"报告已写入：{out}（通过 {summary['passed']}，失败 {failed}）")
raise SystemExit(1 if failed else 0)
PY
}

MIGRATE_ARGS=(
	--server-binary "$SERVER_BIN"
	--cli-binary "$CLI_BIN"
	--sing-box "$SING_BOX"
	--login-user "$LOGIN_USER"
)

# 确认 F401/F409 不会误触真实旧环境之外的已有独立部署
if [[ -e /var/lib/proxytool/main || -e /var/lib/proxytool/backup ]]; then
	echo "错误：测试机已存在 /var/lib/proxytool/{main,backup}，请先使用干净 VM 快照运行" >&2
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
	[[ "$(cat /var/lib/proxytool/main/keep.me 2>/dev/null)" == "sentinel" ]]; then
	record F409a PASS "已有目标目录拒绝迁移且未损坏哨兵文件"
else
	record F409a FAIL "详见 $OUT_DIR/F409a.log"
fi
rm -rf /var/lib/proxytool/main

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
if ! run_case_log F403 bash "$MIGRATE_SH" "${MIGRATE_ARGS[@]}" &&
	[[ ! -e /var/lib/proxytool/main && ! -e /var/lib/proxytool/backup ]] &&
	python3 -c 'import json; assert json.load(open("/var/lib/proxytool-migration/independent.json"))["status"] == "rolled_back"'; then
	record F403 PASS "部分导入失败已自动回滚且无半迁移目录"
else
	record F403 FAIL "详见 $OUT_DIR/F403.log"
fi
cp -a "$ORIG_SYS_SUBS_BAK" "$OLD_SYS_SUBS"
ORIG_SYS_SUBS_BAK=""

# F402：完整迁移
BACKUP_DIR=""
if run_case_log F402 bash "$MIGRATE_SH" "${MIGRATE_ARGS[@]}"; then
	BACKUP_DIR="$(python3 -c 'import json; print(json.load(open("/var/lib/proxytool-migration/independent.json"))["backup_dir"])')"
	record F402 PASS "完整迁移通过，backup_dir=$BACKUP_DIR"
else
	record F402 FAIL "详见 $OUT_DIR/F402.log"
	write_summary
	exit 1
fi

# F409b：重复迁移明确拒绝
if ! run_case_log F409b bash "$MIGRATE_SH" "${MIGRATE_ARGS[@]}" &&
	[[ "$(systemctl is-active proxytool-server@main.service)" == "active" ]]; then
	record F409b PASS "重复迁移被拒绝且现役服务不受影响"
else
	record F409b FAIL "详见 $OUT_DIR/F409b.log"
fi

# F405：跨部署权限隔离
if run_case_log F405 bash -c '
set -euo pipefail
runuser -u proxytool-main -- python3 -c "
import socket
for p in (\"/run/proxytool/backup/server.sock\",):
    s = socket.socket(socket.AF_UNIX)
    try: s.connect(p)
    except PermissionError: pass
    else: raise SystemExit(\"proxytool-main 不应连上 backup socket\")
for d in (\"/var/lib/proxytool/backup/data\",):
    try: open(d + \"/state.db\", \"rb\")
    except PermissionError: pass
    else: raise SystemExit(\"proxytool-main 不应读取 backup db\")
"
runuser -u proxytool-backup -- python3 -c "
import socket
s = socket.socket(socket.AF_UNIX)
try: s.connect(\"/run/proxytool/main/server.sock\")
except PermissionError: pass
else: raise SystemExit(\"proxytool-backup 不应连上 main socket\")
try: open(\"/var/lib/proxytool/main/data/state.db\", \"rb\")
except PermissionError: pass
else: raise SystemExit(\"proxytool-backup 不应读取 main db\")
"
runuser -u "'"$LOGIN_USER"'" -- env HOME="'"$LOGIN_HOME"'" /usr/local/bin/proxytool --server main status >/dev/null
runuser -u "'"$LOGIN_USER"'" -- env HOME="'"$LOGIN_HOME"'" /usr/local/bin/proxytool --server backup status >/dev/null
runuser -u "'"$LOGIN_USER"'" -- python3 -c "
for d in (\"/var/lib/proxytool/main/data\", \"/var/lib/proxytool/backup/data\"):
    try: open(d + \"/state.db\", \"rb\")
    except PermissionError: pass
    else: raise SystemExit(\"普通成员不应读取 \" + d + \"/state.db\")
"
'; then
	record F405 PASS "跨部署 Socket/数据隔离与普通成员免 sudo RPC 均通过"
else
	record F405 FAIL "详见 $OUT_DIR/F405.log"
fi

# F408：目标 UID 凭据可用性与实际订阅刷新（本地 HTTP 订阅 + RFC 5737 示例节点）
F408_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
python3 - "$F408_PORT" >"$OUT_DIR/f408-http.log" 2>&1 <<'PY' &
import http.server, sys
port = int(sys.argv[1])
BODY = b"vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443#f408-node\n"
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", str(len(BODY)))
        self.end_headers()
        self.wfile.write(BODY)
    def log_message(self, *args): pass
http.server.HTTPServer(("127.0.0.1", port), H).serve_forever()
PY
HTTP_PID=$!
sleep 0.3
if run_case_log F408 bash -c '
set -euo pipefail
runuser -u proxytool-backup -- ssh-keygen -y -P "" -f /var/lib/proxytool/backup/.ssh/clone_key >/dev/null
runuser -u "'"$LOGIN_USER"'" -- env HOME="'"$LOGIN_HOME"'" /usr/local/bin/proxytool --server main sub add f408-local "http://127.0.0.1:'"$F408_PORT"'/sub.txt"
runuser -u "'"$LOGIN_USER"'" -- env HOME="'"$LOGIN_HOME"'" /usr/local/bin/proxytool --server main sub update --name f408-local
runuser -u "'"$LOGIN_USER"'" -- env HOME="'"$LOGIN_HOME"'" /usr/local/bin/proxytool --server main list --json | grep -q "198.51.100.1"
runuser -u "'"$LOGIN_USER"'" -- env HOME="'"$LOGIN_HOME"'" /usr/local/bin/proxytool --server main sub remove f408-local
'; then
	record F408 PASS "clone_key 非交互可用且 main 实际完成本地订阅刷新与删除"
else
	record F408 FAIL "详见 $OUT_DIR/F408.log"
fi
kill "$HTTP_PID" >/dev/null 2>&1 || true
wait "$HTTP_PID" >/dev/null 2>&1 || true
HTTP_PID=""

# F407：systemd SIGKILL 崩溃恢复（若存在运行中 persistent 则核实原 PID 接管；并验证 ephemeral 被回收）
if run_case_log F407 bash -c '
set -euo pipefail
EPH_PORT="$(python3 -c "import socket
for _ in range(50):
    s=socket.socket(); s.bind((\"127.0.0.1\",0)); p=s.getsockname()[1]; s.close()
    if 20000<=p<=45000: print(p); break")"
OLD_MAIN_PID="$(systemctl show proxytool-server@main.service -p MainPID --value)"
BEFORE_PERSIST="$(runuser -u "'"$LOGIN_USER"'" -- env HOME="'"$LOGIN_HOME"'" /usr/local/bin/proxytool --server main proxy list --json | python3 -c "import json,sys; rows=json.load(sys.stdin); r=[x[\"running\"][\"pid\"] for x in rows if x[\"name\"]==\"default\" and x.get(\"running\")]; print(r[0] if r else 0)")"
runuser -u "'"$LOGIN_USER"'" -- env HOME="'"$LOGIN_HOME"'" /usr/local/bin/proxytool --server main run --port "$EPH_PORT" || true
kill -9 "$OLD_MAIN_PID"
for _ in $(seq 1 60); do
    NEW_PID="$(systemctl show proxytool-server@main.service -p MainPID --value)"
    if [[ "$NEW_PID" != "0" && "$NEW_PID" != "$OLD_MAIN_PID" && "$(systemctl is-active proxytool-server@main.service)" == "active" ]]; then
        break
    fi
    sleep 0.5
done
[[ "$(systemctl is-active proxytool-server@main.service)" == "active" ]]
AFTER_JSON="$(runuser -u "'"$LOGIN_USER"'" -- env HOME="'"$LOGIN_HOME"'" /usr/local/bin/proxytool --server main proxy list --json)"
echo "$AFTER_JSON"
python3 - "$BEFORE_PERSIST" "$AFTER_JSON" <<PY
import json, sys
before = int(sys.argv[1])
rows = json.loads(sys.argv[2])
if any(x["kind"] == "ephemeral" for x in rows):
    raise SystemExit("ephemeral Proxy 不应在崩溃重启后复活")
if before > 0:
    hit = [x for x in rows if x["name"] == "default" and x.get("running") and int(x["running"]["pid"]) == before]
    if not hit:
        raise SystemExit(f"persistent default 未接管原 PID {before}")
PY
'; then
	record F407 PASS "SIGKILL 后 systemd 自动重启，ephemeral 回收且 persistent（若有）保持原 PID"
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

# F404：主动回滚
if [[ -n "$BACKUP_DIR" ]] &&
	run_case_log F404 bash "$MIGRATE_SH" --rollback --backup-dir "$BACKUP_DIR" &&
	[[ ! -e /var/lib/proxytool/main && ! -e /var/lib/proxytool/backup ]]; then
	record F404 PASS "主动回滚完成且旧部署恢复"
else
	record F404 FAIL "详见 $OUT_DIR/F404.log"
fi

write_summary
