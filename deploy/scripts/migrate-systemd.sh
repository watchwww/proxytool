#!/usr/bin/env bash
# 将旧双实例部署迁移为独立 Server 架构：
#   旧系统级 10808（proxytool-server.service + proxytool.service）
#     -> proxytool-server@main.service + 持久 Proxy default :10808
#   旧用户级 11808（用户级 proxytool-server.service + proxytool.service）
#     -> proxytool-server@backup.service + 持久 Proxy default :11808
#
# 用法：
#   sudo deploy/scripts/migrate-systemd.sh --dry-run [选项]
#   sudo deploy/scripts/migrate-systemd.sh [选项]
#   sudo deploy/scripts/migrate-systemd.sh --rollback [--backup-dir <dir>]
#
# 说明：
# - 迁移前需已构建 proxytool-server 与 proxytool（默认取 target/release）。
# - 旧数据目录保留不动；一致性备份位于 /var/backups/proxytool-<时间戳>（root 0700）。
# - 遵守 ADR-0006：不再默认复制登录用户个人 SSH 私钥；仅在显式传入 --login-key <只读 Deploy Key> 时
#   才复制到 /var/lib/proxytool/backup/.ssh/clone_key（0600）。
# - 迁移后新 TUN 服务默认不启用（disabled/inactive）；若旧 TUN 曾启用/运行会明确提示状态变化。
set -euo pipefail

ROLLBACK_ARMED=0
DRY_RUN=0
MODE=""
LOGIN_USER_ARG=""
LOGIN_HOME_ARG=""
LOGIN_KEY_ARG=""
SERVER_BINARY_ARG=""
CLI_BINARY_ARG=""
SING_BOX_ARG=""
ROLLBACK_BACKUP_DIR=""
WORKDIR=""
BACKUP_DIR=""
BACKUP_DIR_CREATED=0
STATE_DIR_EXISTED=0
STATE_SNAPSHOT_TAKEN=0
STATE_BEFORE_EXISTED=0

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "$SCRIPT_DIR/lib.sh"

usage() {
	cat <<'USAGE'
用法：
  sudo deploy/scripts/migrate-systemd.sh [选项]
      停止旧 system/user 服务并确认无写入者，生成含 WAL 的一致性备份，
      迁移为 main/backup 独立部署，创建并启用持久 Proxy default（10808/11808），
      安装新 TUN 单元但不启用。任一步失败自动回滚。

  sudo deploy/scripts/migrate-systemd.sh --dry-run [选项]
      只校验并显示迁移计划，不修改系统状态。

  sudo deploy/scripts/migrate-systemd.sh --rollback [--backup-dir <dir>]
      按状态文件/备份恢复旧单元、旧配置数据、旧 TUN 与迁移前 enabled/active 状态。

选项：
  --server-binary <path>  proxytool-server 二进制（默认 target/release/proxytool-server）
  --cli-binary <path>     proxytool CLI 二进制（默认 target/release/proxytool）
  --sing-box <path>       sing-box 二进制（默认探测旧部署/登录用户路径）
  --login-user <user>     原 11808 登录用户（默认 SUDO_USER；dry-run 可由当前用户推断）
  --login-home <dir>      覆盖登录用户 home（主要用于隔离测试）
  --login-key <path>      可选：显式指定 backup 使用的单仓库只读 Deploy Key（不再默认复制个人私钥）
  --backup-dir <dir>      仅回滚时使用：从指定备份目录读取状态
  -h, --help              显示本帮助
USAGE
}

while [[ $# -gt 0 ]]; do
	case "$1" in
	--dry-run)
		DRY_RUN=1
		shift
		;;
	--rollback)
		[[ -z "$MODE" ]] || fail "只能指定一个操作模式"
		MODE="rollback"
		shift
		;;
	--server-binary)
		SERVER_BINARY_ARG="${2:?--server-binary 需要参数}"
		shift 2
		;;
	--cli-binary)
		CLI_BINARY_ARG="${2:?--cli-binary 需要参数}"
		shift 2
		;;
	--sing-box)
		SING_BOX_ARG="${2:?--sing-box 需要参数}"
		shift 2
		;;
	--login-user)
		LOGIN_USER_ARG="${2:?--login-user 需要参数}"
		shift 2
		;;
	--login-home)
		LOGIN_HOME_ARG="${2:?--login-home 需要参数}"
		shift 2
		;;
	--login-key)
		LOGIN_KEY_ARG="${2:?--login-key 需要参数}"
		shift 2
		;;
	--backup-dir)
		ROLLBACK_BACKUP_DIR="${2:?--backup-dir 需要参数}"
		shift 2
		;;
	-h | --help)
		usage
		exit 0
		;;
	*)
		fail "未知参数：$1（使用 --help 查看用法）"
		;;
	esac
done

if ((DRY_RUN)) && [[ "$MODE" == "rollback" ]]; then
	fail "--dry-run 与 --rollback 不能同时使用"
fi
if [[ -n "$ROLLBACK_BACKUP_DIR" && "$MODE" != "rollback" ]]; then
	fail "--backup-dir 只能与 --rollback 一起使用"
fi
if [[ "$MODE" == "rollback" && ( -n "$SERVER_BINARY_ARG" || -n "$CLI_BINARY_ARG" || -n "$SING_BOX_ARG" || -n "$LOGIN_KEY_ARG" ) ]]; then
	fail "--rollback 不接受二进制/SSH key 参数"
fi

STATE_DIR="$ROOT/var/lib/proxytool-migration"
STATE_FILE="$STATE_DIR/independent.json"
LOCK_FILE="$STATE_DIR/independent.lock"
BACKUP_ROOT="$ROOT/var/backups"

# 旧系统级部署路径
OLD_SYS_CONFIG="$STATE_ROOT/config"
OLD_SYS_DATA="$STATE_ROOT/data"
OLD_SYS_SSH="$STATE_ROOT/.ssh"
OLD_SYS_DB="$OLD_SYS_DATA/state.db"
OLD_SYS_SUBS="$OLD_SYS_CONFIG/subs.json"
OLD_SYS_CONFIG_TOML="$OLD_SYS_CONFIG/config.toml"
OLD_SYS_UNIT="$SYSTEMD_UNIT_DIR/proxytool-server.service"
OLD_PROXY_UNIT="$SYSTEMD_UNIT_DIR/proxytool.service"
OLD_TUN_UNIT="$SYSTEMD_UNIT_DIR/proxytool-tun.service"

# 旧用户级部署路径（resolve_login_user 后补全）
LOGIN_USER=""
LOGIN_HOME=""
LOGIN_UID=""
LOGIN_GID=""
OLD_USER_CONFIG=""
OLD_USER_DATA=""
OLD_USER_DB=""
OLD_USER_SUBS=""
OLD_USER_CONFIG_TOML=""
OLD_USER_UNIT_DIR=""
OLD_USER_UNIT="$OLD_USER_UNIT_DIR/proxytool-server.service"
OLD_USER_PROXY_UNIT="$OLD_USER_UNIT_DIR/proxytool.service"

# 新部署路径
MAIN_BASE="$STATE_ROOT/main"
MAIN_DATA="$MAIN_BASE/data"
MAIN_SSH="$MAIN_BASE/.ssh"
MAIN_USER="$(server_user main)"
MAIN_GROUP="$MAIN_USER"
MAIN_BIN_DIR="$LIBEXEC_ROOT/main"
MAIN_UNIT="proxytool-server@main.service"
BACKUP_BASE="$STATE_ROOT/backup"
BACKUP_DATA="$BACKUP_BASE/data"
BACKUP_SSH="$BACKUP_BASE/.ssh"
BACKUP_USER="$(server_user backup)"
BACKUP_GROUP="$BACKUP_USER"
BACKUP_BIN_DIR="$LIBEXEC_ROOT/backup"
BACKUP_UNIT="proxytool-server@backup.service"

SERVER_BINARY=""
CLI_BINARY=""
SING_BOX_SRC=""
NEW_TEMPLATE_EXISTED=0
NEW_CLI_EXISTED=0

cleanup() {
	local rc=$?
	trap - EXIT
	set +e
	if ((rc != 0 && ROLLBACK_ARMED)); then
		echo "迁移失败，开始自动回滚..." >&2
		if do_rollback; then
			state_set status str "rolled_back" >/dev/null 2>&1 || true
			echo "自动回滚完成；原旧部署已恢复（详见上方日志）" >&2
		else
			state_set status str "rollback_failed" >/dev/null 2>&1 || true
			echo "自动回滚未完全成功，状态标记 rollback_failed；修复后可执行：sudo $0 --rollback" >&2
		fi
	elif ((rc != 0)); then
		# 尚未进入自动回滚阶段：清理本次新建的半成品备份与半写入状态，避免遗留假迁移痕迹。
		if ((BACKUP_DIR_CREATED)) && [[ -n "${BACKUP_DIR:-}" ]]; then
			case "$BACKUP_DIR" in
			"$BACKUP_ROOT"/proxytool-*) rm -rf -- "$BACKUP_DIR" ;;
			esac
		fi
		if ((STATE_SNAPSHOT_TAKEN)); then
			rm -f "$STATE_FILE".tmp.* 2>/dev/null || true
			if ((STATE_BEFORE_EXISTED)); then
				if [[ -f "$WORKDIR/state-before.json" ]]; then
					install -o root -g root -m 0600 "$WORKDIR/state-before.json" "$STATE_FILE" 2>/dev/null || true
				fi
			else
				rm -f "$STATE_FILE" 2>/dev/null || true
				if ((!STATE_DIR_EXISTED)); then
					rm -f "$LOCK_FILE" 2>/dev/null || true
					rmdir "$STATE_DIR" 2>/dev/null || true
				fi
			fi
		fi
	fi
	if [[ -n "${WORKDIR:-}" && -d "$WORKDIR" ]]; then
		rm -rf "$WORKDIR"
	fi
	exit "$rc"
}

# ---------------- 状态文件 ----------------
state_get() {
	local key="$1" out
	out="$(python3 - "$STATE_FILE" "$key" <<'PY'
import json, os, sys
path, key = sys.argv[1], sys.argv[2]
if not os.path.exists(path):
    raise SystemExit(0)
try:
    data = json.load(open(path, encoding="utf-8"))
except Exception as e:
    print(f"状态文件损坏 {path}: {e}", file=sys.stderr)
    raise SystemExit(3)
val = data.get(key)
if val is None:
    print("")
elif isinstance(val, bool):
    print("true" if val else "false")
elif isinstance(val, (dict, list)):
    print(json.dumps(val, ensure_ascii=False))
else:
    print(val)
PY
)" || fail "读取迁移状态失败：$STATE_FILE"
	printf '%s\n' "$out"
}

state_set() {
	local key="$1" typ="$2" value="$3"
	python3 - "$STATE_FILE" "$key" "$typ" "$value" <<'PY'
import json, os, sys
path, key, typ, value = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
data = {}
if os.path.exists(path):
    try:
        data = json.load(open(path, encoding="utf-8"))
    except Exception as e:
        print(f"状态文件损坏 {path}: {e}", file=sys.stderr)
        raise SystemExit(3)
if typ == "bool":
    data[key] = value == "true"
elif typ == "int":
    data[key] = int(value)
elif typ == "json":
    data[key] = json.loads(value)
else:
    data[key] = value
tmp = f"{path}.tmp.{os.getpid()}"
with open(tmp, "w", encoding="utf-8") as fh:
    json.dump(data, fh, ensure_ascii=False, indent=2)
    fh.write("\n")
os.replace(tmp, path)
PY
	chmod 0600 "$STATE_FILE" 2>/dev/null || true
	if [[ -n "${BACKUP_DIR:-}" && -d "$BACKUP_DIR" && "$STATE_FILE" != "$BACKUP_DIR/state.json" ]]; then
		install -o root -g root -m 0600 "$STATE_FILE" "$BACKUP_DIR/state.json"
	fi
}

state_bool() {
	[[ "$(state_get "$1")" == "true" ]]
}

acquire_lock() {
	install -d -o root -g root -m 0700 "$STATE_DIR"
	exec 9>"$LOCK_FILE"
	flock -n 9 || fail "已有迁移/回滚任务在运行（锁 $LOCK_FILE）"
}

# ---------------- 单元状态与用户 systemd ----------------
run_as_login() {
	if [[ "$(id -u)" -eq 0 ]]; then
		runuser -u "$LOGIN_USER" -- env \
			HOME="$LOGIN_HOME" \
			XDG_RUNTIME_DIR="/run/user/$LOGIN_UID" \
			DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$LOGIN_UID/bus" \
			"$@"
	else
		env HOME="$LOGIN_HOME" \
			XDG_RUNTIME_DIR="/run/user/$LOGIN_UID" \
			DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$LOGIN_UID/bus" \
			"$@"
	fi
}

user_systemctl() {
	if [[ -n "${PROXYTOOL_USER_SYSTEMCTL:-}" ]]; then
		"$PROXYTOOL_USER_SYSTEMCTL" "$@"
	elif [[ "$(id -u)" -eq 0 ]]; then
		run_as_login systemctl --user "$@"
	else
		systemctl --user "$@"
	fi
}

system_prop() {
	local unit="$1" prop="$2" out
	if ! out="$("$SYSTEMCTL" show "$unit" -p "$prop" --value 2>&1)"; then
		fail "查询单元 $unit 的 $prop 失败：$out"
	fi
	printf '%s\n' "$out"
}

user_prop() {
	local unit="$1" prop="$2" out
	if ! out="$(user_systemctl show "$unit" -p "$prop" --value 2>&1)"; then
		fail "查询用户单元 $unit 的 $prop 失败：$out"
	fi
	printf '%s\n' "$out"
}

# 过渡状态拒绝迁移；返回 active / inactive / failed 的稳定值。
require_stable_unit_state() {
	local label="$1" load="$2" active="$3"
	case "$load" in
	loaded | not-found) ;;
	*) fail "$label LoadState=$load（异常或过渡状态）" ;;
	esac
	case "$active" in
	active | inactive | failed) ;;
	*) fail "$label ActiveState=$active（过渡状态，拒绝迁移）" ;;
	esac
}

# 旧单元必须处于可准确还原的 enabled/disabled 稳定态；未加载单元允许空值/not-found。
require_restorable_unit_file_state() {
	local label="$1" load="$2" file="$3"
	if [[ "$load" == "not-found" ]]; then
		case "$file" in
		"" | not-found) return 0 ;;
		*) fail "$label 未加载但 UnitFileState=$file，无法可靠还原" ;;
		esac
	fi
	case "$file" in
	enabled | disabled) ;;
	*) fail "$label UnitFileState=$file（仅支持稳定 enabled/disabled，拒绝迁移）" ;;
	esac
}

unit_exists_loaded() {
	[[ "$1" == "loaded" ]]
}

# ---------------- 参数/环境解析 ----------------
resolve_login_user() {
	local u="${LOGIN_USER_ARG:-}"
	if [[ -z "$u" ]]; then
		u="${SUDO_USER:-}"
	fi
	if [[ -z "$u" || "$u" == "root" ]]; then
		if [[ "$(id -u)" -ne 0 ]]; then
			u="$(id -un)"
		else
			fail "请用普通用户经 sudo 运行，或用 --login-user <name> 指定原 11808 登录用户"
		fi
	fi
	local entry home uid gid
	entry="$(getent passwd "$u" || true)"
	[[ -n "$entry" ]] || fail "用户不存在：$u"
	LOGIN_USER="$u"
	home="$(printf '%s\n' "$entry" | cut -d: -f6)"
	uid="$(printf '%s\n' "$entry" | cut -d: -f3)"
	gid="$(printf '%s\n' "$entry" | cut -d: -f4)"
	[[ -n "$LOGIN_HOME_ARG" ]] && home="$LOGIN_HOME_ARG"
	[[ -n "$home" && -d "$home" ]] || fail "登录用户 home 不存在：$home"
	LOGIN_HOME="$home"
	LOGIN_UID="$uid"
	LOGIN_GID="$gid"
	[[ "$LOGIN_UID" =~ ^[0-9]+$ && "$LOGIN_UID" != "0" ]] || fail "非法登录 UID：$LOGIN_UID"
	OLD_USER_CONFIG="$LOGIN_HOME/.config/proxytool"
	OLD_USER_DATA="$LOGIN_HOME/.local/share/proxytool"
	OLD_USER_DB="$OLD_USER_DATA/state.db"
	OLD_USER_SUBS="$OLD_USER_CONFIG/subs.json"
	OLD_USER_CONFIG_TOML="$OLD_USER_CONFIG/config.toml"
	OLD_USER_UNIT_DIR="$LOGIN_HOME/.config/systemd/user"
	OLD_USER_UNIT="$OLD_USER_UNIT_DIR/proxytool-server.service"
	OLD_USER_PROXY_UNIT="$OLD_USER_UNIT_DIR/proxytool.service"
}

find_sing_box() {
	if [[ -n "$SING_BOX_ARG" ]]; then
		printf '%s\n' "$SING_BOX_ARG"
		return 0
	fi
	local candidate
	for candidate in \
		"$LIBEXEC_ROOT/sing-box" \
		"$LOGIN_HOME/.local/bin/sing-box" \
		"$(command -v sing-box 2>/dev/null || true)"; do
		if [[ -n "$candidate" && -f "$candidate" && -x "$candidate" ]]; then
			printf '%s\n' "$candidate"
			return 0
		fi
	done
	return 1
}

resolve_binaries() {
	SERVER_BINARY="${SERVER_BINARY_ARG:-$REPO_ROOT/target/release/proxytool-server}"
	CLI_BINARY="${CLI_BINARY_ARG:-$REPO_ROOT/target/release/proxytool}"
	[[ -f "$SERVER_BINARY" && -x "$SERVER_BINARY" && ! -L "$SERVER_BINARY" ]] || fail "proxytool-server 源必须是可执行普通文件（非符号链接）：$SERVER_BINARY"
	[[ -f "$CLI_BINARY" && -x "$CLI_BINARY" && ! -L "$CLI_BINARY" ]] || fail "proxytool CLI 源必须是可执行普通文件（非符号链接）：$CLI_BINARY"
	warn_if_untrusted_source "$SERVER_BINARY" "proxytool-server"
	warn_if_untrusted_source "$CLI_BINARY" "proxytool CLI"
	if ! SING_BOX_SRC="$(find_sing_box)"; then
		fail "未找到 sing-box，请用 --sing-box 指定路径"
	fi
	[[ -f "$SING_BOX_SRC" && -x "$SING_BOX_SRC" && ! -L "$SING_BOX_SRC" ]] || fail "sing-box 源必须是可执行普通文件（非符号链接）：$SING_BOX_SRC"
	warn_if_untrusted_source "$SING_BOX_SRC" "sing-box"
}

# ---------------- 数据一致性辅助 ----------------
sqlite_snapshot() {
	local src="$1" dst="$2"
	[[ -f "$src" && ! -L "$src" ]] || fail "SQLite 数据库不存在或不是普通文件：$src"
	python3 - "$src" "$dst" <<'PY' || fail "SQLite 一致性快照失败：$src"
import os, shutil, sqlite3, sys, tempfile
src, dst = sys.argv[1], sys.argv[2]
old_umask = os.umask(0o177)
tmpdir = tempfile.mkdtemp(prefix="proxytool-sqlite-")
try:
    # 在副本上打开，包含未 checkpoint 的 WAL/热日志，源文件字节完全不变。
    work = os.path.join(tmpdir, "state.db")
    shutil.copyfile(src, work)
    for suffix in ("-wal", "-journal"):
        side = src + suffix
        if os.path.exists(side):
            shutil.copyfile(side, work + suffix)
    sc = sqlite3.connect(work)
    out = sqlite3.connect(dst)
    with out:
        sc.backup(out)
    res = out.execute("PRAGMA integrity_check").fetchone()
    if not res or res[0] != "ok":
        raise SystemExit(f"完整性检查失败：{res}")
    out.close()
    sc.close()
except Exception:
    try:
        os.unlink(dst)
    except OSError:
        pass
    raise
finally:
    os.umask(old_umask)
    shutil.rmtree(tmpdir, ignore_errors=True)
PY
	chmod 0600 "$dst"
}

sqlite_stats() {
	local path="$1"
	python3 - "$path" <<'PY' || fail "读取 SQLite 统计失败：$path"
import hashlib, json, os, shutil, sqlite3, sys, tempfile
path = sys.argv[1]
tmpdir = tempfile.mkdtemp(prefix="proxytool-stats-")
try:
    # 在副本上读取，避免打开旧库时触碰 SQLite 共享内存/WAL 文件。
    work = os.path.join(tmpdir, "state.db")
    shutil.copyfile(path, work)
    for suffix in ("-wal", "-journal"):
        side = path + suffix
        if os.path.exists(side):
            shutil.copyfile(side, work + suffix)
    conn = sqlite3.connect(work)
    res = conn.execute("PRAGMA integrity_check").fetchone()
    if not res or res[0] != "ok":
        raise SystemExit(f"integrity_check 失败：{res}")
    h = hashlib.sha256()
    # 兼容 v1-v3 旧库：按实际存在的列做逻辑摘要，避免因历史列差异误判。
    node_cols = [r[1] for r in conn.execute("PRAGMA table_info(nodes)")]
    wanted = [
        "id", "sub", "proto", "addr", "port", "cred", "delay_ms", "alive",
        "exit_ip", "cc", "speed_kbps", "last_test_at", "probed",
    ]
    sel = [c for c in wanted if c in node_cols]
    if "id" not in sel:
        raise SystemExit("nodes 表缺少 id 列")
    for row in conn.execute(f"SELECT {','.join(sel)} FROM nodes ORDER BY id"):
        h.update(json.dumps(list(row), ensure_ascii=False, separators=(",", ":")).encode())
        h.update(b"\n")
    h.update(b"--subs--\n")
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    subs = 0
    if "subs" in tables:
        subs_cols = [r[1] for r in conn.execute("PRAGMA table_info(subs)")]
        sub_sel = [c for c in ("name", "updated_at") if c in subs_cols]
        if sub_sel:
            rows = conn.execute(f"SELECT {','.join(sub_sel)} FROM subs ORDER BY name").fetchall()
            for row in rows:
                h.update(json.dumps(list(row), ensure_ascii=False, separators=(",", ":")).encode())
                h.update(b"\n")
            subs = len(rows)
    elif "subscriptions" in tables:
        rows = conn.execute("SELECT name, url FROM subscriptions ORDER BY name").fetchall()
        subs = len(rows)
    nodes = conn.execute("SELECT COUNT(*) FROM nodes").fetchone()[0]
    version = conn.execute("PRAGMA user_version").fetchone()[0]
    conn.close()
    print(nodes, subs, version, h.hexdigest())
finally:
    shutil.rmtree(tmpdir, ignore_errors=True)
PY
}

sha256_of() {
	sha256sum "$1" | awk '{print $1}'
}

subs_count() {
	local path="$1"
	python3 - "$path" <<'PY' || fail "解析订阅清单失败：$path"
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
if not isinstance(data, list):
    raise SystemExit("subs.json 必须是数组")
print(len(data))
PY
}

# 保存目录属主/权限文本 uid:gid:mode，不存在输出空。
path_meta() {
	stat -c '%u:%g:%a' "$1" 2>/dev/null || true
}

restore_path_meta() {
	local path="$1" meta="$2"
	[[ -n "$meta" && -e "$path" ]] || return 0
	local uid gid mode
	IFS=: read -r uid gid mode <<<"$meta"
	chown "$uid:$gid" "$path"
	chmod "$mode" "$path"
}

file_create_allowed() {
	[[ -f "$1" && ! -L "$1" || -d "$1" && ! -L "$1" ]]
}

# ---------------- 预检 ----------------
OLD_SYS_SERVER_LOAD=""
OLD_SYS_SERVER_ACTIVE_STATE=""
OLD_SYS_SERVER_FILE_STATE=""
OLD_SYS_SERVER_PID=""
OLD_SYS_PROXY_LOAD=""
OLD_SYS_PROXY_ACTIVE_STATE=""
OLD_SYS_PROXY_FILE_STATE=""
OLD_SYS_PROXY_PID=""
OLD_TUN_LOAD=""
OLD_TUN_ACTIVE_STATE=""
OLD_TUN_FILE_STATE=""
OLD_TUN_PID=""
OLD_USER_SERVER_LOAD=""
OLD_USER_SERVER_ACTIVE_STATE=""
OLD_USER_SERVER_FILE_STATE=""
OLD_USER_SERVER_PID=""
OLD_USER_PROXY_LOAD=""
OLD_USER_PROXY_ACTIVE_STATE=""
OLD_USER_PROXY_FILE_STATE=""
OLD_USER_PROXY_PID=""

read_unit_state_system() {
	local unit="$1"
	UNIT_LOAD="$(system_prop "$unit" LoadState)"
	UNIT_ACTIVE="$(system_prop "$unit" ActiveState)"
	UNIT_FILE="$(system_prop "$unit" UnitFileState)"
	UNIT_PID="$(system_prop "$unit" MainPID)"
}

read_unit_state_user() {
	local unit="$1"
	UNIT_LOAD="$(user_prop "$unit" LoadState)"
	UNIT_ACTIVE="$(user_prop "$unit" ActiveState)"
	UNIT_FILE="$(user_prop "$unit" UnitFileState)"
	UNIT_PID="$(user_prop "$unit" MainPID)"
}

subs_need_ssh() {
	python3 - "$1" <<'PY'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
if not isinstance(data, list):
    raise SystemExit("subs.json 必须是数组")
need = any(
    isinstance(item, dict) and str(item.get("url", "")).strip().startswith("git+ssh://")
    for item in data
)
raise SystemExit(0 if need else 1)
PY
}

preflight() {
	local st="" target
	if [[ -f "$STATE_FILE" ]]; then
		st="$(state_get status)"
		case "$st" in
		rolled_back) ;;
		migrating | migrated | rollback_failed)
			fail "检测到已有迁移状态 ${st}（$STATE_FILE）；如需回滚请使用 --rollback，拒绝重复迁移"
			;;
		*) fail "状态文件 $STATE_FILE 状态异常：$st" ;;
		esac
	fi

	for target in "$MAIN_BASE" "$BACKUP_BASE" "$MAIN_BIN_DIR" "$BACKUP_BIN_DIR" \
		"$RUN_ROOT/main" "$RUN_ROOT/backup" "$SERVER_UNIT_TEMPLATE" \
		"$TMPFILES_DIR/proxytool-main.conf" "$TMPFILES_DIR/proxytool-backup.conf" \
		"$SYSTEMD_UNIT_DIR/proxytool-server@main.service" \
		"$SYSTEMD_UNIT_DIR/proxytool-server@backup.service" \
		"$OLD_SYS_UNIT" "$OLD_PROXY_UNIT"; do
		case "$target" in
		"$OLD_SYS_UNIT" | "$OLD_PROXY_UNIT") ;;
		*)
			if [[ -e "$target" || -L "$target" ]]; then
				fail "目标路径已存在，拒绝覆盖：$target（请先确认是否已迁移或清理旧失败残留）"
			fi
			;;
		esac
	done
	if [[ ! -e "$OLD_SYS_UNIT" && ! -L "$OLD_SYS_UNIT" ]]; then
		fail "未找到旧系统级单元：$OLD_SYS_UNIT"
	fi
	if [[ ! -e "$OLD_PROXY_UNIT" && ! -L "$OLD_PROXY_UNIT" ]]; then
		fail "未找到旧系统级触发单元：$OLD_PROXY_UNIT"
	fi
	if [[ ! -e "$OLD_USER_UNIT" && ! -L "$OLD_USER_UNIT" ]]; then
		fail "未找到旧用户级单元：$OLD_USER_UNIT"
	fi
	if [[ ! -e "$OLD_USER_PROXY_UNIT" && ! -L "$OLD_USER_PROXY_UNIT" ]]; then
		fail "未找到旧用户级触发单元：$OLD_USER_PROXY_UNIT"
	fi

	[[ -f "$OLD_SYS_CONFIG_TOML" && ! -L "$OLD_SYS_CONFIG_TOML" ]] || fail "旧系统配置不存在或非法：$OLD_SYS_CONFIG_TOML"
	[[ -f "$OLD_SYS_SUBS" && ! -L "$OLD_SYS_SUBS" ]] || fail "旧系统订阅清单不存在或非法：$OLD_SYS_SUBS"
	[[ -f "$OLD_SYS_DB" && ! -L "$OLD_SYS_DB" ]] || fail "旧系统数据库不存在或非法：$OLD_SYS_DB"
	[[ -d "$OLD_SYS_SSH" && ! -L "$OLD_SYS_SSH" ]] || fail "旧系统 SSH 目录不存在或非法：$OLD_SYS_SSH"
	[[ -f "$OLD_USER_CONFIG_TOML" && ! -L "$OLD_USER_CONFIG_TOML" ]] || fail "旧用户配置不存在或非法：$OLD_USER_CONFIG_TOML"
	[[ -f "$OLD_USER_SUBS" && ! -L "$OLD_USER_SUBS" ]] || fail "旧用户订阅清单不存在或非法：$OLD_USER_SUBS"
	[[ -f "$OLD_USER_DB" && ! -L "$OLD_USER_DB" ]] || fail "旧用户数据库不存在或非法：$OLD_USER_DB"
	if [[ -n "$LOGIN_KEY_ARG" ]]; then
		[[ -f "$LOGIN_KEY_ARG" && ! -L "$LOGIN_KEY_ARG" ]] || fail "--login-key 指定的密钥不存在或非法：$LOGIN_KEY_ARG"
		[[ -f "$LOGIN_HOME/.ssh/known_hosts" && ! -L "$LOGIN_HOME/.ssh/known_hosts" ]] ||
			fail "显式指定 --login-key 时需要登录用户 known_hosts：$LOGIN_HOME/.ssh/known_hosts"
	elif subs_need_ssh "$OLD_USER_SUBS"; then
		fail "检测到 backup 旧订阅含 git+ssh://，但按 ADR-0006 不再默认复制登录用户个人 SSH 私钥；请先完成 P0-02 改用 Raw HTTP / GitHub API，或显式通过 --login-key <单仓库只读 Deploy Key> 指定密钥"
	fi

	read_unit_state_system proxytool-server.service
	OLD_SYS_SERVER_LOAD="$UNIT_LOAD"
	OLD_SYS_SERVER_ACTIVE_STATE="$UNIT_ACTIVE"
	OLD_SYS_SERVER_FILE_STATE="$UNIT_FILE"
	OLD_SYS_SERVER_PID="$UNIT_PID"
	require_stable_unit_state "旧系统单元 proxytool-server.service" "$OLD_SYS_SERVER_LOAD" "$OLD_SYS_SERVER_ACTIVE_STATE"
	unit_exists_loaded "$OLD_SYS_SERVER_LOAD" || fail "旧系统单元 proxytool-server.service 未加载（LoadState=$OLD_SYS_SERVER_LOAD）"
	require_restorable_unit_file_state "旧系统单元 proxytool-server.service" "$OLD_SYS_SERVER_LOAD" "$OLD_SYS_SERVER_FILE_STATE"

	read_unit_state_system proxytool.service
	OLD_SYS_PROXY_LOAD="$UNIT_LOAD"
	OLD_SYS_PROXY_ACTIVE_STATE="$UNIT_ACTIVE"
	OLD_SYS_PROXY_FILE_STATE="$UNIT_FILE"
	OLD_SYS_PROXY_PID="$UNIT_PID"
	require_stable_unit_state "旧系统单元 proxytool.service" "$OLD_SYS_PROXY_LOAD" "$OLD_SYS_PROXY_ACTIVE_STATE"
	unit_exists_loaded "$OLD_SYS_PROXY_LOAD" || fail "旧系统单元 proxytool.service 未加载（LoadState=$OLD_SYS_PROXY_LOAD）"
	require_restorable_unit_file_state "旧系统单元 proxytool.service" "$OLD_SYS_PROXY_LOAD" "$OLD_SYS_PROXY_FILE_STATE"

	read_unit_state_system proxytool-tun.service
	OLD_TUN_LOAD="$UNIT_LOAD"
	OLD_TUN_ACTIVE_STATE="$UNIT_ACTIVE"
	OLD_TUN_FILE_STATE="$UNIT_FILE"
	OLD_TUN_PID="$UNIT_PID"
	require_stable_unit_state "旧系统单元 proxytool-tun.service" "$OLD_TUN_LOAD" "$OLD_TUN_ACTIVE_STATE"
	require_restorable_unit_file_state "旧系统单元 proxytool-tun.service" "$OLD_TUN_LOAD" "$OLD_TUN_FILE_STATE"
	if [[ "$OLD_TUN_LOAD" == "loaded" ]]; then
		[[ -f "$OLD_TUN_UNIT" && ! -L "$OLD_TUN_UNIT" ]] ||
			fail "旧 TUN 单元已加载但单元文件不存在或非法：$OLD_TUN_UNIT"
	else
		[[ ! -e "$OLD_TUN_UNIT" && ! -L "$OLD_TUN_UNIT" ]] ||
			fail "旧 TUN 单元文件存在但未加载（LoadState=$OLD_TUN_LOAD）：$OLD_TUN_UNIT"
	fi

	read_unit_state_user proxytool-server.service
	OLD_USER_SERVER_LOAD="$UNIT_LOAD"
	OLD_USER_SERVER_ACTIVE_STATE="$UNIT_ACTIVE"
	OLD_USER_SERVER_FILE_STATE="$UNIT_FILE"
	OLD_USER_SERVER_PID="$UNIT_PID"
	require_stable_unit_state "旧用户单元 proxytool-server.service" "$OLD_USER_SERVER_LOAD" "$OLD_USER_SERVER_ACTIVE_STATE"
	unit_exists_loaded "$OLD_USER_SERVER_LOAD" || fail "旧用户单元 proxytool-server.service 未加载（LoadState=$OLD_USER_SERVER_LOAD）"
	require_restorable_unit_file_state "旧用户单元 proxytool-server.service" "$OLD_USER_SERVER_LOAD" "$OLD_USER_SERVER_FILE_STATE"

	read_unit_state_user proxytool.service
	OLD_USER_PROXY_LOAD="$UNIT_LOAD"
	OLD_USER_PROXY_ACTIVE_STATE="$UNIT_ACTIVE"
	OLD_USER_PROXY_FILE_STATE="$UNIT_FILE"
	OLD_USER_PROXY_PID="$UNIT_PID"
	require_stable_unit_state "旧用户单元 proxytool.service" "$OLD_USER_PROXY_LOAD" "$OLD_USER_PROXY_ACTIVE_STATE"
	unit_exists_loaded "$OLD_USER_PROXY_LOAD" || fail "旧用户单元 proxytool.service 未加载（LoadState=$OLD_USER_PROXY_LOAD）"
	require_restorable_unit_file_state "旧用户单元 proxytool.service" "$OLD_USER_PROXY_LOAD" "$OLD_USER_PROXY_FILE_STATE"
}

preflight_dry_run() {
	preflight
	local backup_plan backup_parent="$BACKUP_ROOT"
	local ts
	ts="$(date +%Y%m%d-%H%M%S)"
	backup_plan="$backup_parent/proxytool-$ts"
	local sys_srv_en="disabled" user_srv_en="disabled"
	[[ "$OLD_SYS_SERVER_FILE_STATE" == "enabled" ]] && sys_srv_en="enabled"
	[[ "$OLD_USER_SERVER_FILE_STATE" == "enabled" ]] && user_srv_en="enabled"
	echo "== dry-run：旧双部署 -> 独立 Server 架构迁移计划 =="
	echo "登录用户：$LOGIN_USER (uid=$LOGIN_UID, gid=$LOGIN_GID, home=$LOGIN_HOME)"
	echo "新 Server 二进制：$SERVER_BINARY"
	echo "新 CLI 二进制：$CLI_BINARY"
	echo "sing-box：$SING_BOX_SRC（跳过执行源二进制 version，正式迁移时将以非特权 UID 校验安装副本）"
	echo "旧系统级 10808：server=${OLD_SYS_SERVER_ACTIVE_STATE}/${sys_srv_en} oneshot=${OLD_SYS_PROXY_ACTIVE_STATE}/${OLD_SYS_PROXY_FILE_STATE} pid=${OLD_SYS_SERVER_PID}"
	echo "旧用户级 11808：server=${OLD_USER_SERVER_ACTIVE_STATE}/${user_srv_en} oneshot=${OLD_USER_PROXY_ACTIVE_STATE}/${OLD_USER_PROXY_FILE_STATE} pid=${OLD_USER_SERVER_PID}"
	echo "旧 TUN：load=${OLD_TUN_LOAD} active=${OLD_TUN_ACTIVE_STATE} file=${OLD_TUN_FILE_STATE:-none} pid=${OLD_TUN_PID:-0}"
	echo "旧系统数据：$OLD_SYS_CONFIG / $OLD_SYS_DATA / $OLD_SYS_SSH"
	echo "旧用户数据：$OLD_USER_CONFIG_TOML / $OLD_USER_DATA / $LOGIN_HOME/.ssh"
	echo "将停止并禁用旧 system/user/TUN 单元，等待相关 server/看护/sing-box/订阅更新/DB 写入者退出"
	echo "将创建 root 0700 备份：$backup_plan"
	echo "  - 旧 system/user 单元、配置、SQLite（backup API 含 WAL）、git-cache、SSH、旧 /etc/proxytool 与 TUN 二进制"
	echo "  - 校验 SQLite integrity_check、nodes/subs 数量与逻辑摘要"
	echo "将迁移为："
	echo "  - $MAIN_UNIT：/var/lib/proxytool/main（SQLite v5 单一配置真源，导入原 config.toml/subs.json），持久 Proxy default :10808（enabled）"
	echo "  - $BACKUP_UNIT：/var/lib/proxytool/backup（SQLite v5 单一配置真源，导入原 config.toml/subs.json），持久 Proxy default :11808（enabled）"
	if [[ -n "$LOGIN_KEY_ARG" ]]; then
		echo "  - 11808 SSH：显式复制 $LOGIN_KEY_ARG -> $BACKUP_SSH/clone_key（0600，请确认其为单仓库只读 Deploy Key）"
		echo "  - 生成 $BACKUP_SSH/config（仅指向 clone_key，不复制登录用户自定义 Host）"
	else
		echo "  - 11808 SSH：未指定 --login-key，不复制登录用户个人 SSH 私钥（符合 ADR-0006）"
	fi
	echo "  - 新 TUN：install-tun.sh --port 10808 --no-start（disabled/inactive；旧 TUN active=${OLD_TUN_ACTIVE_STATE}）"
	echo "  - 校验两个 Server 的 socket 权限、RPC 与数据目录隔离，并以 proxy list 验证 default 期望状态"
	echo "失败将自动回滚；成功后可用 --rollback --backup-dir <dir> 回滚。"
	echo "（dry-run 未修改任何系统状态；不创建状态文件、锁或备份目录）"
}

# ---------------- 通用辅助 ----------------
regex_escape() {
	python3 -c 'import re,sys; print(re.escape(sys.argv[1]))' "$1"
}

root_rel() {
	local p="$1"
	p="${p#"${ROOT:-}"}"
	printf '%s\n' "${p#/}"
}

path_exists() {
	[[ -e "$1" || -L "$1" ]]
}

# 比较源目录与备份/目标目录内容（相对路径 + 文件/符号链接内容），输出摘要。
dir_tree_digest() {
	python3 - "$1" <<'PY'
import hashlib, os, sys
root = sys.argv[1]
if not os.path.isdir(root):
    raise SystemExit(f"不是目录：{root}")

h = hashlib.sha256()
for base, dirs, files in os.walk(root, followlinks=False):
    dirs.sort()
    files.sort()
    rel_base = os.path.relpath(base, root)
    for name in dirs + files:
        full = os.path.join(base, name)
        rel = os.path.normpath(os.path.join(rel_base, name))
        st = os.lstat(full)
        if os.path.islink(full):
            h.update(b"L" + rel.encode() + b"\0" + os.readlink(full).encode() + b"\0")
        elif os.path.isdir(full):
            h.update(b"D" + rel.encode() + b"\0")
        elif os.path.isfile(full):
            h.update(b"F" + rel.encode() + b"\0")
            with open(full, "rb") as fh:
                while True:
                    chunk = fh.read(1024 * 1024)
                    if not chunk:
                        break
                    h.update(chunk)
            h.update(b"\0")
        else:
            h.update(b"O" + rel.encode() + b"\0")
print(h.hexdigest())
PY
}

verify_tree_equal() {
	local src="$1" dst="$2" label="$3"
	local s d
	s="$(dir_tree_digest "$src")" || fail "$label：无法计算源目录摘要：$src"
	d="$(dir_tree_digest "$dst")" || fail "$label：无法计算目标目录摘要：$dst"
	[[ "$s" == "$d" ]] || fail "$label 内容不一致：$src != $dst"
}

wait_pid_gone() {
	local pid="$1" label="$2" i
	[[ "$pid" =~ ^[0-9]+$ ]] || return 0
	((pid > 0)) || return 0
	for i in $(seq 1 40); do
		[[ ! -d "/proc/$pid" ]] && return 0
		sleep 0.25
	done
	fail "$label 进程未退出（pid=$pid）"
}

# ---------------- 单元状态读取（回滚阶段用，查询失败不直接退出） ----------------
raw_system_prop() {
	local unit="$1" prop="$2"
	"$SYSTEMCTL" show "$unit" -p "$prop" --value 2>/dev/null || printf '__QUERY_FAILED__\n'
}

raw_user_prop() {
	local unit="$1" prop="$2"
	user_systemctl show "$unit" -p "$prop" --value 2>/dev/null || printf '__QUERY_FAILED__\n'
}

# ---------------- 备份（禁用/停止前） ----------------
backup_system_units_tar() {
	local out="$BACKUP_DIR/system-units.tar"
	local -a paths=()
	local p rel
	for p in \
		"$OLD_SYS_UNIT" "$OLD_PROXY_UNIT" "$OLD_TUN_UNIT" \
		"$OLD_SYS_UNIT.d" "$OLD_PROXY_UNIT.d" "$OLD_TUN_UNIT.d"; do
		if path_exists "$p"; then
			paths+=("$(root_rel "$p")")
		fi
	done
	if [[ -d "$SYSTEMD_UNIT_DIR" ]]; then
		while IFS= read -r -d '' p; do
			paths+=("$(root_rel "$p")")
		done < <(find "$SYSTEMD_UNIT_DIR" -mindepth 2 -maxdepth 2 \
			\( -name 'proxytool.service' -o -name 'proxytool-server.service' -o -name 'proxytool-tun.service' \) \
			-print0 2>/dev/null || true)
	fi
	((${#paths[@]} > 0)) || fail "没有可备份的旧系统单元"
	mapfile -t paths < <(printf '%s\n' "${paths[@]}" | LC_ALL=C sort -u)
	tar --numeric-owner -C "${ROOT:-/}" -cf "$out" -- "${paths[@]}" || fail "备份旧系统单元失败"
	chmod 0600 "$out"
}

backup_user_units_tar() {
	local out="$BACKUP_DIR/user-units.tar"
	local -a paths=()
	local p rel
	for p in \
		"$OLD_USER_UNIT" "$OLD_USER_PROXY_UNIT" \
		"$OLD_USER_UNIT.d" "$OLD_USER_PROXY_UNIT.d"; do
		if path_exists "$p"; then
			rel="${p#"$LOGIN_HOME"/}"
			paths+=("$rel")
		fi
	done
	if [[ -d "$OLD_USER_UNIT_DIR" ]]; then
		while IFS= read -r -d '' p; do
			rel="${p#"$LOGIN_HOME"/}"
			paths+=("$rel")
		done < <(find "$OLD_USER_UNIT_DIR" -mindepth 2 -maxdepth 2 \
			\( -name 'proxytool.service' -o -name 'proxytool-server.service' \) \
			-print0 2>/dev/null || true)
	fi
	((${#paths[@]} > 0)) || fail "没有可备份的旧用户单元"
	mapfile -t paths < <(printf '%s\n' "${paths[@]}" | LC_ALL=C sort -u)
	tar --numeric-owner -C "$LOGIN_HOME" -cf "$out" -- "${paths[@]}" || fail "备份旧用户单元失败"
	chmod 0600 "$out"
}

backup_file_if_exists() {
	local src="$1" dst="$2"
	if path_exists "$src"; then
		mkdir -p "$(dirname "$dst")"
		cp -a "$src" "$dst" || fail "备份文件失败：$src -> $dst"
		return 0
	fi
	return 1
}

# ---------------- 停服/禁用与写入者检查 ----------------
stop_and_disable_system_unit() {
	local unit="$1" label="$2"
	local active file
	active="$(system_prop "$unit" ActiveState)"
	if [[ "$active" != "inactive" ]]; then
		"$SYSTEMCTL" stop "$unit" || fail "停止$label（$unit）失败"
	fi
	active="$(system_prop "$unit" ActiveState)"
	case "$active" in
	inactive | failed) ;;
	*) fail "$label（$unit）停止后状态异常：$active" ;;
	esac
	file="$(system_prop "$unit" UnitFileState)"
	case "$file" in
	enabled | enabled-runtime)
		"$SYSTEMCTL" disable "$unit" || fail "禁用$label（$unit）失败"
		file="$(system_prop "$unit" UnitFileState)"
		;;
	disabled) ;;
	*) fail "$label（$unit）UnitFileState 异常：$file" ;;
	esac
	[[ "$file" == "disabled" ]] || fail "$label（$unit）禁用后 UnitFileState=$file"
}

stop_and_disable_user_unit() {
	local unit="$1" label="$2"
	local active file
	active="$(user_prop "$unit" ActiveState)"
	if [[ "$active" != "inactive" ]]; then
		user_systemctl stop "$unit" || fail "停止$label（$unit）失败"
	fi
	active="$(user_prop "$unit" ActiveState)"
	case "$active" in
	inactive | failed) ;;
	*) fail "$label（$unit）停止后状态异常：$active" ;;
	esac
	file="$(user_prop "$unit" UnitFileState)"
	case "$file" in
	enabled | enabled-runtime)
		user_systemctl disable "$unit" || fail "禁用$label（$unit）失败"
		file="$(user_prop "$unit" UnitFileState)"
		;;
	disabled) ;;
	*) fail "$label（$unit）UnitFileState 异常：$file" ;;
	esac
	[[ "$file" == "disabled" ]] || fail "$label（$unit）禁用后 UnitFileState=$file"
}

stop_old_tun() {
	local had_unit=0
	if [[ "$OLD_TUN_LOAD" != "not-found" ]]; then
		had_unit=1
	fi
	if ((had_unit)); then
		stop_and_disable_system_unit "$TUN_UNIT_NAME" "旧 TUN 单元"
	else
		[[ ! -e "$OLD_TUN_UNIT" && ! -L "$OLD_TUN_UNIT" ]] || fail "旧 TUN 单元文件存在但未加载，拒绝继续"
	fi
	if command -v ip >/dev/null 2>&1; then
		local i
		for i in $(seq 1 40); do
			if ! ip link show proxytool0 >/dev/null 2>&1; then
				return 0
			fi
			sleep 0.25
		done
		fail "旧 TUN 已停止但 proxytool0 仍存在"
	else
		warn "缺少 ip 命令，跳过 proxytool0 解除确认"
	fi
}

stop_old_services_and_wait() {
	echo "== 停止旧 TUN 与旧服务 =="
	stop_old_tun

	echo "== 停止并禁用旧系统级服务 =="
	stop_and_disable_system_unit proxytool.service "旧系统触发单元"
	stop_and_disable_system_unit proxytool-server.service "旧系统 Server 单元"
	wait_pid_gone "$OLD_SYS_SERVER_PID" "旧系统 Server"
	wait_pid_gone "$OLD_SYS_PROXY_PID" "旧系统触发单元"

	echo "== 停止并禁用旧用户级服务 =="
	stop_and_disable_user_unit proxytool.service "旧用户触发单元"
	stop_and_disable_user_unit proxytool-server.service "旧用户 Server 单元"
	wait_pid_gone "$OLD_USER_SERVER_PID" "旧用户 Server"
	wait_pid_gone "$OLD_USER_PROXY_PID" "旧用户触发单元"

	echo "== 确认看护/sing-box/订阅更新/数据库写入者全部退出 =="
	local old_db_re old_sb_re old_bin_re
	old_db_re="$(regex_escape "$OLD_SYS_DB")|$(regex_escape "$OLD_USER_DB")|$(regex_escape "$OLD_SYS_DATA/git-cache")|$(regex_escape "$OLD_USER_DATA/git-cache")"
	old_sb_re="$(regex_escape "$OLD_SYS_DATA/logs/singbox")|$(regex_escape "$OLD_USER_DATA/logs/singbox")"
	# 只匹配旧可执行文件/旧数据路径，避免误匹配仓库目录名（如 /home/.../proxytool）。
	old_bin_re="$(regex_escape "$LIBEXEC_ROOT/proxytool")|$(regex_escape "$LIBEXEC_ROOT/sing-box")|$(regex_escape "$LOGIN_HOME/.local/libexec")|$(regex_escape "$LOGIN_HOME/.local/bin/sing-box")|$(regex_escape "$TUN_BIN")"
	wait_writers_stopped "旧部署" "$old_db_re" "$old_sb_re" "$old_bin_re" ||
		fail "旧部署仍有相关进程未退出，拒绝备份/迁移（请检查上方进程列表）"
}

# ---------------- 数据备份与校验 ----------------
backup_one_deployment() {
	local label="$1" config_toml="$2" subs_json="$3" data_dir="$4" dst="$5"
	local db="$data_dir/state.db"
	echo "== 备份 $label 配置与 SQLite（含 WAL） =="
	install -d -o root -g root -m 0700 "$dst"
	install -o root -g root -m 0600 "$config_toml" "$dst/config.toml"
	install -o root -g root -m 0600 "$subs_json" "$dst/subs.json"
	sqlite_snapshot "$db" "$dst/state.db"
	chmod 0600 "$dst/state.db"

	# 校验快照与源库一致（nodes/subs/逻辑摘要与版本），并记录条数
	local src_stats dst_stats
	src_stats="$(sqlite_stats "$db")"
	dst_stats="$(sqlite_stats "$dst/state.db")"
	[[ "$src_stats" == "$dst_stats" ]] || fail "$label SQLite 快照与源库逻辑不一致：源=$src_stats 备份=$dst_stats"
	local n_subs_file n_subs_copy
	n_subs_file="$(subs_count "$subs_json")"
	n_subs_copy="$(subs_count "$dst/subs.json")"
	[[ "$n_subs_file" == "$n_subs_copy" ]] || fail "$label subs.json 备份条数不一致：$n_subs_file != $n_subs_copy"
	sha256_of "$config_toml" >/dev/null
	[[ "$(sha256_of "$config_toml")" == "$(sha256_of "$dst/config.toml")" ]] || fail "$label config.toml 备份不一致"
	[[ "$(sha256_of "$subs_json")" == "$(sha256_of "$dst/subs.json")" ]] || fail "$label subs.json 备份不一致"

	if [[ -d "$data_dir/git-cache" ]]; then
		echo "== 备份 $label git-cache =="
		cp -a "$data_dir/git-cache" "$dst/git-cache" || fail "$label git-cache 备份失败"
		verify_tree_equal "$data_dir/git-cache" "$dst/git-cache" "$label git-cache 备份"
	else
		warn "$label 旧数据目录没有 git-cache，跳过"
	fi
	# 备份快照的 nodes/subs 数量与逻辑摘要记录到文件，回滚与迁移后校验复用
	printf '%s\n' "$dst_stats" >"$dst/sqlite-stats.txt"
	chmod 0600 "$dst/sqlite-stats.txt"
}

backup_old_tun_and_ssh() {
	echo "== 备份旧 /etc/proxytool 与 TUN 二进制 =="
	if path_exists "$TUN_CONFIG_DIR"; then
		local rel
		rel="$(root_rel "$TUN_CONFIG_DIR")"
		tar --numeric-owner -C "${ROOT:-/}" -cf "$BACKUP_DIR/etc-proxytool.tar" -- "$rel" ||
			fail "备份 $TUN_CONFIG_DIR 失败"
		chmod 0600 "$BACKUP_DIR/etc-proxytool.tar"
	fi
	backup_file_if_exists "$TUN_BIN" "$BACKUP_DIR/old/sing-box-tun" || true
	backup_file_if_exists "$WAIT_READY_BIN" "$BACKUP_DIR/old/wait-proxy-ready" || true
	backup_file_if_exists "$ROOT/usr/local/bin/proxytool" "$BACKUP_DIR/old/proxytool-cli" || true

	echo "== 备份旧 SSH 文件（root 独占） =="
	install -d -o root -g root -m 0700 "$BACKUP_DIR/ssh"
	if [[ -d "$OLD_SYS_SSH" ]]; then
		install -d -o root -g root -m 0700 "$BACKUP_DIR/ssh/old-system"
		cp -a "$OLD_SYS_SSH/." "$BACKUP_DIR/ssh/old-system/" || fail "备份旧系统 SSH 目录失败"
		chown -R root:root "$BACKUP_DIR/ssh/old-system"
		find "$BACKUP_DIR/ssh/old-system" -type d -exec chmod 0700 {} +
		find "$BACKUP_DIR/ssh/old-system" -type f -exec chmod 0600 {} +
	fi
	if [[ -n "$LOGIN_KEY_ARG" ]]; then
		install -d -o root -g root -m 0700 "$BACKUP_DIR/ssh/login"
		local name
		name="$(basename "$LOGIN_KEY_ARG")"
		install -o root -g root -m 0600 "$LOGIN_KEY_ARG" "$BACKUP_DIR/ssh/login/$name" ||
			fail "备份显式指定的 SSH 密钥失败：$LOGIN_KEY_ARG"
		if [[ -f "$LOGIN_HOME/.ssh/known_hosts" ]]; then
			install -o root -g root -m 0600 "$LOGIN_HOME/.ssh/known_hosts" "$BACKUP_DIR/ssh/login/known_hosts"
		fi
	else
		echo "提示：未指定 --login-key，不备份也不复制登录用户个人 SSH 私钥（符合 ADR-0006）"
	fi
}

# 保存所有需要回滚的元数据/状态。
record_initial_state() {
	state_set status str "migrating"
	state_set backup_dir str "$BACKUP_DIR"
	state_set backup_complete bool "false"
	state_set login_user str "$LOGIN_USER"
	state_set login_home str "$LOGIN_HOME"
	state_set login_uid int "$LOGIN_UID"
	state_set login_gid int "$LOGIN_GID"
	state_set login_key str "${LOGIN_KEY_ARG:-}"

	state_set old_sys_server_enabled bool "$([[ "$OLD_SYS_SERVER_FILE_STATE" == enabled ]] && echo true || echo false)"
	state_set old_sys_server_active bool "$([[ "$OLD_SYS_SERVER_ACTIVE_STATE" == active ]] && echo true || echo false)"
	state_set old_sys_proxy_enabled bool "$([[ "$OLD_SYS_PROXY_FILE_STATE" == enabled ]] && echo true || echo false)"
	state_set old_sys_proxy_active bool "$([[ "$OLD_SYS_PROXY_ACTIVE_STATE" == active ]] && echo true || echo false)"
	state_set old_user_server_enabled bool "$([[ "$OLD_USER_SERVER_FILE_STATE" == enabled ]] && echo true || echo false)"
	state_set old_user_server_active bool "$([[ "$OLD_USER_SERVER_ACTIVE_STATE" == active ]] && echo true || echo false)"
	state_set old_user_proxy_enabled bool "$([[ "$OLD_USER_PROXY_FILE_STATE" == enabled ]] && echo true || echo false)"
	state_set old_user_proxy_active bool "$([[ "$OLD_USER_PROXY_ACTIVE_STATE" == active ]] && echo true || echo false)"
	state_set old_tun_enabled bool "$([[ "$OLD_TUN_FILE_STATE" == enabled ]] && echo true || echo false)"
	state_set old_tun_active bool "$([[ "$OLD_TUN_ACTIVE_STATE" == active ]] && echo true || echo false)"
	state_set old_tun_loaded bool "$([[ "$OLD_TUN_LOAD" != not-found ]] && echo true || echo false)"
	state_set old_tun_unit_existed bool "$(path_exists "$OLD_TUN_UNIT" && echo true || echo false)"
	state_set old_tun_config_dir_existed bool "$(path_exists "$TUN_CONFIG_DIR" && echo true || echo false)"
	state_set old_tun_bin_existed bool "$(path_exists "$TUN_BIN" && echo true || echo false)"
	state_set old_wait_ready_existed bool "$(path_exists "$WAIT_READY_BIN" && echo true || echo false)"
	state_set old_cli_existed bool "$(path_exists "$ROOT/usr/local/bin/proxytool" && echo true || echo false)"
	state_set usr_local_bin_existed bool "$([[ -d "$ROOT/usr/local/bin" ]] && echo true || echo false)"
	state_set usr_local_bin_meta str "$(path_meta "$ROOT/usr/local/bin")"
	state_set libexec_root_existed bool "$([[ -d "$LIBEXEC_ROOT" ]] && echo true || echo false)"
	state_set libexec_root_meta str "$(path_meta "$LIBEXEC_ROOT")"
	state_set state_root_existed bool "$([[ -d "$STATE_ROOT" ]] && echo true || echo false)"
	state_set state_root_meta str "$(path_meta "$STATE_ROOT")"
	state_set run_root_existed bool "$([[ -d "$RUN_ROOT" ]] && echo true || echo false)"
	state_set run_root_meta str "$(path_meta "$RUN_ROOT")"
	state_set old_sys_config_meta str "$(path_meta "$OLD_SYS_CONFIG")"
	state_set old_sys_data_meta str "$(path_meta "$OLD_SYS_DATA")"
	state_set old_sys_ssh_meta str "$(path_meta "$OLD_SYS_SSH")"

	state_set main_base_existed bool "$(path_exists "$MAIN_BASE" && echo true || echo false)"
	state_set backup_base_existed bool "$(path_exists "$BACKUP_BASE" && echo true || echo false)"
	state_set main_user_existed bool "$(id -u "$MAIN_USER" >/dev/null 2>&1 && echo true || echo false)"
	state_set main_group_existed bool "$(getent group "$MAIN_GROUP" >/dev/null 2>&1 && echo true || echo false)"
	state_set backup_user_existed bool "$(id -u "$BACKUP_USER" >/dev/null 2>&1 && echo true || echo false)"
	state_set backup_group_existed bool "$(getent group "$BACKUP_GROUP" >/dev/null 2>&1 && echo true || echo false)"
	state_set tun_user_existed bool "$(id -u "$TUN_USER" >/dev/null 2>&1 && echo true || echo false)"
	state_set tun_group_existed bool "$(getent group "$TUN_USER" >/dev/null 2>&1 && echo true || echo false)"
	state_set client_group_existed bool "$(getent group "$CLIENT_GROUP" >/dev/null 2>&1 && echo true || echo false)"
	local in_group=false
	if getent group "$CLIENT_GROUP" >/dev/null 2>&1 &&
		id -nG "$LOGIN_USER" 2>/dev/null | tr ' ' '\n' | grep -qx "$CLIENT_GROUP"; then
		in_group=true
	fi
	state_set login_in_client_group bool "$in_group"
}

# ---------------- 迁移：安装、复制、启动与验收 ----------------
install_new_deployments() {
	echo "== 安装 main / backup 新部署（--no-start，暂不启用 TUN） =="
	PROXYTOOL_SKIP_TUN_SYNC=1 bash "$SCRIPT_DIR/install-server.sh" \
		--server main \
		--binary "$SERVER_BINARY" \
		--cli "$CLI_BINARY" \
		--sing-box "$SING_BOX_SRC" \
		--client-user "$LOGIN_USER" \
		--no-start || fail "安装 main 部署失败"
	PROXYTOOL_SKIP_TUN_SYNC=1 bash "$SCRIPT_DIR/install-server.sh" \
		--server backup \
		--binary "$SERVER_BINARY" \
		--sing-box "$SING_BOX_SRC" \
		--client-user "$LOGIN_USER" \
		--no-start || fail "安装 backup 部署失败"
	NEW_CLI="$ROOT/usr/local/bin/proxytool"
	validate_trusted_root_executable "$NEW_CLI"
}

copy_one_deployment_data() {
	local label="$1" src="$2" data_dir="$3" user="$4" group="$5"
	echo "== 写入 $label SQLite 与 git-cache =="
	install -o "$user" -g "$group" -m 0600 "$src/state.db" "$data_dir/state.db" ||
		fail "$label 写入 state.db 失败"
	[[ "$(sha256_of "$src/state.db")" == "$(sha256_of "$data_dir/state.db")" ]] ||
		fail "$label 目标 state.db 与一致性快照不一致"
	if [[ -d "$src/git-cache" ]]; then
		cp -a "$src/git-cache" "$data_dir/git-cache" || fail "$label 复制 git-cache 失败"
		chown -R "$user:$group" "$data_dir/git-cache" || fail "$label 设置 git-cache 属主失败"
		verify_tree_equal "$src/git-cache" "$data_dir/git-cache" "$label git-cache"
	fi
	# 清理不应复制到新部署的旧运行产物（快照目录本来就不含 logs/bak）
	if [[ -e "$data_dir/state.db-wal" || -e "$data_dir/state.db-shm" ]]; then
		fail "$label 新数据目录存在意外的 SQLite WAL/SHM 文件"
	fi
}

apply_legacy_settings_offline() {
	local server="$1" src="$2" user="$3" group="$4"
	local unit="proxytool-server@$server.service"
	local db="$STATE_ROOT/$server/data/state.db"
	echo "== 停机写入 $server 旧 config.toml 有效 settings（避免触发测量误失效） =="
	local pid
	pid="$(system_prop "$unit" MainPID)"
	"$SYSTEMCTL" stop "$unit" || fail "停止 $unit 以写入旧 settings 失败"
	local i active
	for i in $(seq 1 40); do
		active="$(system_prop "$unit" ActiveState)"
		[[ "$active" == "inactive" || "$active" == "failed" ]] && break
		sleep 0.25
	done
	[[ "$active" == "inactive" || "$active" == "failed" ]] || fail "$unit 未停止（ActiveState=$active）"
	wait_pid_gone "$pid" "$unit"
	local db_re bin_re
	db_re="$(regex_escape "$db")"
	bin_re="$(regex_escape "$LIBEXEC_ROOT/$server/proxytool-server")"
	wait_writers_stopped "$server 离线导入" "$db_re" "$db_re" "$bin_re" ||
		fail "$server 仍有数据库写入者未退出，拒绝离线写入 settings"
	python3 "$SCRIPT_DIR/verify-migration.py" --apply-settings "$db" "$src/config.toml" ||
		fail "$server 写入旧 config.toml 到 SQLite settings 失败"
	local f
	for f in "$db" "$db-wal" "$db-shm"; do
		if [[ -e "$f" ]]; then
			chown "$user:$group" "$f" || fail "$server 恢复 $f 属主失败"
			chmod 0600 "$f" || fail "$server 恢复 $f 权限失败"
		fi
	done
	start_and_verify_server "$server"
}

import_legacy_config_via_rpc() {
	local server="$1" src="$2"
	local cfg_toml="$src/config.toml" subs_json="$src/subs.json"
	echo "== 一次性导入 $server 旧 config.toml / subs.json 至 SQLite v5 =="
	local patch_json
	patch_json="$(python3 - "$cfg_toml" "$server" <<'PY'
import ipaddress, json, sys, tomllib

path, server = sys.argv[1], sys.argv[2]
with open(path, "rb") as fh:
    raw = tomllib.load(fh)

ALLOWED = {
    "auto_recover", "recover_retry_secs", "recover_max_retry_secs",
    "auto_update", "update_interval_hours", "update_on_exhausted", "update_cooldown_secs",
    "test_concurrency", "page_size", "ip_api_url", "listen_addr",
    "watch_interval_secs", "watch_timeout_secs", "watch_fail_threshold", "watch_cooldown_secs",
    "replace_speed_ratio", "probe_batch_size", "probe_max_batches", "probe_concurrency",
    "probe_timeout", "verify_timeout_secs", "probe_url", "include_enabled", "include", "countries",
}
patch = {}
unknown = []
for k, v in raw.items():
    if k in ALLOWED:
        patch[k] = v
    else:
        unknown.append(k)
if unknown:
    print(f"警告：{server} 旧 config.toml 含已忽略的旧字段：{', '.join(sorted(unknown))}", file=sys.stderr)
if "listen_addr" in patch:
    try:
        ip = ipaddress.ip_address(str(patch["listen_addr"]).strip())
        if not ip.is_loopback:
            print(f"警告：{server} 保留旧 listen_addr={ip}（非回环地址，代理端口无认证，建议按需收敛为 127.0.0.1）", file=sys.stderr)
    except ValueError:
        raise SystemExit(f"{server} 旧 listen_addr 非法：{patch['listen_addr']!r}")
print(json.dumps(patch, ensure_ascii=False))
PY
)" || fail "$server 解析旧 config.toml 失败"
	if [[ "$patch_json" != "{}" ]]; then
		run_new_cli_as_login "$server" settings set --json "$patch_json" ||
			fail "$server 导入旧 config.toml 到 settings 失败"
	fi
	local subs_lines
	subs_lines="$(python3 - "$subs_json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
if not isinstance(data, list):
    raise SystemExit("subs.json 必须是数组")
for item in data:
    if not isinstance(item, dict) or not item.get("name") or not item.get("url"):
        raise SystemExit(f"subs.json 含非法条目：{item!r}")
    name = str(item["name"]).strip()
    url = str(item["url"]).strip()
    if "\t" in name or "\n" in name or "\t" in url or "\n" in url:
        raise SystemExit(f"subs.json 含控制字符：{item!r}")
    print(f"{name}\t{url}")
PY
)" || fail "$server 解析旧 subs.json 失败"
	if [[ -n "$subs_lines" ]]; then
		echo "提示：$server 迁移订阅定义时旧 subs.updated_at 将重置为 NULL（仅影响刷新调度，不影响已保留节点）"
		while IFS=$'\t' read -r name url; do
			[[ -n "$name" ]] || continue
			run_new_cli_as_login "$server" sub add "$name" "$url" ||
				fail "$server 导入订阅 $name 失败（若为非 github.com 的 git+ssh 主机，请先在 unit 中配置 PROXYTOOL_ALLOWED_GIT_HOSTS）"
		done <<<"$subs_lines"
	fi
}

copy_main_ssh() {
	echo "== 准备 main SSH 目录（重写旧 /var/lib/proxytool/.ssh 路径） =="
	[[ -d "$MAIN_SSH" && ! -L "$MAIN_SSH" ]] || fail "main SSH 目录不存在或非法：$MAIN_SSH"
	if [[ -d "$BACKUP_DIR/ssh/old-system" ]]; then
		cp -a "$BACKUP_DIR/ssh/old-system/." "$MAIN_SSH/" || fail "复制旧系统 SSH 到 main 失败"
	fi
	python3 - "$MAIN_SSH" "/var/lib/proxytool/.ssh" "/var/lib/proxytool/main/.ssh" <<'PY' || fail "重写 main SSH 旧路径失败"
import os, sys
root, old, new = sys.argv[1], sys.argv[2], sys.argv[3]
old_b, new_b = old.encode(), new.encode()
for base, dirs, files in os.walk(root, followlinks=False):
    for name in dirs + files:
        p = os.path.join(base, name)
        if os.path.islink(p):
            t = os.readlink(p)
            if old in t:
                os.unlink(p)
                os.symlink(t.replace(old, new), p)
        elif os.path.isfile(p):
            with open(p, "rb") as fh:
                data = fh.read()
            if old_b in data:
                tmp = p + ".rewrite.tmp"
                with open(tmp, "wb") as fh:
                    fh.write(data.replace(old_b, new_b))
                os.chmod(tmp, os.stat(p).st_mode & 0o7777)
                os.replace(tmp, p)
# 确认没有残留旧路径
for base, dirs, files in os.walk(root, followlinks=False):
    for name in dirs + files:
        p = os.path.join(base, name)
        if os.path.islink(p):
            if old in os.readlink(p):
                raise SystemExit(f"符号链接仍含旧路径：{p}")
        elif os.path.isfile(p):
            with open(p, "rb") as fh:
                if old_b in fh.read():
                    raise SystemExit(f"文件仍含旧路径：{p}")
PY
	chown -R "$MAIN_USER:$MAIN_GROUP" "$MAIN_SSH" || fail "设置 main SSH 属主失败"
	find "$MAIN_SSH" -type d -exec chmod 0700 {} +
	find "$MAIN_SSH" -type f -exec chmod go-rwx {} +
	chmod 0700 "$MAIN_SSH"
}

copy_backup_ssh() {
	if [[ -z "$LOGIN_KEY_ARG" ]]; then
		echo "== 跳过 backup SSH 私钥复制（未指定 --login-key，符合 ADR-0006） =="
		return 0
	fi
	echo "== 准备 backup SSH 目录（显式密钥 -> clone_key + 受管 config，不复制个人 Host 配置） =="
	local login_key="$LOGIN_KEY_ARG"
	[[ -d "$BACKUP_SSH" && ! -L "$BACKUP_SSH" ]] || fail "backup SSH 目录不存在或非法：$BACKUP_SSH"
	install -o "$BACKUP_USER" -g "$BACKUP_GROUP" -m 0600 "$LOGIN_HOME/.ssh/known_hosts" "$BACKUP_SSH/known_hosts" ||
		fail "复制 known_hosts 到 backup 失败"
	install -o "$BACKUP_USER" -g "$BACKUP_GROUP" -m 0600 "$login_key" "$BACKUP_SSH/clone_key" ||
		fail "复制 clone_key 到 backup 失败"
	cat >"$WORKDIR/backup-ssh-config" <<'EOF'
# proxytool-managed-config
Host *
	IdentityFile ~/.ssh/clone_key
	IdentitiesOnly yes
	IdentityAgent none
	BatchMode yes
	StrictHostKeyChecking yes
	ConnectTimeout 15
EOF
	install -o "$BACKUP_USER" -g "$BACKUP_GROUP" -m 0600 "$WORKDIR/backup-ssh-config" "$BACKUP_SSH/config" ||
		fail "写入 backup SSH 受管 config 失败"
	chmod 0700 "$BACKUP_SSH"
	chown "$BACKUP_USER:$BACKUP_GROUP" "$BACKUP_SSH"
	[[ "$(sha256_of "$login_key")" == "$(sha256_of "$BACKUP_SSH/clone_key")" ]] ||
		fail "backup clone_key 与登录用户私钥不一致"
	[[ "$(sha256_of "$LOGIN_HOME/.ssh/known_hosts")" == "$(sha256_of "$BACKUP_SSH/known_hosts")" ]] ||
		fail "backup known_hosts 与登录用户 known_hosts 不一致"
	grep -q '^Host \*$' "$BACKUP_SSH/config" || fail "backup SSH config 缺少 Host *"
	grep -q 'IdentityFile ~/.ssh/clone_key' "$BACKUP_SSH/config" || fail "backup SSH config 缺少 IdentityFile"
	for opt in 'IdentitiesOnly yes' 'IdentityAgent none' 'BatchMode yes' 'StrictHostKeyChecking yes' 'ConnectTimeout 15'; do
		grep -qF "$opt" "$BACKUP_SSH/config" || fail "backup SSH config 缺少 $opt"
	done
	[[ "$(stat -c '%U:%G %a' "$BACKUP_SSH")" == "$BACKUP_USER:$BACKUP_GROUP 700" ]] ||
		fail "backup SSH 目录权限异常"
	[[ "$(stat -c '%U:%G %a' "$BACKUP_SSH/clone_key")" == "$BACKUP_USER:$BACKUP_GROUP 600" ]] ||
		fail "backup clone_key 权限异常"
}

copy_data_and_ssh() {
	copy_one_deployment_data "main" "$BACKUP_DIR/main" "$MAIN_DATA" "$MAIN_USER" "$MAIN_GROUP"
	copy_one_deployment_data "backup" "$BACKUP_DIR/backup" "$BACKUP_DATA" "$BACKUP_USER" "$BACKUP_GROUP"
	copy_main_ssh
	copy_backup_ssh
}

start_and_verify_server() {
	local server="$1"
	local unit="proxytool-server@$server.service"
	local socket="$RUN_ROOT/$server/server.sock"
	echo "== 启动并校验 $unit =="
	"$SYSTEMCTL" enable "$unit" >/dev/null || fail "启用 $unit 失败"
	[[ "$(system_prop "$unit" UnitFileState)" == "enabled" ]] ||
		fail "$unit 启用后 UnitFileState 非 enabled"
	if ! "$SYSTEMCTL" restart "$unit"; then
		journalctl -u "$unit" -n 40 --no-pager >&2 || true
		fail "启动 $unit 失败"
	fi
	local i
	for i in $(seq 1 80); do
		[[ -S "$socket" ]] && break
		sleep 0.25
	done
	[[ -S "$socket" ]] || fail "$unit 已启动但 Socket 未出现：$socket"
	[[ "$(system_prop "$unit" ActiveState)" == "active" ]] || fail "$unit 未处于 active"
	local pid
	pid="$(system_prop "$unit" MainPID)"
	[[ "$pid" =~ ^[0-9]+$ && "$pid" != "0" ]] || fail "$unit MainPID 非法：$pid"
	# 确保 Server Ready 且 RPC 可用（以已加入 proxytool-client 的 LOGIN_USER 降权执行，不以 root 跑 CLI）
	run_new_cli_as_login "$server" status --json >"$WORKDIR/status-initial-$server.json" ||
		fail "$unit 控制面 RPC 不可用"
}

verify_new_db_matches_backup() {
	local server="$1"
	python3 "$SCRIPT_DIR/verify-migration.py" \
		"$BACKUP_DIR/$server/state.db" \
		"$STATE_ROOT/$server/data/state.db" \
		"$BACKUP_DIR/$server/config.toml" \
		"$BACKUP_DIR/$server/subs.json" ||
		fail "$server 迁移后 SQLite v5 业务语义校验失败"
}

run_new_cli_as_login() {
	local server="$1"
	shift
	validate_trusted_root_executable "$NEW_CLI"
	runuser -u "$LOGIN_USER" -- env -u PROXYTOOL_RUN_DIR -u PROXYTOOL_SOCKET \
		HOME="$LOGIN_HOME" PROXYTOOL_SOCKET="$RUN_ROOT/$server/server.sock" \
		"$NEW_CLI" --server "$server" "$@"
}

run_cli_tolerate_committed_fail() {
	local label="$1"
	shift
	local out rc
	set +e
	out="$("$@" 2>&1)"
	rc=$?
	set -e
	if ((rc == 0)); then
		[[ -n "$out" ]] && printf '%s\n' "$out"
		return 0
	fi
	if [[ "$out" == *"期望状态已提交"* && "$out" != *"请求被拒绝"* ]]; then
		echo "提示：$label 返回非零但期望状态已提交，继续以 proxy list 校验：$out" >&2
		return 0
	fi
	fail "$label 失败（期望状态未确认）：$out"
}

verify_proxy_default() {
	local server="$1" port="$2"
	local list_file="$WORKDIR/proxy-list-$server.json"
	local settings_file="$WORKDIR/settings-$server.json"
	run_new_cli_as_login "$server" proxy list --json >"$list_file" ||
		fail "读取 $server proxy list --json 失败"
	run_new_cli_as_login "$server" settings get >"$settings_file" ||
		fail "读取 $server settings get 失败"
	python3 - "$list_file" "$settings_file" "$server" "$port" <<'PY' || fail "$server default Proxy 校验失败"
import json, sys
path, settings_path, server, port = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
data = json.load(open(path, encoding="utf-8"))
settings = json.load(open(settings_path, encoding="utf-8"))
if not isinstance(data, list):
    raise SystemExit(f"{server} proxy list 返回非数组")
rows = [x for x in data if isinstance(x, dict) and x.get("name") == "default"]
if len(rows) != 1:
    raise SystemExit(f"{server} default Proxy 数量异常：{len(rows)}")
row = rows[0]
if int(row.get("port", -1)) != port:
    raise SystemExit(f"{server} default 端口={row.get('port')} 预期={port}")
if row.get("enabled") is not True:
    raise SystemExit(f"{server} default enabled={row.get('enabled')} 预期=true")
if row.get("kind") != "persistent":
    raise SystemExit(f"{server} default kind={row.get('kind')} 预期=persistent")
policy = row.get("policy") or {}
non_null = {k: v for k, v in policy.items() if v is not None}
if non_null:
    raise SystemExit(f"{server} default Proxy 应继承默认策略，但存在覆盖项：{non_null}")
eff = row.get("effective_policy") or {}
if eff.get("listen_addr") != settings.get("listen_addr"):
    raise SystemExit(f"{server} default effective_policy.listen_addr={eff.get('listen_addr')} != settings={settings.get('listen_addr')}")
if eff.get("countries") != settings.get("countries"):
    raise SystemExit(f"{server} default effective_policy.countries={eff.get('countries')} != settings={settings.get('countries')}")
print(f"{server} default Proxy 校验通过：port={port} enabled=true policy=inherit")
PY
}

verify_ssh_credentials() {
	echo "== 校验目标 UID 对 SSH 凭据的可读性与可用性 =="
	if [[ -n "$LOGIN_KEY_ARG" || -e "$BACKUP_SSH/clone_key" ]]; then
		runuser -u "$BACKUP_USER" -- test -r "$BACKUP_SSH/known_hosts" ||
			fail "backup 用户无法读取 $BACKUP_SSH/known_hosts"
		runuser -u "$BACKUP_USER" -- test -r "$BACKUP_SSH/clone_key" ||
			fail "backup 用户无法读取 $BACKUP_SSH/clone_key"
		if command -v ssh-keygen >/dev/null 2>&1; then
			runuser -u "$BACKUP_USER" -- ssh-keygen -y -P "" -f "$BACKUP_SSH/clone_key" >/dev/null ||
				fail "backup clone_key 无法在非交互（无口令）模式下由 $BACKUP_USER 解析使用"
		else
			warn "缺少 ssh-keygen，跳过 clone_key 非交互可用性解析检查"
		fi
	else
		echo "backup 未配置 clone_key（未默认复制登录用户个人 SSH 私钥，符合 ADR-0006）"
	fi
	if [[ -f "$MAIN_SSH/known_hosts" ]]; then
		runuser -u "$MAIN_USER" -- test -r "$MAIN_SSH/known_hosts" ||
			fail "main 用户无法读取 $MAIN_SSH/known_hosts"
	fi
}

create_and_enable_default_proxy() {
	local server="$1" port="$2"
	echo "== 创建并启用 $server 持久 Proxy default（:$port） =="
	run_cli_tolerate_committed_fail "创建 $server default Proxy" \
		run_new_cli_as_login "$server" proxy create default --port "$port"
	run_cli_tolerate_committed_fail "启用 $server default Proxy" \
		run_new_cli_as_login "$server" proxy enable default
	verify_proxy_default "$server" "$port"
}

verify_client_access() {
	local server="$1" user="$2"
	local runtime="$RUN_ROOT/$server" socket="$RUN_ROOT/$server/server.sock"
	local data_dir="$STATE_ROOT/$server/data"
	[[ "$(stat -c '%U:%G %a' "$socket")" == "$user:$CLIENT_GROUP 660" ]] ||
		fail "$server Socket 权限异常：$(stat -c '%U:%G %a' "$socket")"
	local runtime_meta
	runtime_meta="$(stat -c '%U:%G %a' "$runtime")"
	[[ "$runtime_meta" == "$user:$CLIENT_GROUP 2750" ]] ||
		fail "$server RuntimeDirectory 权限异常：$runtime（$runtime_meta，预期 $user:$CLIENT_GROUP 2750）"
	runuser -u "$LOGIN_USER" -- python3 - "$runtime" "$socket" "$data_dir" "$server" <<'PY' ||
import os, socket, sys
runtime, sock_path, data_dir, server = sys.argv[1:]
if not os.access(runtime, os.X_OK):
    raise SystemExit(f"{server}: {sys.argv[0]} 无法遍历 RuntimeDirectory {runtime}")
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
try:
    s.connect(sock_path)
finally:
    s.close()
try:
    os.listdir(data_dir)
except PermissionError:
    pass
else:
    raise SystemExit(f"{server}: 登录用户不应能读取业务数据目录 {data_dir}")
try:
    with open(os.path.join(data_dir, "state.db"), "rb"):
        pass
except PermissionError:
    pass
else:
    raise SystemExit(f"{server}: 登录用户不应能读取 state.db")
PY
		fail "$server 客户端权限验证失败（登录用户应可访问 Socket 但不能读取业务数据）"
}

verify_tun_result() {
	echo "== 校验新 TUN 配置与状态（默认 disabled/inactive） =="
	local main_uid backup_uid tun_uid
	main_uid="$(id -u "$MAIN_USER")" || fail "无法解析 $MAIN_USER UID"
	backup_uid="$(id -u "$BACKUP_USER")" || fail "无法解析 $BACKUP_USER UID"
	tun_uid="$(id -u "$TUN_USER")" || fail "无法解析 $TUN_USER UID"
	[[ "$(tun_config_port "$TUN_CONFIG")" == "10808" ]] || fail "新 TUN 上游端口不是 10808"
	python3 - "$TUN_CONFIG" "$main_uid" "$backup_uid" "$tun_uid" <<'PY' || fail "TUN exclude_uid 未包含全部 Server UID 与 TUN UID"
import json, sys
cfg = json.load(open(sys.argv[1], encoding="utf-8"))
tun = next(i for i in cfg["inbounds"] if i.get("type") == "tun")
uids = set(int(x) for x in tun.get("exclude_uid", []))
want = [int(x) for x in sys.argv[2:]]
missing = [u for u in want if u not in uids]
if missing:
    raise SystemExit(f"exclude_uid={sorted(uids)} 缺少 {missing}")
print(f"TUN exclude_uid 校验通过：{sorted(uids)}")
PY
	# 旧 tun-exclude.txt 若存在，安装后应保持内容不变（保留原分流规则）
	if [[ -f "$BACKUP_DIR/etc-proxytool.tar" ]]; then
		local rel
		rel="$(root_rel "$TUN_EXCLUDE_FILE")"
		if tar -tf "$BACKUP_DIR/etc-proxytool.tar" | grep -qx "$rel"; then
			local old_hash new_hash
			old_hash="$(tar -xOf "$BACKUP_DIR/etc-proxytool.tar" "$rel" | sha256sum | awk '{print $1}')"
			new_hash="$(sha256_of "$TUN_EXCLUDE_FILE")"
			[[ "$old_hash" == "$new_hash" ]] || fail "新 TUN 的 tun-exclude.txt 与旧配置不一致"
		fi
	fi
	local active file_state
	active="$(system_prop "$TUN_UNIT_NAME" ActiveState)"
	case "$active" in
	inactive | failed) ;;
	*) fail "新 TUN 安装后不应处于活动状态：ActiveState=$active" ;;
	esac
	file_state="$(system_prop "$TUN_UNIT_NAME" UnitFileState)"
	[[ "$file_state" != "enabled" && "$file_state" != "enabled-runtime" ]] ||
		fail "新 TUN 安装后不应 enabled：UnitFileState=$file_state"
	[[ "$(system_prop "$TUN_UNIT_NAME" LoadState)" == "loaded" ]] ||
		fail "新 TUN 单元未加载"
}

install_new_tun() {
	echo "== 安装新 TUN 单元（--no-start，不自动启用） =="
	PROXYTOOL_SKIP_TUN_SYNC=0 bash "$SCRIPT_DIR/install-tun.sh" \
		--port 10808 \
		--sing-box "$SING_BOX_SRC" \
		--no-start || fail "安装新 TUN 失败"
	verify_tun_result
}

# 比较 live 与 saved 文件 SHA-256；异常或缺失直接 fail。
verify_file_unchanged() {
	local live="$1" saved="$2" label="$3" live_hash saved_hash
	[[ -f "$live" && ! -L "$live" ]] || fail "$label 文件不存在或非法：$live"
	[[ -f "$saved" && ! -L "$saved" ]] || fail "$label 备份不存在或非法：$saved"
	live_hash="$(sha256_of "$live")" || fail "$label 无法计算摘要：$live"
	saved_hash="$(sha256_of "$saved")" || fail "$label 无法计算备份摘要：$saved"
	[[ "$live_hash" == "$saved_hash" ]] || fail "$label 与备份不一致"
}

verify_old_data_unchanged() {
	echo "== 校验旧部署数据未被修改 =="
	local pairs=(
		"$OLD_SYS_CONFIG_TOML|$BACKUP_DIR/main/config.toml|旧系统 config.toml"
		"$OLD_SYS_SUBS|$BACKUP_DIR/main/subs.json|旧系统 subs.json"
		"$OLD_USER_CONFIG_TOML|$BACKUP_DIR/backup/config.toml|旧用户 config.toml"
		"$OLD_USER_SUBS|$BACKUP_DIR/backup/subs.json|旧用户 subs.json"
	)
	local item live saved label
	for item in "${pairs[@]}"; do
		IFS='|' read -r live saved label <<<"$item"
		verify_file_unchanged "$live" "$saved" "$label"
	done
	local db_pair live_db saved_db live_stats saved_stats
	for db_pair in \
		"$OLD_SYS_DB|$BACKUP_DIR/main/state.db|旧系统 SQLite" \
		"$OLD_USER_DB|$BACKUP_DIR/backup/state.db|旧用户 SQLite"; do
		IFS='|' read -r live_db saved_db label <<<"$db_pair"
		live_stats="$(sqlite_stats "$live_db")" || fail "$label 读取失败：$live_db"
		saved_stats="$(sqlite_stats "$saved_db")" || fail "$label 备份读取失败：$saved_db"
		[[ "$live_stats" == "$saved_stats" ]] || fail "$label 与一致性备份不一致"
	done
	for pair in main backup; do
		if [[ -d "$BACKUP_DIR/$pair/git-cache" ]]; then
			local old_cache=""
			[[ "$pair" == "main" ]] && old_cache="$OLD_SYS_DATA/git-cache"
			[[ "$pair" == "backup" ]] && old_cache="$OLD_USER_DATA/git-cache"
			verify_tree_equal "$BACKUP_DIR/$pair/git-cache" "$old_cache" "$pair 旧 git-cache"
		fi
	done
	# 旧 SSH 文件只读使用，校验内容未变（备份副本已 chown/chmod，只比较内容）
	if [[ -d "$BACKUP_DIR/ssh/old-system" ]]; then
		verify_tree_equal "$OLD_SYS_SSH" "$BACKUP_DIR/ssh/old-system" "旧系统 SSH"
	fi
	if [[ -n "$LOGIN_KEY_ARG" ]]; then
		local key_name
		key_name="$(basename "$LOGIN_KEY_ARG")"
		verify_file_unchanged "$LOGIN_KEY_ARG" "$BACKUP_DIR/ssh/login/$key_name" "显式指定的 SSH 密钥"
		verify_file_unchanged "$LOGIN_HOME/.ssh/known_hosts" "$BACKUP_DIR/ssh/login/known_hosts" "登录用户 known_hosts"
	fi
}

verify_migrated_rpc_and_permissions() {
	local main_nodes backup_nodes
	main_nodes="$(awk '{print $1}' "$BACKUP_DIR/main/sqlite-stats.txt")"
	backup_nodes="$(awk '{print $1}' "$BACKUP_DIR/backup/sqlite-stats.txt")"
	local server expected
	for pair in "main|$main_nodes" "backup|$backup_nodes"; do
		IFS='|' read -r server expected <<<"$pair"
		run_new_cli_as_login "$server" status --json >"$WORKDIR/status-$server.json" ||
			fail "登录用户经 $server Socket 调用 status --json 失败"
		python3 - "$WORKDIR/status-$server.json" "$server" "$expected" <<'PY' || fail "$server RPC 状态校验失败"
import json, sys
path, server, expected = sys.argv[1], sys.argv[2], int(sys.argv[3])
data = json.load(open(path, encoding="utf-8"))
if data.get("deployment") != server:
    raise SystemExit(f"{server}: deployment={data.get('deployment')!r} 不符")
if int(data.get("nodes_total", -1)) != expected:
    raise SystemExit(f"{server}: nodes_total={data.get('nodes_total')} 预期={expected}")
if not isinstance(data.get("proxies"), list):
    raise SystemExit(f"{server}: status 缺少 proxies 列表")
print(f"{server} RPC 状态校验通过：nodes_total={expected}")
PY
	done
	verify_client_access main "$MAIN_USER"
	verify_client_access backup "$BACKUP_USER"
	verify_ssh_credentials
	local groups
	groups="$(id -nG "$LOGIN_USER")"
	grep -qw "$CLIENT_GROUP" <<<"$groups" || fail "$LOGIN_USER 未加入 $CLIENT_GROUP"
	[[ "$MAIN_DATA" != "$BACKUP_DATA" ]] ||
		fail "main 与 backup 路径未隔离"
}

do_migrate() {
	require_root "$@"
	require_cmd python3 install getcap id getent useradd groupadd usermod userdel groupdel gpasswd \
		runuser tar flock sha256sum stat "$SYSTEMCTL"
	resolve_login_user
	resolve_binaries
	preflight

	trap cleanup EXIT
	WORKDIR="$(mktemp -d)"
	chmod 0700 "$WORKDIR"
	[[ -d "$STATE_DIR" ]] && STATE_DIR_EXISTED=1
	[[ -f "$STATE_FILE" ]] && STATE_BEFORE_EXISTED=1
	if ((STATE_BEFORE_EXISTED)); then
		cp -a "$STATE_FILE" "$WORKDIR/state-before.json" || fail "无法保存迁移前状态文件备份"
	fi
	STATE_SNAPSHOT_TAKEN=1
	acquire_lock
	BACKUP_DIR="$BACKUP_ROOT/proxytool-$(date +%Y%m%d-%H%M%S)"
	[[ ! -e "$BACKUP_DIR" ]] || fail "备份目录已存在：$BACKUP_DIR（请重试）"
	if [[ ! -d "$BACKUP_ROOT" ]]; then
		install -d -o root -g root -m 0755 "$BACKUP_ROOT"
	fi
	BACKUP_DIR_CREATED=1
	install -d -o root -g root -m 0700 "$BACKUP_DIR"

	echo "== 备份旧 systemd 单元、TUN 配置与 SSH 文件 =="
	backup_system_units_tar
	backup_user_units_tar
	backup_old_tun_and_ssh

	echo "== 记录迁移前状态 =="
	record_initial_state
	ROLLBACK_ARMED=1

	stop_old_services_and_wait

	echo "== 生成一致性备份：$BACKUP_DIR =="
	backup_one_deployment "旧系统 10808（main）" "$OLD_SYS_CONFIG_TOML" "$OLD_SYS_SUBS" "$OLD_SYS_DATA" "$BACKUP_DIR/main"
	backup_one_deployment "旧用户 11808（backup）" "$OLD_USER_CONFIG_TOML" "$OLD_USER_SUBS" "$OLD_USER_DATA" "$BACKUP_DIR/backup"
	state_set backup_complete bool "true"
	chmod 0700 "$BACKUP_DIR"

	echo "== 安装并迁移到独立 Server 部署 =="
	install_new_deployments
	copy_data_and_ssh
	start_and_verify_server main
	apply_legacy_settings_offline main "$BACKUP_DIR/main" "$MAIN_USER" "$MAIN_GROUP"
	import_legacy_config_via_rpc main "$BACKUP_DIR/main"
	verify_new_db_matches_backup main
	start_and_verify_server backup
	apply_legacy_settings_offline backup "$BACKUP_DIR/backup" "$BACKUP_USER" "$BACKUP_GROUP"
	import_legacy_config_via_rpc backup "$BACKUP_DIR/backup"
	verify_new_db_matches_backup backup
	create_and_enable_default_proxy main 10808
	create_and_enable_default_proxy backup 11808
	install_new_tun
	verify_old_data_unchanged
	verify_migrated_rpc_and_permissions

	state_set status str "migrated"
	ROLLBACK_ARMED=0

	echo "== 迁移完成 =="
	echo "状态文件：$STATE_FILE（status=migrated）"
	echo "一致性备份（root 0700）：$BACKUP_DIR"
	echo "main   ：$MAIN_UNIT，Socket $RUN_ROOT/main/server.sock，default :10808，数据 $MAIN_DATA"
	echo "backup ：$BACKUP_UNIT，Socket $RUN_ROOT/backup/server.sock，default :11808，数据 $BACKUP_DATA"
	echo "TUN    ：$TUN_UNIT_NAME 已安装但未启用（disabled/inactive），exclude_uid 含 main/backup/tun UID"
	if state_bool old_tun_enabled || state_bool old_tun_active; then
		echo "注意：旧 TUN 迁移前状态 enabled=$(state_get old_tun_enabled) active=$(state_get old_tun_active)；迁移后 TUN 为 disabled/inactive。" >&2
		echo "      如需恢复 TUN 运行：sudo systemctl enable --now $TUN_UNIT_NAME" >&2
	fi
	if [[ -n "$LOGIN_KEY_ARG" ]]; then
		echo "11808 SSH：已复制显式指定的密钥 $LOGIN_KEY_ARG -> $BACKUP_SSH/clone_key（0600）；请确认其为单仓库只读 Deploy Key。"
	else
		echo "11808 SSH：未复制登录用户个人 SSH 私钥（符合 ADR-0006）。"
	fi
	echo "注意：迁移完整性仅证明历史节点数据未丢失，不能证明旧测量符合 ADR-0005 新口径。"
	echo "      验收后请执行 proxytool --server main probe 与 proxytool --server backup probe 重新验证。"
	echo "手动回滚：sudo $0 --rollback --backup-dir $BACKUP_DIR"
	echo "常规检查：proxytool --server main status && proxytool --server backup status"
}

# ---------------- 回滚 ----------------
RB_ERRORS=0

rb_fail() {
	echo "[回滚失败] $*" >&2
	RB_ERRORS=$((RB_ERRORS + 1))
}

load_rollback_state() {
	if [[ -n "$ROLLBACK_BACKUP_DIR" ]]; then
		[[ -d "$ROLLBACK_BACKUP_DIR" && ! -L "$ROLLBACK_BACKUP_DIR" ]] ||
			fail "备份目录不存在或非法：$ROLLBACK_BACKUP_DIR"
		[[ -f "$ROLLBACK_BACKUP_DIR/state.json" && ! -L "$ROLLBACK_BACKUP_DIR/state.json" ]] ||
			fail "备份目录缺少 state.json：$ROLLBACK_BACKUP_DIR"
		install -d -o root -g root -m 0700 "$STATE_DIR"
		install -o root -g root -m 0600 "$ROLLBACK_BACKUP_DIR/state.json" "$STATE_FILE"
		BACKUP_DIR="$ROLLBACK_BACKUP_DIR"
	else
		[[ -f "$STATE_FILE" ]] || fail "未找到迁移状态 $STATE_FILE；请用 --backup-dir 指定备份目录"
		BACKUP_DIR="$(state_get backup_dir)"
		[[ -n "$BACKUP_DIR" ]] || fail "状态文件缺少 backup_dir"
	fi
	[[ -d "$BACKUP_DIR" && ! -L "$BACKUP_DIR" ]] || fail "备份目录不存在或非法：$BACKUP_DIR"

	local st
	st="$(state_get status)"
	case "$st" in
	migrating | migrated | rollback_failed | rolled_back) ;;
	*) fail "状态文件 status 异常：$st" ;;
	esac
	LOGIN_USER="$(state_get login_user)"
	LOGIN_HOME="$(state_get login_home)"
	LOGIN_UID="$(state_get login_uid)"
	LOGIN_GID="$(state_get login_gid)"
	[[ -n "$LOGIN_USER" && -n "$LOGIN_HOME" && "$LOGIN_UID" =~ ^[0-9]+$ && "$LOGIN_GID" =~ ^[0-9]+$ ]] ||
		fail "状态文件缺少登录用户信息，无法回滚"
	OLD_USER_CONFIG="$LOGIN_HOME/.config/proxytool"
	OLD_USER_DATA="$LOGIN_HOME/.local/share/proxytool"
	OLD_USER_DB="$OLD_USER_DATA/state.db"
	OLD_USER_SUBS="$OLD_USER_CONFIG/subs.json"
	OLD_USER_CONFIG_TOML="$OLD_USER_CONFIG/config.toml"
	OLD_USER_UNIT_DIR="$LOGIN_HOME/.config/systemd/user"
	OLD_USER_UNIT="$OLD_USER_UNIT_DIR/proxytool-server.service"
	OLD_USER_PROXY_UNIT="$OLD_USER_UNIT_DIR/proxytool.service"
}

stop_new_deployments_for_rollback() {
	echo "== 停止并禁用新部署与 TUN =="
	local unit load active file out
	for unit in "$MAIN_UNIT" "$BACKUP_UNIT" "$TUN_UNIT_NAME"; do
		load="$(raw_system_prop "$unit" LoadState)"
		if [[ "$load" == "__QUERY_FAILED__" ]]; then
			echo "[回滚失败] 查询 $unit LoadState 失败" >&2
			return 1
		fi
		if [[ "$load" == "not-found" ]]; then
			continue
		fi
		active="$(raw_system_prop "$unit" ActiveState)"
		if [[ "$active" != "inactive" ]]; then
			if ! out="$("$SYSTEMCTL" stop "$unit" 2>&1)"; then
				echo "[回滚失败] 停止 $unit 失败：$out" >&2
				return 1
			fi
		fi
		active="$(raw_system_prop "$unit" ActiveState)"
		case "$active" in
		inactive | failed) ;;
		*)
			echo "[回滚失败] $unit 停止后仍为 $active" >&2
			return 1
			;;
		esac
		file="$(raw_system_prop "$unit" UnitFileState)"
		if [[ "$file" == "enabled" || "$file" == "enabled-runtime" ]]; then
			if ! out="$("$SYSTEMCTL" disable "$unit" 2>&1)"; then
				echo "[回滚失败] 禁用 $unit 失败：$out" >&2
				return 1
			fi
			file="$(raw_system_prop "$unit" UnitFileState)"
			if [[ "$file" == "enabled" || "$file" == "enabled-runtime" ]]; then
				echo "[回滚失败] $unit 仍为 enabled" >&2
				return 1
			fi
		fi
	done
	local new_data_re new_bin_re
	new_data_re="$(regex_escape "$MAIN_DATA")|$(regex_escape "$BACKUP_DATA")"
	new_bin_re="$(regex_escape "$MAIN_BIN_DIR")|$(regex_escape "$BACKUP_BIN_DIR")|$(regex_escape "$TUN_BIN")"
	if ! wait_writers_stopped "新部署" "$new_data_re" "$new_data_re" "$new_bin_re"; then
		echo "[回滚失败] 新部署仍有相关进程未退出" >&2
		return 1
	fi
	return 0
}

restore_old_units_and_config() {
	local backup_sys="$BACKUP_DIR/system-units.tar"
	local backup_user="$BACKUP_DIR/user-units.tar"

	# 移除新模板与实例链接，避免与旧单元混淆；随后恢复旧单元与 wants 符号链接。
	rm -f "$SERVER_UNIT_TEMPLATE"
	local server
	for server in main backup; do
		rm -f "$SYSTEMD_UNIT_DIR/proxytool-server@$server.service"
		find "$SYSTEMD_UNIT_DIR" -maxdepth 2 -type l -name "proxytool-server@$server.service" -delete 2>/dev/null || true
	done
	if [[ ! -f "$backup_sys" ]]; then
		rb_fail "备份缺少 system-units.tar，无法恢复旧系统单元"
	else
		tar --numeric-owner -C "${ROOT:-/}" -xpf "$backup_sys" || rb_fail "恢复旧系统单元失败"
	fi
	if ! state_bool old_tun_unit_existed; then
		rm -f "$TUN_UNIT_PATH"
	fi
	if [[ ! -f "$backup_user" ]]; then
		rb_fail "备份缺少 user-units.tar，无法恢复旧用户单元"
	else
		tar --numeric-owner -C "$LOGIN_HOME" -xpf "$backup_user" || rb_fail "恢复旧用户单元失败"
		# tar 创建缺失的中间目录（如 default.target.wants）会落为 root 属主，导致用户 systemd 后续 disable/enable 被拒绝。
		local rel cur
		while IFS= read -r rel; do
			[[ -n "$rel" ]] || continue
			cur="$LOGIN_HOME/${rel#./}"
			while [[ "$cur" != "$LOGIN_HOME" && "$cur" != "/" ]]; do
				if [[ -e "$cur" || -L "$cur" ]]; then
					chown -h "$LOGIN_UID:$LOGIN_GID" "$cur" 2>/dev/null || true
				fi
				cur="$(dirname "$cur")"
			done
		done < <(tar -tf "$backup_user")
	fi

	# 恢复 /etc/proxytool（旧配置与分流规则）。仅在旧目录确实已备份时才删除替换，
	# 避免迁移在安装新 TUN 之前失败时反而删掉尚未备份的旧配置。
	if [[ -n "$TUN_CONFIG_DIR" && "$TUN_CONFIG_DIR" != "/" ]]; then
		if state_bool old_tun_config_dir_existed; then
			if [[ -f "$BACKUP_DIR/etc-proxytool.tar" ]]; then
				rm -rf "$TUN_CONFIG_DIR"
				tar --numeric-owner -C "${ROOT:-/}" -xpf "$BACKUP_DIR/etc-proxytool.tar" ||
					rb_fail "恢复旧 $TUN_CONFIG_DIR 失败"
			else
				rb_fail "备份缺少 etc-proxytool.tar"
			fi
		else
			rm -rf "$TUN_CONFIG_DIR"
		fi
	fi
}

restore_old_binaries() {
	if state_bool old_tun_bin_existed; then
		if [[ -f "$BACKUP_DIR/old/sing-box-tun" ]]; then
			rm -f "$TUN_BIN"
			cp -a "$BACKUP_DIR/old/sing-box-tun" "$TUN_BIN" || rb_fail "恢复旧 sing-box-tun 失败"
		else
			rb_fail "备份缺少旧 sing-box-tun"
		fi
	else
		rm -f "$TUN_BIN"
	fi
	if state_bool old_wait_ready_existed; then
		if [[ -f "$BACKUP_DIR/old/wait-proxy-ready" ]]; then
			rm -f "$WAIT_READY_BIN"
			cp -a "$BACKUP_DIR/old/wait-proxy-ready" "$WAIT_READY_BIN" || rb_fail "恢复旧 wait-proxy-ready 失败"
		else
			rb_fail "备份缺少旧 wait-proxy-ready"
		fi
	else
		rm -f "$WAIT_READY_BIN"
	fi
	if state_bool old_cli_existed; then
		if [[ -f "$BACKUP_DIR/old/proxytool-cli" ]]; then
			rm -f "$ROOT/usr/local/bin/proxytool"
			cp -a "$BACKUP_DIR/old/proxytool-cli" "$ROOT/usr/local/bin/proxytool" ||
				rb_fail "恢复旧 /usr/local/bin/proxytool 失败"
		else
			rb_fail "备份缺少旧 proxytool CLI"
		fi
	else
		rm -f "$ROOT/usr/local/bin/proxytool"
		if ! state_bool usr_local_bin_existed; then
			rmdir "$ROOT/usr/local/bin" 2>/dev/null || true
		fi
	fi
}

remove_new_deployment_files_and_accounts() {
	local server
	for server in main backup; do
		if ! state_bool "${server}_base_existed"; then
			rm -rf "$STATE_ROOT/$server" || rb_fail "删除新部署目录 $STATE_ROOT/$server 失败"
		else
			echo "保留迁移前已存在的目录：$STATE_ROOT/$server"
		fi
		rm -rf "$LIBEXEC_ROOT/$server" || rb_fail "删除新部署二进制目录 $LIBEXEC_ROOT/$server 失败"
		rm -rf "$RUN_ROOT/$server" || rb_fail "删除新部署运行目录 $RUN_ROOT/$server 失败"
		rm -f "$TMPFILES_DIR/proxytool-$server.conf" || rb_fail "删除 tmpfiles 配置 $TMPFILES_DIR/proxytool-$server.conf 失败"
	done
	restore_path_meta "$LIBEXEC_ROOT" "$(state_get libexec_root_meta)"
	if ! state_bool libexec_root_existed; then
		rmdir "$LIBEXEC_ROOT" 2>/dev/null || true
	fi
	restore_path_meta "$STATE_ROOT" "$(state_get state_root_meta)"
	restore_path_meta "$OLD_SYS_CONFIG" "$(state_get old_sys_config_meta)"
	restore_path_meta "$OLD_SYS_DATA" "$(state_get old_sys_data_meta)"
	restore_path_meta "$OLD_SYS_SSH" "$(state_get old_sys_ssh_meta)"
	if ! state_bool state_root_existed; then
		rmdir "$STATE_ROOT" 2>/dev/null || true
	fi
	restore_path_meta "$RUN_ROOT" "$(state_get run_root_meta)"
	if ! state_bool run_root_existed; then
		rmdir "$RUN_ROOT" 2>/dev/null || true
	fi
	restore_path_meta "$ROOT/usr/local/bin" "$(state_get usr_local_bin_meta)"

	if ! state_bool backup_user_existed && id -u "$BACKUP_USER" >/dev/null 2>&1; then
		userdel "$BACKUP_USER" || rb_fail "删除新用户 $BACKUP_USER 失败"
	fi
	if ! state_bool backup_group_existed && getent group "$BACKUP_GROUP" >/dev/null 2>&1; then
		groupdel "$BACKUP_GROUP" || rb_fail "删除新组 $BACKUP_GROUP 失败"
	fi
	if ! state_bool main_user_existed && id -u "$MAIN_USER" >/dev/null 2>&1; then
		userdel "$MAIN_USER" || rb_fail "删除新用户 $MAIN_USER 失败"
	fi
	if ! state_bool main_group_existed && getent group "$MAIN_GROUP" >/dev/null 2>&1; then
		groupdel "$MAIN_GROUP" || rb_fail "删除新组 $MAIN_GROUP 失败"
	fi
	if ! state_bool tun_user_existed && id -u "$TUN_USER" >/dev/null 2>&1; then
		userdel "$TUN_USER" || rb_fail "删除新用户 $TUN_USER 失败"
	fi
	if ! state_bool tun_group_existed && getent group "$TUN_USER" >/dev/null 2>&1; then
		groupdel "$TUN_USER" || rb_fail "删除新组 $TUN_USER 失败"
	fi
	if ! state_bool login_in_client_group && getent group "$CLIENT_GROUP" >/dev/null 2>&1; then
		if id -nG "$LOGIN_USER" 2>/dev/null | tr ' ' '\n' | grep -qx "$CLIENT_GROUP"; then
			gpasswd -d "$LOGIN_USER" "$CLIENT_GROUP" >/dev/null 2>&1 ||
				rb_fail "将 $LOGIN_USER 移出 $CLIENT_GROUP 失败"
		fi
	fi
	if ! state_bool client_group_existed && getent group "$CLIENT_GROUP" >/dev/null 2>&1; then
		groupdel "$CLIENT_GROUP" || rb_fail "删除新组 $CLIENT_GROUP 失败"
	fi
}

daemon_reload_all() {
	"$SYSTEMCTL" daemon-reload || rb_fail "systemctl daemon-reload 失败"
	if user_systemctl daemon-reload >/dev/null 2>&1; then
		:
	else
		rb_fail "用户 systemd daemon-reload 失败"
	fi
}

rollback_verify_old_data() {
	if ! state_bool backup_complete; then
		echo "提示：迁移在备份完成前失败，跳过旧数据对比校验"
		return 0
	fi
	local ok=0 live saved label live_hash saved_hash
	local pairs=(
		"$OLD_SYS_CONFIG_TOML|$BACKUP_DIR/main/config.toml|旧系统 config.toml"
		"$OLD_SYS_SUBS|$BACKUP_DIR/main/subs.json|旧系统 subs.json"
		"$OLD_USER_CONFIG_TOML|$BACKUP_DIR/backup/config.toml|旧用户 config.toml"
		"$OLD_USER_SUBS|$BACKUP_DIR/backup/subs.json|旧用户 subs.json"
	)
	for item in "${pairs[@]}"; do
		IFS='|' read -r live saved label <<<"$item"
		if [[ ! -f "$live" || ! -f "$saved" ]] ||
			! live_hash="$(sha256_of "$live" 2>/dev/null)" ||
			! saved_hash="$(sha256_of "$saved" 2>/dev/null)" ||
			[[ "$live_hash" != "$saved_hash" ]]; then
			rb_fail "$label 与备份不一致"
			ok=1
		fi
	done
	local live_db saved_db live_stats saved_stats
	for db_pair in \
		"$OLD_SYS_DB|$BACKUP_DIR/main/state.db|旧系统 SQLite" \
		"$OLD_USER_DB|$BACKUP_DIR/backup/state.db|旧用户 SQLite"; do
		IFS='|' read -r live_db saved_db label <<<"$db_pair"
		if [[ ! -f "$live_db" || ! -f "$saved_db" ]] ||
			! live_stats="$(sqlite_stats "$live_db" 2>/dev/null)" ||
			! saved_stats="$(sqlite_stats "$saved_db" 2>/dev/null)" ||
			[[ "$live_stats" != "$saved_stats" ]]; then
			rb_fail "$label 与一致性备份不一致"
			ok=1
		fi
	done
	local pair old_cache live_digest saved_digest
	for pair in main backup; do
		if [[ -d "$BACKUP_DIR/$pair/git-cache" ]]; then
			old_cache=""
			[[ "$pair" == main ]] && old_cache="$OLD_SYS_DATA/git-cache"
			[[ "$pair" == backup ]] && old_cache="$OLD_USER_DATA/git-cache"
			if [[ ! -d "$old_cache" ]] ||
				! live_digest="$(dir_tree_digest "$old_cache" 2>/dev/null)" ||
				! saved_digest="$(dir_tree_digest "$BACKUP_DIR/$pair/git-cache" 2>/dev/null)" ||
				[[ "$live_digest" != "$saved_digest" ]]; then
				rb_fail "$pair 旧 git-cache 与备份不一致"
				ok=1
			fi
		fi
	done
	if [[ -d "$BACKUP_DIR/ssh/old-system" ]]; then
		if ! live_digest="$(dir_tree_digest "$OLD_SYS_SSH" 2>/dev/null)" ||
			! saved_digest="$(dir_tree_digest "$BACKUP_DIR/ssh/old-system" 2>/dev/null)" ||
			[[ "$live_digest" != "$saved_digest" ]]; then
			rb_fail "旧系统 SSH 与备份不一致"
			ok=1
		fi
	fi
	local login_key key_name
	login_key="$(state_get login_key)"
	if [[ -n "$login_key" ]]; then
		key_name="$(basename "$login_key")"
		for item in \
			"$login_key|$BACKUP_DIR/ssh/login/$key_name|显式指定的 SSH 密钥" \
			"$LOGIN_HOME/.ssh/known_hosts|$BACKUP_DIR/ssh/login/known_hosts|登录用户 known_hosts"; do
			IFS='|' read -r live saved label <<<"$item"
			if [[ ! -f "$live" || ! -f "$saved" ]] ||
				! live_hash="$(sha256_of "$live" 2>/dev/null)" ||
				! saved_hash="$(sha256_of "$saved" 2>/dev/null)" ||
				[[ "$live_hash" != "$saved_hash" ]]; then
				rb_fail "$label 与备份不一致"
				ok=1
			fi
		done
	fi
	return $ok
}

restore_enabled_system_unit() {
	local unit="$1" want_enabled="$2" label="$3" file
	file="$(raw_system_prop "$unit" UnitFileState)"
	if [[ "$file" == "__QUERY_FAILED__" ]]; then
		rb_fail "查询 $label（$unit）UnitFileState 失败"
		return 1
	fi
	if [[ "$want_enabled" == "true" ]]; then
		if [[ "$file" != "enabled" && "$file" != "enabled-runtime" ]]; then
			"$SYSTEMCTL" enable "$unit" >/dev/null 2>&1 || {
				rb_fail "恢复 $label enabled 失败"
				return 1
			}
			file="$(raw_system_prop "$unit" UnitFileState)"
		fi
		[[ "$file" == "enabled" || "$file" == "enabled-runtime" ]] || {
			rb_fail "$label enabled 未恢复（UnitFileState=$file）"
			return 1
		}
	else
		if [[ "$file" == "enabled" || "$file" == "enabled-runtime" ]]; then
			"$SYSTEMCTL" disable "$unit" >/dev/null 2>&1 || {
				rb_fail "恢复 $label disabled 失败"
				return 1
			}
			file="$(raw_system_prop "$unit" UnitFileState)"
		fi
		[[ "$file" != "enabled" && "$file" != "enabled-runtime" ]] || {
			rb_fail "$label 仍为 enabled（UnitFileState=$file）"
			return 1
		}
	fi
}

restore_enabled_user_unit() {
	local unit="$1" want_enabled="$2" label="$3" file
	file="$(raw_user_prop "$unit" UnitFileState)"
	if [[ "$file" == "__QUERY_FAILED__" ]]; then
		rb_fail "查询 $label（$unit）UnitFileState 失败"
		return 1
	fi
	if [[ "$want_enabled" == "true" ]]; then
		if [[ "$file" != "enabled" && "$file" != "enabled-runtime" ]]; then
			user_systemctl enable "$unit" >/dev/null 2>&1 || {
				rb_fail "恢复 $label enabled 失败"
				return 1
			}
			file="$(raw_user_prop "$unit" UnitFileState)"
		fi
		[[ "$file" == "enabled" || "$file" == "enabled-runtime" ]] || {
			rb_fail "$label enabled 未恢复（UnitFileState=$file）"
			return 1
		}
	else
		if [[ "$file" == "enabled" || "$file" == "enabled-runtime" ]]; then
			user_systemctl disable "$unit" >/dev/null 2>&1 || {
				rb_fail "恢复 $label disabled 失败"
				return 1
			}
			file="$(raw_user_prop "$unit" UnitFileState)"
		fi
		[[ "$file" != "enabled" && "$file" != "enabled-runtime" ]] || {
			rb_fail "$label 仍为 enabled（UnitFileState=$file）"
			return 1
		}
	fi
}

restore_old_enabled_states() {
	restore_enabled_system_unit proxytool-server.service "$(state_get old_sys_server_enabled)" "旧系统 Server" || true
	restore_enabled_system_unit proxytool.service "$(state_get old_sys_proxy_enabled)" "旧系统触发单元" || true
	restore_enabled_user_unit proxytool-server.service "$(state_get old_user_server_enabled)" "旧用户 Server" || true
	restore_enabled_user_unit proxytool.service "$(state_get old_user_proxy_enabled)" "旧用户触发单元" || true
	if state_bool old_tun_unit_existed; then
		restore_enabled_system_unit "$TUN_UNIT_NAME" "$(state_get old_tun_enabled)" "旧 TUN 单元" || true
	fi
}

restore_active_system_unit() {
	local unit="$1" want_active="$2" label="$3" active i
	if [[ "$want_active" == "true" ]]; then
		if ! "$SYSTEMCTL" start "$unit" >/dev/null 2>&1; then
			rb_fail "启动$label（$unit）失败"
			return 1
		fi
		for i in $(seq 1 40); do
			active="$(raw_system_prop "$unit" ActiveState)"
			if [[ "$active" == "active" ]]; then
				return 0
			fi
			sleep 0.5
		done
		rb_fail "$label（$unit）未恢复 active（$active）"
		return 1
	else
		active="$(raw_system_prop "$unit" ActiveState)"
		case "$active" in
		inactive | failed) ;;
		*)
			"$SYSTEMCTL" stop "$unit" >/dev/null 2>&1 || true
			;;
		esac
		active="$(raw_system_prop "$unit" ActiveState)"
		case "$active" in
		inactive | failed) return 0 ;;
		*)
			rb_fail "$label（$unit）应保持 inactive，当前 ActiveState=$active"
			return 1
			;;
		esac
	fi
}

restore_active_system_oneshot() {
	local unit="$1" want_active="$2" label="$3" active i
	if [[ "$want_active" == "true" ]]; then
		if ! "$SYSTEMCTL" start --no-block "$unit" >/dev/null 2>&1; then
			rb_fail "启动$label（$unit）失败"
			return 1
		fi
		for i in $(seq 1 120); do
			active="$(raw_system_prop "$unit" ActiveState)"
			[[ "$active" == "active" ]] && return 0
			[[ "$active" == "failed" ]] && break
			sleep 0.5
		done
		rb_fail "$label（$unit）未恢复 active（$active）"
		return 1
	else
		active="$(raw_system_prop "$unit" ActiveState)"
		case "$active" in
		inactive | failed) return 0 ;;
		*)
			"$SYSTEMCTL" stop "$unit" >/dev/null 2>&1 || true
			;;
		esac
		active="$(raw_system_prop "$unit" ActiveState)"
		case "$active" in
		inactive | failed) return 0 ;;
		*)
			rb_fail "$label（$unit）应保持 inactive，当前 ActiveState=$active"
			return 1
			;;
		esac
	fi
}

restore_active_user_unit() {
	local unit="$1" want_active="$2" label="$3" active i
	if [[ "$want_active" == "true" ]]; then
		if ! user_systemctl start "$unit" >/dev/null 2>&1; then
			rb_fail "启动$label（$unit）失败"
			return 1
		fi
		for i in $(seq 1 40); do
			active="$(raw_user_prop "$unit" ActiveState)"
			if [[ "$active" == "active" ]]; then
				return 0
			fi
			sleep 0.5
		done
		rb_fail "$label（$unit）未恢复 active（$active）"
		return 1
	else
		active="$(raw_user_prop "$unit" ActiveState)"
		case "$active" in
		inactive | failed) ;;
		*)
			user_systemctl stop "$unit" >/dev/null 2>&1 || true
			;;
		esac
		active="$(raw_user_prop "$unit" ActiveState)"
		case "$active" in
		inactive | failed) return 0 ;;
		*)
			rb_fail "$label（$unit）应保持 inactive，当前 ActiveState=$active"
			return 1
			;;
		esac
	fi
}

restore_active_user_oneshot() {
	local unit="$1" want_active="$2" label="$3" active i
	if [[ "$want_active" == "true" ]]; then
		if ! user_systemctl start --no-block "$unit" >/dev/null 2>&1; then
			rb_fail "启动$label（$unit）失败"
			return 1
		fi
		for i in $(seq 1 120); do
			active="$(raw_user_prop "$unit" ActiveState)"
			[[ "$active" == "active" ]] && return 0
			[[ "$active" == "failed" ]] && break
			sleep 0.5
		done
		rb_fail "$label（$unit）未恢复 active（$active）"
		return 1
	else
		active="$(raw_user_prop "$unit" ActiveState)"
		case "$active" in
		inactive | failed) return 0 ;;
		*)
			user_systemctl stop "$unit" >/dev/null 2>&1 || true
			;;
		esac
		active="$(raw_user_prop "$unit" ActiveState)"
		case "$active" in
		inactive | failed) return 0 ;;
		*)
			rb_fail "$label（$unit）应保持 inactive，当前 ActiveState=$active"
			return 1
			;;
		esac
	fi
}

restore_old_active_states() {
	restore_active_system_unit proxytool-server.service "$(state_get old_sys_server_active)" "旧系统 Server" || true
	restore_active_system_oneshot proxytool.service "$(state_get old_sys_proxy_active)" "旧系统触发单元" || true
	restore_active_user_unit proxytool-server.service "$(state_get old_user_server_active)" "旧用户 Server" || true
	restore_active_user_oneshot proxytool.service "$(state_get old_user_proxy_active)" "旧用户触发单元" || true
	if state_bool old_tun_unit_existed; then
		restore_active_system_unit "$TUN_UNIT_NAME" "$(state_get old_tun_active)" "旧 TUN 单元" || true
	fi
}

do_rollback() {
	load_rollback_state
	local st
	st="$(state_get status)"
	if [[ "$st" == "rolled_back" ]]; then
		echo "当前状态已是 rolled_back，无需重复回滚。"
		return 0
	fi
	echo "== 开始回滚（当前状态：$st，备份：$BACKUP_DIR） =="
	RB_ERRORS=0

	if ! stop_new_deployments_for_rollback; then
		state_set status str "rollback_failed"
		echo "回滚中止：未能安全停止新部署；请修复后重新执行 --rollback" >&2
		return 1
	fi

	restore_old_units_and_config
	restore_old_binaries
	remove_new_deployment_files_and_accounts
	daemon_reload_all

	local data_ok=1
	if ! rollback_verify_old_data; then
		data_ok=0
	fi

	restore_old_enabled_states
	if ((data_ok)); then
		restore_old_active_states
	else
		echo "[回滚失败] 旧数据校验未通过，未启动旧服务；修复数据问题后重新执行 --rollback" >&2
	fi

	if ((RB_ERRORS > 0)); then
		state_set status str "rollback_failed"
		echo "回滚未完全成功（$RB_ERRORS 项失败）；状态 rollback_failed，可修复后重新执行：sudo $0 --rollback" >&2
		return 1
	fi

	state_set status str "rolled_back"
	echo "== 回滚完成 =="
	echo "旧系统级 10808 与旧用户级 11808 单元、配置、TUN 及迁移前 enabled/active 状态已恢复"
	echo "备份保留于：$BACKUP_DIR"
	return 0
}

# ---------------- 入口 ----------------
if [[ "$MODE" == "rollback" ]]; then
	require_root "$@"
	require_cmd python3 install id getent userdel groupdel gpasswd runuser tar flock sha256sum stat "$SYSTEMCTL"
	acquire_lock
	do_rollback
elif ((DRY_RUN)); then
	require_root "$@"
	require_cmd python3 id getent runuser sha256sum stat "$SYSTEMCTL"
	resolve_login_user
	resolve_binaries
	preflight_dry_run
else
	do_migrate "$@"
fi
