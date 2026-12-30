#!/usr/bin/env bash
# 卸载 proxytool Server 部署：停止并移除 unit/二进制；--purge 同时删除业务数据与专用 UID，
# 并同步重生成 TUN exclude_uid。
#
# 用法：sudo deploy/scripts/uninstall-server.sh --server backup [--purge]
# 预览：deploy/scripts/uninstall-server.sh --dry-run --server backup --purge
set -euo pipefail

ROLLBACK_ARMED=0

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "$SCRIPT_DIR/lib.sh"

SERVER=""
PURGE=0
DRY_RUN=0

usage() {
	cat <<'USAGE'
用法：sudo deploy/scripts/uninstall-server.sh --server <name> [--purge] [--dry-run]

卸载一个 proxytool Server 部署：
  - 停止并禁用 proxytool-server@<server>，移除部署二进制目录
  - 默认保留 /var/lib/proxytool/<server> 与专用 UID proxytool-<server>
    （部署仍被 discovery 发现，因此 TUN 豁免保持不变）
  - --purge 同时删除 /var/lib/proxytool/<server> 与专用用户/组，
    并同步重生成 /etc/proxytool/tun.json 的 exclude_uid（移除该 UID）

选项：
  --server <name>  要卸载的部署名
  --purge          删除业务数据与专用 UID，并同步 TUN 豁免
  --dry-run        只显示计划，不修改系统
  -h, --help       显示本帮助
USAGE
}

cleanup() {
	local rc=$?
	trap - EXIT
	if ((rc != 0 && ROLLBACK_ARMED)); then
		server_uninstall_rollback
	fi
	if [[ -n "${TUN_STAGING:-}" && -e "$TUN_STAGING" ]]; then
		rm -f "$TUN_STAGING"
	fi
	if [[ -n "${WORKDIR:-}" && -d "$WORKDIR" ]]; then
		rm -rf "$WORKDIR"
	fi
	exit "$rc"
}

while [[ $# -gt 0 ]]; do
	case "$1" in
	--server)
		SERVER="${2:?--server 需要参数}"
		shift 2
		;;
	--purge)
		PURGE=1
		shift
		;;
	--dry-run)
		DRY_RUN=1
		shift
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
[[ -n "$SERVER" ]] || fail "必须指定 --server <部署名>"
validate_server_name "$SERVER"

USER_NAME="$(server_user "$SERVER")"
GROUP_NAME="$USER_NAME"
BASE_DIR="$STATE_ROOT/$SERVER"
DATA_DIR="$BASE_DIR/data"
SERVER_BIN_DIR="$LIBEXEC_ROOT/$SERVER"
INSTANCE="proxytool-server@$SERVER.service"
INSTANCE_UNIT_PATH="$SYSTEMD_UNIT_DIR/proxytool-server@$SERVER.service"
TMPFILES_CONF="$TMPFILES_DIR/proxytool-$SERVER.conf"

names="$(discover_deployments)" || exit 1
found=0
grep -qx "$SERVER" <<<"$names" && found=1
if ((!found)) && id -u "$USER_NAME" >/dev/null 2>&1; then
	found=1
fi
((found)) || fail "未发现部署：$SERVER"

if ((DRY_RUN)); then
	echo "== dry-run：卸载 proxytool Server =="
	echo "部署：$SERVER"
	echo "将停止并禁用：$INSTANCE"
	echo "将移除二进制目录：$SERVER_BIN_DIR"
	if ((PURGE)); then
		echo "将删除数据目录：$BASE_DIR"
		echo "将删除专用用户/组：$USER_NAME"
		if tun_config_exists; then
			uids="$(collect_exclude_uids 1 "$SERVER")" || exit 1
			port="$( [[ -f "$TUN_CONFIG" ]] && tun_config_port "$TUN_CONFIG" || echo "$DEFAULT_TUN_PORT" )"
			echo "将重生成 TUN 配置（exclude_uid：$uids）并重启活跃 TUN"
		else
			echo "TUN 未安装：跳过 TUN 豁免同步"
		fi
	else
		echo "保留 $BASE_DIR 与用户 $USER_NAME；TUN 豁免不变"
	fi
	echo "（dry-run 不修改任何系统状态）"
	exit 0
fi

require_root "$@"
require_cmd python3 install id getent "$SYSTEMCTL"

WORKDIR="$(mktemp -d)"
chmod 0700 "$WORKDIR"
trap cleanup EXIT
UNIT_WAS_ACTIVE=0
UNIT_WAS_ENABLED=0
HAD_UNIT=0
HAD_TMPFILES=0
BIN_STAGING=""
BASE_STAGING=""
TUN_STAGING=""
TUN_CONFIG_BACKUP=""
TUN_CONFIG_CHANGED=0
TUN_WAS_ACTIVE=0

server_uninstall_rollback() {
	set +e
	echo "卸载失败，开始回滚 $SERVER ..." >&2
	if ((TUN_CONFIG_CHANGED)) && [[ -n "$TUN_CONFIG_BACKUP" ]]; then
		install -o root -g "$TUN_USER" -m 0640 "$TUN_CONFIG_BACKUP" "$TUN_CONFIG" >/dev/null 2>&1 || true
		if ((TUN_WAS_ACTIVE)); then
			"$SYSTEMCTL" restart --no-block "$TUN_UNIT_NAME" >/dev/null 2>&1 || true
		fi
	fi
	if [[ -n "$BASE_STAGING" && -e "$BASE_STAGING" ]]; then
		mv "$BASE_STAGING" "$BASE_DIR" >/dev/null 2>&1 || true
	fi
	if [[ -n "$BIN_STAGING" && -e "$BIN_STAGING" ]]; then
		mv "$BIN_STAGING" "$SERVER_BIN_DIR" >/dev/null 2>&1 || true
	fi
	if ((HAD_TMPFILES)); then
		install -o root -g root -m 0644 "$WORKDIR/old.tmpfiles.conf" "$TMPFILES_CONF" >/dev/null 2>&1 || true
		if [[ -z "$ROOT" ]] && command -v systemd-tmpfiles >/dev/null 2>&1; then
			systemd-tmpfiles --create "$TMPFILES_CONF" >/dev/null 2>&1 || true
		fi
	fi
	if ((HAD_UNIT)); then
		install -o root -g root -m 0644 "$WORKDIR/old.unit" "$INSTANCE_UNIT_PATH" >/dev/null 2>&1 || true
	fi
	"$SYSTEMCTL" daemon-reload >/dev/null 2>&1 || true
	if ((UNIT_WAS_ENABLED)); then
		"$SYSTEMCTL" enable "$INSTANCE" >/dev/null 2>&1 || true
	fi
	if ((UNIT_WAS_ACTIVE)); then
		"$SYSTEMCTL" start --no-block "$INSTANCE" >/dev/null 2>&1 || true
	fi
	echo "回滚完成；请检查 systemctl status $INSTANCE" >&2
}

# 先准备并校验新的 TUN 配置（如有），避免删除数据后才发现其他部署 UID 缺失。
if ((PURGE)) && tun_config_exists; then
	validate_config_dir
	validate_root_file "$TUN_EXCLUDE_FILE"
	uids="$(collect_exclude_uids 1 "$SERVER")" || exit 1
	port="$DEFAULT_TUN_PORT"
	if [[ -f "$TUN_CONFIG" ]]; then
		port="$(tun_config_port "$TUN_CONFIG")" || fail "读取现有 TUN 配置端口失败"
		TUN_CONFIG_BACKUP="$WORKDIR/tun.json.backup"
		cp -a "$TUN_CONFIG" "$TUN_CONFIG_BACKUP"
	fi
	TUN_STAGING="$(mktemp "$TUN_CONFIG_DIR/.tun.json.XXXXXX")"
	render_tun_config "$TUN_TEMPLATE" "$TUN_EXCLUDE_FILE" "$TUN_STAGING" "$port" "$uids"
	check_tun_address_conflict "$TUN_STAGING"
	if id -u "$TUN_USER" >/dev/null 2>&1; then
		chown root:"$TUN_USER" "$TUN_STAGING"
		chmod 0640 "$TUN_STAGING"
		if [[ -x "$TUN_BIN" ]] && command -v runuser >/dev/null 2>&1; then
			run_as_unprivileged_binary_check "$TUN_USER" "$TUN_BIN" check -c "$TUN_STAGING" || fail "sing-box check 失败"
		fi
	fi
	if "$SYSTEMCTL" is-active --quiet "$TUN_UNIT_NAME" 2>/dev/null; then
		TUN_WAS_ACTIVE=1
	fi
fi

if [[ -e "$INSTANCE_UNIT_PATH" || -L "$INSTANCE_UNIT_PATH" ]]; then
	cp -a "$INSTANCE_UNIT_PATH" "$WORKDIR/old.unit"
	HAD_UNIT=1
fi
if [[ -e "$TMPFILES_CONF" || -L "$TMPFILES_CONF" ]]; then
	cp -a "$TMPFILES_CONF" "$WORKDIR/old.tmpfiles.conf"
	HAD_TMPFILES=1
fi
if "$SYSTEMCTL" is-active --quiet "$INSTANCE" 2>/dev/null; then
	UNIT_WAS_ACTIVE=1
fi
if "$SYSTEMCTL" is-enabled --quiet "$INSTANCE" 2>/dev/null; then
	UNIT_WAS_ENABLED=1
fi
ROLLBACK_ARMED=1

echo "== 停止 $INSTANCE =="
"$SYSTEMCTL" disable --now "$INSTANCE" >/dev/null 2>&1 || "$SYSTEMCTL" stop "$INSTANCE" >/dev/null 2>&1 || true
for _ in $(seq 1 40); do
	state="$("$SYSTEMCTL" is-active "$INSTANCE" 2>/dev/null || true)"
	[[ "$state" != "active" && "$state" != "activating" && "$state" != "deactivating" ]] && break
	sleep 0.25
done
if id -u "$USER_NAME" >/dev/null 2>&1; then
	for _ in $(seq 1 40); do
		procs="$(pgrep -u "$USER_NAME" 2>/dev/null || true)"
		[[ -z "$procs" ]] && break
		sleep 0.25
	done
	[[ -z "${procs:-}" ]] || fail "用户 $USER_NAME 仍有残留进程：$procs"
fi

if [[ -e "$INSTANCE_UNIT_PATH" || -L "$INSTANCE_UNIT_PATH" ]]; then
	rm -f "$INSTANCE_UNIT_PATH"
fi
if [[ -e "$TMPFILES_CONF" || -L "$TMPFILES_CONF" ]]; then
	rm -f "$TMPFILES_CONF"
fi
if [[ -d "$RUN_ROOT/$SERVER" ]]; then
	rm -rf "$RUN_ROOT/$SERVER"
fi
if [[ -d "$SERVER_BIN_DIR" ]]; then
	BIN_STAGING="$LIBEXEC_ROOT/.uninstall-$SERVER-$$"
	mv "$SERVER_BIN_DIR" "$BIN_STAGING"
fi
"$SYSTEMCTL" daemon-reload || fail "systemctl daemon-reload 失败"

if ((PURGE)); then
	if [[ -d "$BASE_DIR" ]]; then
		BASE_STAGING="$STATE_ROOT/.uninstall-$SERVER-$$"
		mv "$BASE_DIR" "$BASE_STAGING"
	fi
	if [[ -n "$TUN_STAGING" ]]; then
		echo "== 同步 TUN 豁免 UID =="
		install_tun_config_file "$TUN_STAGING" "移除部署 $SERVER 后的 TUN 豁免"
		TUN_STAGING=""
		TUN_CONFIG_CHANGED=1
	fi
fi

ROLLBACK_ARMED=0
if [[ -n "$BIN_STAGING" && -d "$BIN_STAGING" ]]; then
	rm -rf "$BIN_STAGING"
fi
if ((PURGE)); then
	if [[ -n "$BASE_STAGING" && -d "$BASE_STAGING" ]]; then
		rm -rf "$BASE_STAGING"
	fi
	if id -u "$USER_NAME" >/dev/null 2>&1; then
		userdel "$USER_NAME" || warn "删除用户 $USER_NAME 失败（可能仍有进程）"
	fi
	if getent group "$GROUP_NAME" >/dev/null 2>&1; then
		groupdel "$GROUP_NAME" || warn "删除组 $GROUP_NAME 失败"
	fi
fi

if ((PURGE)); then
	echo "已卸载部署 $SERVER（并删除数据与专用 UID；TUN 豁免已同步）"
else
	echo "已卸载部署 $SERVER 的 unit 与二进制；保留数据目录 $BASE_DIR 与用户 $USER_NAME"
	echo "部署仍会被 discovery 发现，TUN 豁免 UID 保持不变；彻底删除请加 --purge"
fi
