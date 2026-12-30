#!/usr/bin/env bash
# 安装或升级一个 proxytool Server 部署：proxytool-server@<部署名>
#
# 用法：sudo deploy/scripts/install-server.sh --server main --binary target/release/proxytool-server --cli target/release/proxytool --sing-box /path/to/sing-box [--client-user was] [--enable]
# 预览：deploy/scripts/install-server.sh --dry-run --server main --binary target/release/proxytool-server
set -euo pipefail

ROLLBACK_ARMED=0

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "$SCRIPT_DIR/lib.sh"

SERVER=""
SERVER_BINARY=""
CLI_BINARY=""
SING_BOX_SRC=""
CLIENT_USER=""
ENABLE=0
NO_START=0
DRY_RUN=0

usage() {
	cat <<'USAGE'
用法：sudo deploy/scripts/install-server.sh --server <main|backup|...> --binary <proxytool-server> [选项]

创建/更新独立 Server 部署：
  - 专用系统用户与组 proxytool-<server>，共享访问组 proxytool-client
  - 业务配置与状态 /var/lib/proxytool/<server>/data/state.db（SQLite 单一真源，Server UID 0700）
  - 业务凭据 /var/lib/proxytool/<server>/.ssh（Server UID 0700）
  - 二进制 /usr/local/libexec/proxytool/<server>/{proxytool-server,sing-box}
  - 单元 /etc/systemd/system/proxytool-server@.service，实例 proxytool-server@<server>
  - 若已安装 TUN，同步重生成 /etc/proxytool/tun.json 的 exclude_uid 并重启活跃 TUN

选项：
  --server <name>       部署名（仅小写字母、数字、连字符，最多 31 字符）
  --binary <path>       proxytool-server 二进制
  --cli <path>          同时安装/升级 /usr/local/bin/proxytool
  --sing-box <path>     sing-box 二进制（默认在常见路径探测）
  --client-user <user>  将用户加入 proxytool-client 并验证 Socket/数据目录权限
  --enable              设为开机自启；默认只启动当前实例
  --no-start            只安装目录/二进制/单元，不 enable 也不启动（迁移分阶段使用）
  --dry-run             只校验并显示计划，不修改系统
  -h, --help            显示本帮助
USAGE
}

cleanup() {
	local rc=$?
	trap - EXIT
	if ((rc != 0 && ROLLBACK_ARMED)); then
		return_rollback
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
	--binary)
		SERVER_BINARY="${2:?--binary 需要参数}"
		shift 2
		;;
	--cli)
		CLI_BINARY="${2:?--cli 需要参数}"
		shift 2
		;;
	--sing-box)
		SING_BOX_SRC="${2:?--sing-box 需要参数}"
		shift 2
		;;
	--client-user)
		CLIENT_USER="${2:?--client-user 需要参数}"
		shift 2
		;;
	--enable)
		ENABLE=1
		shift
		;;
	--no-start)
		NO_START=1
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
[[ -n "$SERVER_BINARY" ]] || fail "必须指定 --binary <proxytool-server>"
validate_server_name "$SERVER"
[[ -f "$SERVER_BINARY" && -x "$SERVER_BINARY" && ! -L "$SERVER_BINARY" ]] || fail "proxytool-server 源必须是可执行普通文件（非符号链接）：$SERVER_BINARY"
if [[ -n "$CLI_BINARY" ]]; then
	[[ -f "$CLI_BINARY" && -x "$CLI_BINARY" && ! -L "$CLI_BINARY" ]] || fail "CLI 源必须是可执行普通文件（非符号链接）：$CLI_BINARY"
fi
if [[ -n "$CLIENT_USER" ]]; then
	id -u "$CLIENT_USER" >/dev/null 2>&1 || fail "--client-user 指定的用户不存在：$CLIENT_USER"
fi

find_sing_box() {
	if [[ -n "$SING_BOX_SRC" ]]; then
		printf '%s\n' "$SING_BOX_SRC"
		return 0
	fi
	local candidate sudo_home=""
	if [[ -n "${SUDO_USER:-}" ]]; then
		sudo_home="$(getent passwd "$SUDO_USER" | cut -d: -f6 || true)"
	fi
	for candidate in \
		"$LIBEXEC_ROOT/sing-box" \
		"$LIBEXEC_ROOT/$SERVER/sing-box" \
		"$(command -v sing-box 2>/dev/null || true)" \
		"${sudo_home:+$sudo_home/.local/bin/sing-box}"; do
		if [[ -n "$candidate" && -f "$candidate" && -x "$candidate" ]]; then
			printf '%s\n' "$candidate"
			return 0
		fi
	done
	return 1
}

SING_BOX_SRC="$(find_sing_box || true)"
[[ -n "$SING_BOX_SRC" ]] || fail "未找到 sing-box，请用 --sing-box 指定路径"
[[ -f "$SING_BOX_SRC" && -x "$SING_BOX_SRC" && ! -L "$SING_BOX_SRC" ]] || fail "sing-box 源必须是可执行普通文件（非符号链接）：$SING_BOX_SRC"

USER_NAME="$(server_user "$SERVER")"
GROUP_NAME="$USER_NAME"
BASE_DIR="$STATE_ROOT/$SERVER"
DATA_DIR="$BASE_DIR/data"
SSH_DIR="$BASE_DIR/.ssh"
SERVER_BIN_DIR="$LIBEXEC_ROOT/$SERVER"
SERVER_BIN="$SERVER_BIN_DIR/proxytool-server"
SING_BOX_DST="$SERVER_BIN_DIR/sing-box"
UNIT_INSTANCE="proxytool-server@$SERVER.service"

# 先验证现有发现的部署 UID 可解析，避免装完才发现 TUN 豁免配置无法生成。
existing_names="$(discover_deployments)" || exit 1
while IFS= read -r name; do
	[[ -n "$name" ]] || continue
	if ! resolve_deployment_uid "$name" >/dev/null; then
		exit 1
	fi
done <<<"$existing_names"
if tun_config_exists; then
	validate_config_dir
	validate_root_file "$TUN_EXCLUDE_FILE"
	collect_exclude_uids 0 >/dev/null || exit 1
fi

if ((DRY_RUN)); then
	echo "== dry-run：安装 proxytool Server =="
	echo "部署名：$SERVER"
	echo "服务用户：$USER_NAME（$([[ -n "$(id -u "$USER_NAME" 2>/dev/null || true)" ]] && echo 已存在 || echo 将创建)）"
	echo "Server 二进制：$SERVER_BINARY -> $SERVER_BIN"
	echo "sing-box：$SING_BOX_SRC -> $SING_BOX_DST"
	[[ -n "$CLI_BINARY" ]] && echo "CLI：$CLI_BINARY -> $ROOT/usr/local/bin/proxytool"
	echo "数据目录：$DATA_DIR（$USER_NAME:$GROUP_NAME 0700，SQLite 单一业务配置真源）"
	echo "Socket：$RUN_ROOT/$SERVER/server.sock（$USER_NAME:$CLIENT_GROUP 0660）"
	echo "单元：$UNIT_INSTANCE（Type=notify）"
	echo "开机自启：$([[ $ENABLE -eq 1 ]] && echo 是 || echo 否)"
	echo "已发现部署：${existing_names//$'\n'/ }"
	if [[ "${PROXYTOOL_SKIP_TUN_SYNC:-0}" == "1" ]]; then
		echo "TUN 豁免同步：跳过（PROXYTOOL_SKIP_TUN_SYNC=1）"
	elif tun_config_exists; then
		if id -u "$USER_NAME" >/dev/null 2>&1; then
			echo "TUN 豁免 UID：$(collect_exclude_uids 1)"
		else
			echo "TUN 已安装：安装后将同步重生成 exclude_uid（含新用户 $USER_NAME 的 UID）"
		fi
	else
		echo "TUN 未安装：跳过 TUN 配置同步"
	fi
	echo "静态检查：$("$SERVER_BINARY" --version 2>/dev/null || echo '失败：二进制无法执行 --version')"
	echo "（dry-run 不修改任何系统状态）"
	exit 0
fi

require_root "$@"
require_cmd python3 install getcap id getent useradd groupadd usermod runuser "$SYSTEMCTL"
"$SERVER_BINARY" --version >/dev/null || fail "proxytool-server 二进制无法执行 --version，拒绝安装"

WORKDIR="$(mktemp -d)"
chmod 0700 "$WORKDIR"
trap cleanup EXIT
CREATED_USER=0
CREATED_BASE=0
CREATED_BIN_DIR=0
UNIT_EXISTED=0
SERVER_BIN_EXISTED=0
SING_BOX_EXISTED=0
CLI_EXISTED=0
UNIT_TEMPLATE_EXISTED=0
SING_BOX_WAS_DIFF=0

return_rollback() {
	set +e
	echo "安装失败，开始回滚 $UNIT_INSTANCE ..." >&2
	"$SYSTEMCTL" stop "$UNIT_INSTANCE" >/dev/null 2>&1 || true
	"$SYSTEMCTL" disable "$UNIT_INSTANCE" >/dev/null 2>&1 || true
	if ((UNIT_EXISTED)); then
		install -o root -g root -m 0644 "$WORKDIR/old.server.unit" "$SYSTEMD_UNIT_DIR/proxytool-server@$SERVER.service"
	else
		rm -f "$SYSTEMD_UNIT_DIR/proxytool-server@$SERVER.service"
	fi
	if ((UNIT_TEMPLATE_EXISTED)); then
		install -o root -g root -m 0644 "$WORKDIR/old.unit.template" "$SERVER_UNIT_TEMPLATE"
	else
		rm -f "$SERVER_UNIT_TEMPLATE"
	fi
	if ((SERVER_BIN_EXISTED)); then
		install -o root -g root -m 0755 "$WORKDIR/old.server.bin" "$SERVER_BIN"
	else
		rm -f "$SERVER_BIN"
	fi
	if ((SING_BOX_EXISTED)); then
		install -o root -g root -m 0755 "$WORKDIR/old.sing-box" "$SING_BOX_DST"
	else
		rm -f "$SING_BOX_DST"
	fi
	if [[ -n "$CLI_BINARY" ]]; then
		if ((CLI_EXISTED)); then
			install -o root -g root -m 0755 "$WORKDIR/old.cli" "$ROOT/usr/local/bin/proxytool"
		else
			rm -f "$ROOT/usr/local/bin/proxytool"
		fi
	fi
	if ((CREATED_BASE)); then
		rm -rf "$BASE_DIR"
	fi
	if ((CREATED_BIN_DIR)); then
		rm -rf "$SERVER_BIN_DIR"
	fi
	"$SYSTEMCTL" daemon-reload >/dev/null 2>&1 || true
	if ((CREATED_USER)); then
		userdel "$USER_NAME" >/dev/null 2>&1 || true
		groupdel "$GROUP_NAME" >/dev/null 2>&1 || true
	fi
	echo "回滚完成；请检查 systemctl status $UNIT_INSTANCE" >&2
}

# 创建/确认系统用户与组
if ! getent group "$GROUP_NAME" >/dev/null 2>&1; then
	groupadd --system "$GROUP_NAME" || fail "创建组 $GROUP_NAME 失败"
fi
if ! id -u "$USER_NAME" >/dev/null 2>&1; then
	useradd --system --gid "$GROUP_NAME" --home-dir "$BASE_DIR" --no-create-home --shell /usr/sbin/nologin "$USER_NAME" || fail "创建用户 $USER_NAME 失败"
	CREATED_USER=1
else
	primary_gid="$(id -g "$USER_NAME")"
	group_gid="$(getent group "$GROUP_NAME" | cut -d: -f3)"
	if [[ "$primary_gid" != "$group_gid" ]]; then
		usermod -g "$GROUP_NAME" "$USER_NAME" || fail "调整 $USER_NAME 主组失败"
	fi
fi
ensure_client_group
if [[ -n "$CLIENT_USER" ]]; then
	if ! id -nG "$CLIENT_USER" | tr ' ' '\n' | grep -qx "$CLIENT_GROUP"; then
		usermod -aG "$CLIENT_GROUP" "$CLIENT_USER" || fail "将 $CLIENT_USER 加入 $CLIENT_GROUP 失败"
	fi
fi

# 记录旧文件以便失败时恢复
if [[ -e "$SERVER_UNIT_TEMPLATE" || -L "$SERVER_UNIT_TEMPLATE" ]]; then
	cp -a "$SERVER_UNIT_TEMPLATE" "$WORKDIR/old.unit.template"
	UNIT_TEMPLATE_EXISTED=1
fi
if [[ -e "$SYSTEMD_UNIT_DIR/proxytool-server@$SERVER.service" || -L "$SYSTEMD_UNIT_DIR/proxytool-server@$SERVER.service" ]]; then
	cp -a "$SYSTEMD_UNIT_DIR/proxytool-server@$SERVER.service" "$WORKDIR/old.server.unit"
	UNIT_EXISTED=1
fi
if [[ -e "$SERVER_BIN" ]]; then
	cp -a "$SERVER_BIN" "$WORKDIR/old.server.bin"
	SERVER_BIN_EXISTED=1
fi
if [[ -e "$SING_BOX_DST" ]]; then
	cp -a "$SING_BOX_DST" "$WORKDIR/old.sing-box"
	SING_BOX_EXISTED=1
fi
if [[ -n "$CLI_BINARY" && -e "$ROOT/usr/local/bin/proxytool" ]]; then
	cp -a "$ROOT/usr/local/bin/proxytool" "$WORKDIR/old.cli"
	CLI_EXISTED=1
fi
if [[ ! -e "$BASE_DIR" ]]; then
	CREATED_BASE=1
fi
if [[ ! -e "$SERVER_BIN_DIR" ]]; then
	CREATED_BIN_DIR=1
fi
ROLLBACK_ARMED=1

echo "== 创建数据与凭据目录 =="
install -d -o root -g root -m 0755 "$STATE_ROOT"
# 统一父目录权限，使各部署专用 UID 能遍历到自己的 0700 目录
chown root:root "$STATE_ROOT"
chmod 0755 "$STATE_ROOT"
install -d -o "$USER_NAME" -g "$GROUP_NAME" -m 0700 "$BASE_DIR"
install -d -o "$USER_NAME" -g "$GROUP_NAME" -m 0700 "$SSH_DIR"
install -d -o "$USER_NAME" -g "$GROUP_NAME" -m 0700 "$DATA_DIR"

echo "== 安装二进制 =="
install -d -o root -g root -m 0755 "$LIBEXEC_ROOT"
install -d -o root -g root -m 0755 "$SERVER_BIN_DIR"
install -o root -g root -m 0755 "$SERVER_BINARY" "$WORKDIR/proxytool-server.new"
check_no_file_caps "$WORKDIR/proxytool-server.new"
mv -f "$WORKDIR/proxytool-server.new" "$SERVER_BIN"
install -o root -g root -m 0755 "$SING_BOX_SRC" "$WORKDIR/sing-box.new"
check_no_file_caps "$WORKDIR/sing-box.new"
mv -f "$WORKDIR/sing-box.new" "$SING_BOX_DST"
if [[ -n "$CLI_BINARY" ]]; then
	install -d -o root -g root -m 0755 "$ROOT/usr/local/bin"
	install -o root -g root -m 0755 "$CLI_BINARY" "$WORKDIR/proxytool.cli.new"
	check_no_file_caps "$WORKDIR/proxytool.cli.new"
	mv -f "$WORKDIR/proxytool.cli.new" "$ROOT/usr/local/bin/proxytool"
fi
echo "sing-box：$("$SING_BOX_DST" version 2>&1 | head -1)"

echo "== 安装 unit 模板 =="
install -d -o root -g root -m 0755 "$SYSTEMD_UNIT_DIR"
install -o root -g root -m 0644 "$SERVER_UNIT_SRC" "$SERVER_UNIT_TEMPLATE"
"$SYSTEMCTL" daemon-reload

# 先同步 TUN 豁免 UID，再启动新 Server，避免其流量在 TUN 中回环。
if [[ "${PROXYTOOL_SKIP_TUN_SYNC:-0}" != "1" ]] && tun_config_exists; then
	echo "== 同步 TUN 豁免 UID =="
	regenerate_tun_config_if_installed
fi

if ((NO_START)); then
	ROLLBACK_ARMED=0
	cat <<INFO_EOF
== 已安装（--no-start） ==
部署：$SERVER
单元：$UNIT_INSTANCE（未 enable/未启动）
数据：$DATA_DIR（SQLite 单一业务配置真源）
二进制：$SERVER_BIN
sing-box：$SING_BOX_DST
INFO_EOF
	exit 0
fi

echo "== 启动 $UNIT_INSTANCE =="
if ((ENABLE)); then
	"$SYSTEMCTL" enable "$UNIT_INSTANCE" >/dev/null || fail "systemctl enable $UNIT_INSTANCE 失败"
fi
if ! "$SYSTEMCTL" restart "$UNIT_INSTANCE"; then
	journalctl -u "$UNIT_INSTANCE" -n 40 --no-pager >&2 || true
	fail "启动 $UNIT_INSTANCE 失败"
fi

SOCKET_PATH="$RUN_ROOT/$SERVER/server.sock"
for _ in $(seq 1 40); do
	[[ -S "$SOCKET_PATH" ]] && break
	sleep 0.25
done
[[ -S "$SOCKET_PATH" ]] || fail "Server 已启动但 Socket 未出现：$SOCKET_PATH"
[[ "$("$SYSTEMCTL" is-active "$UNIT_INSTANCE" 2>/dev/null || true)" == "active" ]] || fail "$UNIT_INSTANCE 未处于 active"

echo "== 验证 Socket 权限与数据隔离 =="
sock_meta="$(stat -c '%U:%G %a' "$SOCKET_PATH")"
[[ "$sock_meta" == "$USER_NAME:$CLIENT_GROUP 660" ]] || fail "Socket 权限异常：$sock_meta（预期 $USER_NAME:$CLIENT_GROUP 660）"
runtime_meta="$(stat -c '%a' "$RUN_ROOT/$SERVER")"
(( (8#$runtime_meta & 8#0111) == 8#0111 )) || fail "RuntimeDirectory 不可遍历：$RUN_ROOT/$SERVER（mode $runtime_meta）"

verify_user="$CLIENT_USER"
if [[ -z "$verify_user" ]]; then
	verify_user="$(getent group "$CLIENT_GROUP" | cut -d: -f4 | cut -d, -f1)"
fi
if [[ -n "$verify_user" ]]; then
	runuser -u "$verify_user" -- python3 - "$RUN_ROOT/$SERVER" "$SOCKET_PATH" "$DATA_DIR" <<'PY' || fail "权限验证失败：$verify_user 应能访问 Socket 但不能读取业务数据目录"
import os, socket, sys
runtime_dir, socket_path, data_dir = sys.argv[1:]
if not os.access(runtime_dir, os.X_OK):
    raise SystemExit(f"{os.getuid()}: 无法遍历 RuntimeDirectory {runtime_dir}")
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
try:
    s.connect(socket_path)
finally:
    s.close()
try:
    os.listdir(data_dir)
except PermissionError:
    pass
else:
    raise SystemExit(f"{os.getuid()}: 不应能读取业务数据目录 {data_dir}")
PY
	echo "成员 $verify_user：可遍历 RuntimeDirectory/连接 Socket，且无法读取业务数据目录"
else
	warn "$CLIENT_GROUP 暂无成员，未执行成员访问验证；可用 --client-user <user> 指定并验证"
fi

ROLLBACK_ARMED=0
cat <<INFO_EOF
== 完成 ==
部署：$SERVER
单元：$UNIT_INSTANCE（$( [[ $ENABLE -eq 1 ]] && echo 已启用/已启动 || echo 已启动/未设开机自启 )）
Socket：$SOCKET_PATH（$sock_meta）
数据：$DATA_DIR（SQLite 单一业务配置真源；默认配置与订阅均通过 RPC 管理）
二进制：$SERVER_BIN
sing-box：$SING_BOX_DST
访问组：$CLIENT_GROUP（全权授权，成员可控制该 Server，无需 sudo 管理业务配置）
CLI：$([[ -n "$CLI_BINARY" ]] && echo /usr/local/bin/proxytool || echo 未安装/未更新)
下一步示例：
  proxytool --server $SERVER status
  proxytool --server $SERVER settings get
  proxytool --server $SERVER sub add main https://example.com/sub.txt
  proxytool --server $SERVER proxy create default --port 10808
INFO_EOF
