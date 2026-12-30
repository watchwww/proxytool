#!/usr/bin/env bash
# 安装/卸载 proxytool TUN 透明代理（独立 systemd 服务与 UID，仅持有 CAP_NET_ADMIN）
#
# 安装：sudo deploy/scripts/install-tun.sh [--port 10808] [--sing-box <path>] [--exclude-file <path>] [--enable]
# 预览：deploy/scripts/install-tun.sh --dry-run
# 卸载：sudo deploy/scripts/install-tun.sh --uninstall
set -euo pipefail

ROLLBACK_ARMED=0

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "$SCRIPT_DIR/lib.sh"

UNINSTALL=0
DRY_RUN=0
ENABLE=0
NO_START=0
PORT=""
PORT_EXPLICIT=0
SING_BOX_SRC=""
EXCLUDE_FILE_ARG=""

usage() {
	cat <<'USAGE'
用法：sudo deploy/scripts/install-tun.sh [选项]

安装 proxytool TUN 透明代理：
  - 创建系统用户 proxytool-tun；TUN 服务仅由 systemd 授予 CAP_NET_ADMIN
  - 安装 /usr/local/libexec/proxytool/{sing-box-tun,wait-proxy-ready}（无文件 capability）
  - 自动发现全部 Server 部署（持久目录、二进制目录、systemd 实例/启用链接，忽略模板），
    将各部署 UID 与 proxytool-tun UID 写入 /etc/proxytool/tun.json 的 exclude_uid
  - 生成配置并安装 proxytool-tun.service；启动前等待 main Proxy Ready（超时由 systemd 有限重试）
  - 默认不 enable 开机自启；新配置不修改特权网络配置以外的系统全局状态

选项：
  --port <port>         上游本地 mixed 端口（默认沿用已有配置，否则 10808）
  --sing-box <path>     sing-box 二进制路径（要求 >= 1.14.0；默认探测）
  --exclude-file <path> 分流规则文件（默认保留现有 /etc/proxytool/tun-exclude.txt 或写模板）
  --enable              同时 systemctl enable（开机自启）
  --no-start            安装配置/单元/二进制但不 enable、不启动（迁移使用）
  --dry-run             只生成配置并做检查，不写入系统
  --uninstall           停止并移除 TUN 服务与 /etc/proxytool/tun.json
  -h, --help            显示本帮助
USAGE
}

find_sing_box() {
	if [[ -n "$SING_BOX_SRC" ]]; then
		printf '%s\n' "$SING_BOX_SRC"
		return 0
	fi
	local sudo_home="" candidate
	if [[ -n "${SUDO_USER:-}" ]]; then
		sudo_home="$(getent passwd "$SUDO_USER" | cut -d: -f6 || true)"
	fi
	for candidate in \
		"${sudo_home:+$sudo_home/.local/bin/sing-box}" \
		"$(command -v sing-box 2>/dev/null || true)" \
		"$TUN_BIN" \
		"$LIBEXEC_ROOT/sing-box"; do
		if [[ -n "$candidate" && -f "$candidate" && -x "$candidate" ]]; then
			printf '%s\n' "$candidate"
			return 0
		fi
	done
	return 1
}

verify_sing_box_version_as() {
	local user="$1" bin="$2" out ver
	out="$(run_as_unprivileged_binary_check "$user" "$bin" version 2>&1)" || fail "无法以 $user 执行 sing-box version（$bin）：$out"
	ver="$(printf '%s\n' "$out" | sed -n 's/^sing-box version \([0-9][0-9.]*\).*/\1/p' | head -1)"
	[[ -n "$ver" ]] || fail "无法解析 sing-box 版本：$out"
	python3 - "$ver" <<'PY' || fail "sing-box 版本过低（需要 >= 1.14.0，当前 $ver）"
import sys
cur = tuple(int(x) for x in sys.argv[1].split(".")[:3])
raise SystemExit(0 if cur >= (1, 14, 0) else 1)
PY
	echo "sing-box 版本：$ver（已由 $user 校验安装副本）" >&2
}

TUN_BIN_STAGE=""
WAIT_READY_STAGE=""

cleanup() {
	local rc=$?
	trap - EXIT
	if [[ -n "${TUN_BIN_STAGE:-}" && -e "$TUN_BIN_STAGE" ]]; then
		rm -f "$TUN_BIN_STAGE"
	fi
	if [[ -n "${WAIT_READY_STAGE:-}" && -e "$WAIT_READY_STAGE" ]]; then
		rm -f "$WAIT_READY_STAGE"
	fi
	if ((rc != 0 && ROLLBACK_ARMED)); then
		TUN_ROLLBACK
	fi
	if [[ -n "${WORKDIR:-}" && -d "$WORKDIR" ]]; then
		rm -rf "$WORKDIR"
	fi
	exit "$rc"
}

while [[ $# -gt 0 ]]; do
	case "$1" in
	--port)
		PORT="${2:?--port 需要参数}"
		PORT_EXPLICIT=1
		shift 2
		;;
	--sing-box)
		SING_BOX_SRC="${2:?--sing-box 需要参数}"
		shift 2
		;;
	--exclude-file)
		EXCLUDE_FILE_ARG="${2:?--exclude-file 需要参数}"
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
	--uninstall)
		UNINSTALL=1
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

if ((DRY_RUN && UNINSTALL)); then
	fail "--dry-run 与 --uninstall 不能同时使用"
fi
if [[ -n "$EXCLUDE_FILE_ARG" ]]; then
	[[ -f "$EXCLUDE_FILE_ARG" && ! -L "$EXCLUDE_FILE_ARG" ]] || fail "排除规则文件不存在或不是普通文件：$EXCLUDE_FILE_ARG"
fi
if [[ -n "$SING_BOX_SRC" ]]; then
	[[ -f "$SING_BOX_SRC" && -x "$SING_BOX_SRC" && ! -L "$SING_BOX_SRC" ]] || fail "sing-box 必须是可执行普通文件（非符号链接）：$SING_BOX_SRC"
fi

if ((UNINSTALL)); then
	require_root "--uninstall"
	require_cmd "$SYSTEMCTL"
	if "$SYSTEMCTL" list-unit-files "$TUN_UNIT_NAME" >/dev/null 2>&1 || [[ -e "$TUN_UNIT_PATH" ]]; then
		"$SYSTEMCTL" disable --now "$TUN_UNIT_NAME" >/dev/null 2>&1 || "$SYSTEMCTL" stop "$TUN_UNIT_NAME" >/dev/null 2>&1 || true
	fi
	if [[ -e "$TUN_UNIT_PATH" || -L "$TUN_UNIT_PATH" ]]; then
		rm -f "$TUN_UNIT_PATH"
	fi
	"$SYSTEMCTL" daemon-reload || fail "systemctl daemon-reload 失败"
	rm -f "$TUN_CONFIG"
	echo "已停止并移除 $TUN_UNIT_NAME 与 $TUN_CONFIG（保留 $TUN_BIN、$WAIT_READY_BIN 与 $TUN_EXCLUDE_FILE）"
	exit 0
fi

# 发现部署并解析 UID；缺失 UID 直接失败。
names="$(discover_deployments)" || exit 1
[[ -n "$names" ]] || fail "未发现任何 Server 部署；请先安装 proxytool-server（例如 main）再安装 TUN"
collect_exclude_uids 0 >/dev/null || exit 1

if [[ -z "$PORT_EXPLICIT" ]]; then
	if [[ -f "$TUN_CONFIG" ]]; then
		PORT="$(tun_config_port "$TUN_CONFIG")" || fail "读取现有 TUN 配置端口失败"
	else
		PORT="$DEFAULT_TUN_PORT"
	fi
fi
validate_port "$PORT"

if ((DRY_RUN)); then
	WORKDIR="$(mktemp -d)"
	trap 'rm -rf "$WORKDIR"' EXIT
	uids="$(collect_exclude_uids 0)"
	if ! id -u "$TUN_USER" >/dev/null 2>&1; then
		warn "用户 $TUN_USER 尚不存在：实际安装时将创建并追加其 UID 到 exclude_uid"
	fi
	exclude_src="$TUN_EXCLUDE_FILE"
	if [[ -n "$EXCLUDE_FILE_ARG" ]]; then
		exclude_src="$EXCLUDE_FILE_ARG"
	elif [[ ! -f "$TUN_EXCLUDE_FILE" ]]; then
		exclude_src="$WORKDIR/tun-exclude.txt"
		default_tun_exclude_content >"$exclude_src"
	fi
	render_tun_config "$TUN_TEMPLATE" "$exclude_src" "$WORKDIR/tun.json" "$PORT" "$uids"
	check_tun_address_conflict "$WORKDIR/tun.json"
	cat "$WORKDIR/tun.json"
	echo "发现部署：${names//$'\n'/ }" >&2
	echo "exclude_uid：$uids" >&2
	if find_sing_box >/dev/null; then
		echo "sing-box：跳过直接执行源二进制 version/check（正式安装后将以 $TUN_USER 校验 root 持有副本）" >&2
	else
		warn "未找到 sing-box，跳过 version/check"
	fi
	exit 0
fi

require_root "$@"
require_cmd python3 install getcap id getent useradd groupadd usermod runuser setpriv journalctl "$SYSTEMCTL"
[[ -x /usr/bin/setpriv ]] || fail "缺少 /usr/bin/setpriv（TUN 启动前用于剥离 wait-proxy-ready 的 CAP_NET_ADMIN）"
if ! SING_BOX_SRC="$(find_sing_box)"; then
	fail "未找到 sing-box，请用 --sing-box 指定路径"
fi
[[ -f "$SING_BOX_SRC" && -x "$SING_BOX_SRC" && ! -L "$SING_BOX_SRC" ]] || fail "sing-box 必须是可执行普通文件（非符号链接）：$SING_BOX_SRC"
warn_if_untrusted_source "$SING_BOX_SRC" "sing-box"

WORKDIR="$(mktemp -d)"
chmod 0700 "$WORKDIR"
trap cleanup EXIT
HAD_UNIT=0
HAD_CONFIG=0
HAD_TUN_BIN=0
HAD_WAIT_BIN=0
HAD_EXCLUDE=0
UNIT_WAS_ACTIVE=0
UNIT_WAS_ENABLED=0
TUN_USER_CREATED=0

TUN_ROLLBACK() {
	set +e
	echo "安装失败，正在回滚 TUN 安装前状态..." >&2
	"$SYSTEMCTL" stop "$TUN_UNIT_NAME" >/dev/null 2>&1 || true
	if ((HAD_UNIT)); then
		install -o root -g root -m 0644 "$WORKDIR/old.unit" "$TUN_UNIT_PATH"
	else
		rm -f "$TUN_UNIT_PATH"
	fi
	if ((HAD_CONFIG)); then
		install -o root -g "$TUN_USER" -m 0640 "$WORKDIR/old.config" "$TUN_CONFIG"
	else
		rm -f "$TUN_CONFIG"
	fi
	if ((HAD_TUN_BIN)); then
		install -o root -g root -m 0755 "$WORKDIR/old.tun-bin" "$TUN_BIN"
	else
		rm -f "$TUN_BIN"
	fi
	if ((HAD_WAIT_BIN)); then
		install -o root -g root -m 0755 "$WORKDIR/old.wait-bin" "$WAIT_READY_BIN"
	else
		rm -f "$WAIT_READY_BIN"
	fi
	if ((HAD_EXCLUDE)); then
		install -o root -g root -m 0644 "$WORKDIR/old.exclude" "$TUN_EXCLUDE_FILE"
	else
		rm -f "$TUN_EXCLUDE_FILE"
	fi
	"$SYSTEMCTL" daemon-reload >/dev/null 2>&1 || true
	if ((UNIT_WAS_ENABLED)); then
		"$SYSTEMCTL" enable "$TUN_UNIT_NAME" >/dev/null 2>&1 || true
	else
		"$SYSTEMCTL" disable "$TUN_UNIT_NAME" >/dev/null 2>&1 || true
	fi
	if ((UNIT_WAS_ACTIVE)); then
		"$SYSTEMCTL" start --no-block "$TUN_UNIT_NAME" >/dev/null 2>&1 || true
	fi
	if ((TUN_USER_CREATED)); then
		userdel "$TUN_USER" >/dev/null 2>&1 || true
		groupdel "$TUN_USER" >/dev/null 2>&1 || true
	fi
	echo "TUN 安装已回滚" >&2
}

validate_config_dir
if [[ -e "$TUN_UNIT_PATH" || -L "$TUN_UNIT_PATH" ]]; then
	cp -a "$TUN_UNIT_PATH" "$WORKDIR/old.unit"
	HAD_UNIT=1
fi
if [[ -e "$TUN_CONFIG" || -L "$TUN_CONFIG" ]]; then
	[[ ! -L "$TUN_CONFIG" ]] || fail "TUN 配置不能是符号链接：$TUN_CONFIG"
	cp -a "$TUN_CONFIG" "$WORKDIR/old.config"
	HAD_CONFIG=1
fi
if [[ -e "$TUN_BIN" ]]; then
	cp -a "$TUN_BIN" "$WORKDIR/old.tun-bin"
	HAD_TUN_BIN=1
fi
if [[ -e "$WAIT_READY_BIN" ]]; then
	cp -a "$WAIT_READY_BIN" "$WORKDIR/old.wait-bin"
	HAD_WAIT_BIN=1
fi
if [[ -e "$TUN_EXCLUDE_FILE" ]]; then
	cp -a "$TUN_EXCLUDE_FILE" "$WORKDIR/old.exclude"
	HAD_EXCLUDE=1
fi
if "$SYSTEMCTL" is-active --quiet "$TUN_UNIT_NAME" 2>/dev/null; then
	UNIT_WAS_ACTIVE=1
	"$SYSTEMCTL" stop "$TUN_UNIT_NAME" || fail "停止现有 $TUN_UNIT_NAME 失败"
fi
if "$SYSTEMCTL" is-enabled --quiet "$TUN_UNIT_NAME" 2>/dev/null; then
	UNIT_WAS_ENABLED=1
fi
ROLLBACK_ARMED=1

echo "== 创建 TUN 专用用户 =="
if ! getent group "$TUN_USER" >/dev/null 2>&1; then
	groupadd --system "$TUN_USER" || fail "创建组 $TUN_USER 失败"
fi
if ! id -u "$TUN_USER" >/dev/null 2>&1; then
	useradd --system --gid "$TUN_USER" --no-create-home --shell /usr/sbin/nologin "$TUN_USER" || fail "创建用户 $TUN_USER 失败"
	TUN_USER_CREATED=1
fi

echo "== 安装 sing-box-tun 与 ready 等待脚本（先写入 root 只写副本，再以 $TUN_USER 校验） =="
install -d -o root -g root -m 0755 "$LIBEXEC_ROOT"
TUN_BIN_STAGE="$LIBEXEC_ROOT/.sing-box-tun.new.$$"
install -o root -g root -m 0755 "$SING_BOX_SRC" "$TUN_BIN_STAGE"
check_no_file_caps "$TUN_BIN_STAGE"
verify_sing_box_version_as "$TUN_USER" "$TUN_BIN_STAGE"
mv -f "$TUN_BIN_STAGE" "$TUN_BIN"
TUN_BIN_STAGE=""

WAIT_READY_STAGE="$LIBEXEC_ROOT/.wait-proxy-ready.new.$$"
install -o root -g root -m 0755 "$WAIT_READY_SRC" "$WAIT_READY_STAGE"
check_no_file_caps "$WAIT_READY_STAGE"
mv -f "$WAIT_READY_STAGE" "$WAIT_READY_BIN"
WAIT_READY_STAGE=""

echo "== 生成 TUN 配置 =="
install -d -o root -g root -m 0755 "$TUN_CONFIG_DIR"
ensure_tun_exclude_file "$EXCLUDE_FILE_ARG"
uids="$(collect_exclude_uids 1)"
tmp_cfg="$(mktemp "$TUN_CONFIG_DIR/.tun.json.XXXXXX")"
render_tun_config "$TUN_TEMPLATE" "$TUN_EXCLUDE_FILE" "$tmp_cfg" "$PORT" "$uids"
check_tun_address_conflict "$tmp_cfg"
chown root:"$TUN_USER" "$tmp_cfg"
chmod 0640 "$tmp_cfg"
run_as_unprivileged_binary_check "$TUN_USER" "$TUN_BIN" check -c "$tmp_cfg" || fail "sing-box check 失败"
install -o root -g "$TUN_USER" -m 0640 "$tmp_cfg" "$TUN_CONFIG"
rm -f "$tmp_cfg"

echo "== 安装并启动 TUN 服务 =="
install -o root -g root -m 0644 "$TUN_UNIT_SRC" "$TUN_UNIT_PATH"
"$SYSTEMCTL" daemon-reload || fail "systemctl daemon-reload 失败"
if ((NO_START)); then
	"$SYSTEMCTL" disable "$TUN_UNIT_NAME" >/dev/null 2>&1 || true
	"$SYSTEMCTL" stop "$TUN_UNIT_NAME" >/dev/null 2>&1 || true
	"$SYSTEMCTL" reset-failed "$TUN_UNIT_NAME" >/dev/null 2>&1 || true
	state="$("$SYSTEMCTL" is-active "$TUN_UNIT_NAME" 2>/dev/null || true)"
	[[ "$state" != "active" ]] || fail "$TUN_UNIT_NAME 在 --no-start 下仍处于 active"
	ROLLBACK_ARMED=0
	cat <<INFO_EOF
== 已安装（--no-start） ==
TUN 服务：$TUN_UNIT_NAME（未 enable、未启动；当前状态：$state）
TUN 配置：$TUN_CONFIG（exclude_uid：$uids）
TUN 二进制：$TUN_BIN
注意：新部署默认不自动启用 TUN；需要时手工 systemctl enable --now $TUN_UNIT_NAME。
INFO_EOF
	exit 0
fi
if ((ENABLE)); then
	"$SYSTEMCTL" enable "$TUN_UNIT_NAME" >/dev/null || fail "systemctl enable 失败"
fi
"$SYSTEMCTL" reset-failed "$TUN_UNIT_NAME" >/dev/null 2>&1 || true
"$SYSTEMCTL" restart --no-block "$TUN_UNIT_NAME" || fail "提交 TUN 启动失败"
sleep 2
state="$("$SYSTEMCTL" is-active "$TUN_UNIT_NAME" 2>/dev/null || true)"
if [[ "$state" == "failed" ]]; then
	journalctl -u "$TUN_UNIT_NAME" -n 40 --no-pager >&2 || true
	fail "$TUN_UNIT_NAME 启动失败"
fi
ROLLBACK_ARMED=0

cat <<INFO_EOF
== 完成 ==
TUN 服务：$TUN_UNIT_NAME（当前状态：$state；默认未 enable 开机自启）
上游端口：127.0.0.1:$PORT（TUN 启动前执行 wait-proxy-ready 等待 main Proxy Ready）
TUN 二进制：$TUN_BIN（无文件 capability；仅由 systemd 授予 CAP_NET_ADMIN）
wait 脚本：$WAIT_READY_BIN
exclude_uid：$uids（自动发现部署：${names//$'\n'/ } + $TUN_USER）
分流规则：$TUN_EXCLUDE_FILE（root 属主，修改后重跑安装脚本或迁移脚本生效）
注意：TUN 自身退出或未启动时系统可能恢复直连；本轮不实现 Kill Switch，不承诺完整 fail-closed。
状态检查：
  systemctl status $TUN_UNIT_NAME
  ip link show proxytool0
  systemctl show -p MainPID $TUN_UNIT_NAME
  sudo getpcaps \$(systemctl show -p MainPID --value $TUN_UNIT_NAME)   # 应仅 CAP_NET_ADMIN
停止 TUN：sudo systemctl stop $TUN_UNIT_NAME
INFO_EOF
