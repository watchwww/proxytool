#!/usr/bin/env bash
# 安装/卸载 proxytool TUN 透明代理（systemd system 服务，仅 TUN 进程持有 CAP_NET_ADMIN）
#
# 安装：sudo scripts/install-tun.sh --proxytool-user proxytool [--port 10808] [--sing-box <path>] [--enable]
# 卸载：sudo scripts/install-tun.sh --uninstall
# 预览：scripts/install-tun.sh --dry-run [--exclude-uid 1002]
set -euo pipefail

PORT=10808
UNINSTALL=0
DRY_RUN=0
ENABLE=0
SING_BOX_SRC=""
EXCLUDE_FILE_ARG=""
PROXYTOOL_USER=""
EXCLUDE_UIDS=""

CONFIG_DIR="/etc/proxytool"
CONFIG_PATH="$CONFIG_DIR/tun.json"
EXCLUDE_FILE="$CONFIG_DIR/tun-exclude.txt"
UNIT_NAME="proxytool-tun.service"
UNIT_PATH="/etc/systemd/system/$UNIT_NAME"
BIN_DIR="/usr/local/libexec/proxytool"
TUN_BIN="$BIN_DIR/sing-box-tun"
SERVICE_USER="proxytool-tun"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(dirname "$SCRIPT_DIR")"
TEMPLATE="$REPO_ROOT/systemd/tun.json"
UNIT_SRC="$REPO_ROOT/systemd/proxytool-tun.service"

WORKDIR=""
ROLLBACK_ARMED=0
USER_CREATED=0
HAD_UNIT=0
HAD_CONFIG=0
HAD_TUN_BIN=0
HAD_EXCLUDE=0
UNIT_WAS_ACTIVE=0

usage() {
	cat <<'USAGE'
用法：sudo scripts/install-tun.sh [选项]

安装 proxytool TUN 透明代理：
  - 安装 root 属主 /usr/local/libexec/proxytool/sing-box-tun（无文件 capability）
  - 创建系统用户 proxytool-tun；TUN 服务仅由 systemd 授予 CAP_NET_ADMIN
  - 生成 /etc/proxytool/tun.json，写入 exclude_uid（排除 proxytool 控制平面专用 UID）
  - 安装并启动 proxytool-tun.service（默认不 enable 开机自启）

选项：
  --proxytool-user <name>  proxytool-server 的专用系统用户（解析为 exclude_uid）
  --exclude-uid <uid,...>  直接指定 exclude_uid（可逗号分隔多个；与 --proxytool-user 合并）
  --port <port>            proxytool 本地 mixed 端口（默认 10808）
  --sing-box <path>        指定 sing-box 二进制路径（默认自动探测，要求 >= 1.14.0）
  --exclude-file <p>       用该文件初始化/更新 /etc/proxytool/tun-exclude.txt
  --enable                 同时 systemctl enable（开机自启；需确保开机时 proxytool-server 已运行）
  --dry-run                只生成配置并做 sing-box check，不写入系统
  --uninstall              停止并移除 TUN 服务与生成的配置
  -h, --help               显示本帮助
USAGE
}

fail() {
	echo "错误：$*" >&2
	exit 1
}

find_sing_box() {
	if [[ -n "$SING_BOX_SRC" ]]; then
		printf '%s\n' "$SING_BOX_SRC"
		return 0
	fi
	local user_home=""
	local u="${SUDO_USER:-}"
	if [[ -n "$u" ]]; then
		user_home="$(getent passwd "$u" | cut -d: -f6 || true)"
	fi
	if [[ -n "$user_home" && -x "$user_home/.local/bin/sing-box" ]]; then
		printf '%s\n' "$user_home/.local/bin/sing-box"
		return 0
	fi
	if command -v sing-box >/dev/null 2>&1; then
		command -v sing-box
		return 0
	fi
	if [[ -x "$TUN_BIN" ]]; then
		printf '%s\n' "$TUN_BIN"
		return 0
	fi
	return 1
}

# 汇总 exclude_uid：--proxytool-user 解析为 uid，与 --exclude-uid 合并去重
resolve_exclude_uids() {
	local out="" uid u
	if [[ -n "$PROXYTOOL_USER" ]]; then
		uid="$(id -u "$PROXYTOOL_USER" 2>/dev/null || true)"
		[[ -n "$uid" ]] || fail "专用用户不存在：$PROXYTOOL_USER（请先创建 proxytool 系统用户）"
		[[ "$uid" != "0" ]] || fail "不能排除 root(uid=0)，请使用专用非 root 用户"
		out="$uid"
	fi
	if [[ -n "$EXCLUDE_UIDS" ]]; then
		IFS=',' read -r -a parts <<<"$EXCLUDE_UIDS"
		for u in "${parts[@]}"; do
			u="${u// /}"
			[[ -n "$u" ]] || continue
			[[ "$u" =~ ^[0-9]+$ ]] || fail "非法 --exclude-uid：$u"
			((u > 0)) || fail "不能排除 uid=0"
			if [[ -z "$out" ]]; then
				out="$u"
			elif [[ ",$out," != *",$u,"* ]]; then
				out="$out,$u"
			fi
		done
	fi
	printf '%s\n' "$out"
}

# 由模板生成配置：替换上游端口，写入 exclude_uid，并合并黑名单
render_config() {
	local template="$1"
	local exclude_file="$2"
	local out="$3"
	local uids="$4"
	python3 - "$template" "$PORT" "$exclude_file" "$out" "$uids" <<'PY'
import ipaddress
import json
import os
import re
import sys

template, port, exclude_file, out, uids_raw = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5]
with open(template, encoding="utf-8") as fh:
    cfg = json.load(fh)

for outbound in cfg["outbounds"]:
    if outbound.get("type") == "socks" and outbound.get("server") == "127.0.0.1":
        outbound["server_port"] = port

tun = next(i for i in cfg["inbounds"] if i.get("type") == "tun")
uids = []
for item in filter(None, (x.strip() for x in uids_raw.split(","))):
    uid = int(item)
    if uid not in uids:
        uids.append(uid)
if uids:
    tun["exclude_uid"] = uids
else:
    tun.pop("exclude_uid", None)

cidrs = list(tun.get("route_exclude_address", []))
domains = []
proxied = []
default_direct = False
DOMAIN_RE = re.compile(r"^[a-z0-9]([a-z0-9_-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9_-]*[a-z0-9])?)*$")

if os.path.exists(exclude_file):
    with open(exclude_file, encoding="utf-8") as fh:
        for lineno, raw in enumerate(fh, 1):
            entry = raw.split("#", 1)[0].strip()
            if not entry:
                continue
            if entry == "default direct":
                default_direct = True
                continue
            proxy = entry.startswith("proxy ")
            if proxy:
                entry = entry[6:].strip()
            try:
                net = ipaddress.ip_network(entry, strict=False)
                if proxy:
                    sys.exit(f"{exclude_file}:{lineno}: proxy 只支持域名后缀")
                text = str(net)
                if text not in cidrs:
                    cidrs.append(text)
                continue
            except ValueError:
                pass
            domain = entry
            for prefix in ("*.", "."):
                if domain.startswith(prefix):
                    domain = domain[len(prefix):]
                    break
            domain = domain.lower().rstrip(".")
            if len(domain) > 253 or not DOMAIN_RE.match(domain):
                sys.exit(f"{exclude_file}:{lineno}: 非法分流条目：{entry}")
            target = proxied if proxy else domains
            if domain not in target:
                target.append(domain)

if proxied and not default_direct:
    sys.exit(f"{exclude_file}: 使用 proxy 规则时请显式设置 default direct")
tun["route_exclude_address"] = cidrs
route = cfg["route"]
if default_direct:
    # 空白名单也保持直连，避免删除最后一条代理规则时意外变成全局代理。
    route["rules"] = []
    if proxied:
        route["rules"].append({"domain_suffix": proxied, "outbound": "proxy-to-proxytool"})
if domains:
    route["rules"].insert(0, {"domain_suffix": domains, "outbound": "direct"})
if domains or proxied:
    route["rules"].insert(0, {"action": "sniff"})

with open(out, "w", encoding="utf-8") as fh:
    json.dump(cfg, fh, ensure_ascii=False, indent=2)
    fh.write("\n")
PY
}

verify_version() {
	local bin="$1"
	shift
	local out ver
	out="$("$@" "$bin" version 2>&1)" || fail "无法执行 sing-box version：$out"
	ver="$(printf '%s\n' "$out" | sed -n 's/^sing-box version \([0-9][0-9.]*\).*/\1/p' | head -1)"
	[[ -n "$ver" ]] || fail "无法解析 sing-box 版本：$out"
	python3 - "$ver" <<'PY' || fail "sing-box 版本过低（需要 >= 1.14.0，当前 $ver）"
import sys
cur = tuple(int(x) for x in sys.argv[1].split(".")[:3])
raise SystemExit(0 if cur >= (1, 14, 0) else 1)
PY
	echo "sing-box 版本：$ver" >&2
}

check_address_conflict() {
	local cfg="$1"
	python3 - "$cfg" <<'PY' || fail "TUN 地址与本机现有网络冲突，请调整 systemd/tun.json 的 address"
import ipaddress
import json
import subprocess
import sys

cfg = json.load(open(sys.argv[1], encoding="utf-8"))
tun = next(i for i in cfg["inbounds"] if i.get("type") == "tun")
tun_addrs = [ipaddress.ip_interface(a) for a in tun.get("address", [])]
for flag in ("-4", "-6"):
    try:
        res = subprocess.run(["ip", "-o", flag, "addr", "show"], capture_output=True, text=True)
    except FileNotFoundError:
        continue
    if res.returncode != 0:
        continue
    for line in res.stdout.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        dev = parts[1].split("@")[0]
        if dev == "proxytool0":
            continue
        try:
            cur = ipaddress.ip_interface(parts[3])
        except ValueError:
            continue
        for addr in tun_addrs:
            if addr.version == cur.version and (addr.network.overlaps(cur.network) or addr.ip == cur.ip):
                print(f"TUN 地址 {addr} 与本机接口 {dev} 的 {cur} 冲突", file=sys.stderr)
                raise SystemExit(1)
PY
}

validate_exclude_file() {
	local path="$1"
	[[ -L "$path" ]] && fail "排除文件不能是符号链接：$path"
	[[ -f "$path" ]] || fail "排除文件必须是普通文件：$path"
	[[ "$(stat -c '%u' "$path")" == "0" ]] || fail "排除文件必须属于 root：$path"
	local mode
	mode="$(stat -c '%a' "$path")"
	if (( (8#$mode & 8#022) != 0 )); then
		fail "排除文件不能对组或其他用户可写：$path（mode $mode）"
	fi
}

validate_config_dir() {
	if [[ -L "$CONFIG_DIR" ]]; then
		fail "配置目录不能是符号链接：$CONFIG_DIR"
	fi
	if [[ -e "$CONFIG_DIR" ]]; then
		[[ -d "$CONFIG_DIR" ]] || fail "配置路径不是目录：$CONFIG_DIR"
		[[ "$(stat -c '%u' "$CONFIG_DIR")" == "0" ]] || fail "配置目录必须属于 root：$CONFIG_DIR"
	fi
}

# 清理旧版 SO_MARK 方案遗留（sing-box-mark / 旧单二进制上的文件 capability）
cleanup_legacy_mark_artifacts() {
	if [[ -e "$BIN_DIR/sing-box-mark" ]]; then
		setcap -r "$BIN_DIR/sing-box-mark" 2>/dev/null || true
		rm -f "$BIN_DIR/sing-box-mark"
	fi
	if [[ -e "$BIN_DIR/sing-box" ]]; then
		setcap -r "$BIN_DIR/sing-box" 2>/dev/null || true
	fi
}

rollback() {
	set +e
	echo "安装失败，正在回滚到安装前状态..." >&2
	systemctl stop "$UNIT_NAME" >/dev/null 2>&1
	if ((HAD_UNIT)); then
		install -o root -g root -m 0644 "$WORKDIR/unit" "$UNIT_PATH"
	else
		rm -f "$UNIT_PATH"
	fi
	if ((HAD_CONFIG)); then
		install -o root -g "$SERVICE_USER" -m 0640 "$WORKDIR/config" "$CONFIG_PATH"
	else
		rm -f "$CONFIG_PATH"
	fi
	if ((HAD_TUN_BIN)); then
		rm -f "$TUN_BIN"
		cp -a "$WORKDIR/tun-bin" "$TUN_BIN"
	else
		rm -f "$TUN_BIN"
	fi
	if ((HAD_EXCLUDE)); then
		install -o root -g root -m 0644 "$WORKDIR/exclude" "$EXCLUDE_FILE"
	else
		rm -f "$EXCLUDE_FILE"
	fi
	systemctl daemon-reload >/dev/null 2>&1
	if ((UNIT_WAS_ACTIVE)); then
		systemctl start "$UNIT_NAME" >/dev/null 2>&1
	fi
	if ((USER_CREATED)); then
		userdel "$SERVICE_USER" >/dev/null 2>&1
	fi
	echo "回滚完成（如仍不确定请检查 systemctl status $UNIT_NAME）" >&2
}

cleanup() {
	local rc=$?
	trap - EXIT
	if ((rc != 0 && ROLLBACK_ARMED)); then
		rollback
	fi
	if [[ -n "$WORKDIR" && -d "$WORKDIR" ]]; then
		rm -rf "$WORKDIR"
	fi
	exit "$rc"
}
trap cleanup EXIT

while [[ $# -gt 0 ]]; do
	case "$1" in
	--port)
		PORT="${2:?--port 需要参数}"
		shift 2
		;;
	--sing-box)
		SING_BOX_SRC="${2:?--sing-box 需要参数}"
		shift 2
		;;
	--proxytool-user)
		PROXYTOOL_USER="${2:?--proxytool-user 需要参数}"
		shift 2
		;;
	--exclude-uid)
		EXCLUDE_UIDS="${2:?--exclude-uid 需要参数}"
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
		echo "未知参数：$1" >&2
		usage >&2
		exit 1
		;;
	esac
done

if ((DRY_RUN && UNINSTALL)); then
	fail "--dry-run 与 --uninstall 不能同时使用"
fi
if ! [[ "$PORT" =~ ^[0-9]+$ ]] || ((PORT < 1 || PORT > 65535)); then
	fail "非法端口：$PORT"
fi
if [[ ! -f "$TEMPLATE" || ! -f "$UNIT_SRC" ]]; then
	fail "缺少模板文件：$TEMPLATE 或 $UNIT_SRC"
fi
if ! command -v python3 >/dev/null 2>&1; then
	fail "需要 python3 用于生成配置"
fi

if ((UNINSTALL)); then
	[[ $(id -u) -eq 0 ]] || fail "请用 sudo 运行：sudo $0 --uninstall"
	if [[ -e "$UNIT_PATH" ]]; then
		systemctl disable --now "$UNIT_NAME" || fail "停止/禁用服务失败，请检查 journalctl -u $UNIT_NAME"
		rm -f "$UNIT_PATH" || fail "删除单元文件失败：$UNIT_PATH"
	elif systemctl is-active --quiet "$UNIT_NAME" 2>/dev/null; then
		systemctl stop "$UNIT_NAME" || fail "停止服务失败，请检查 journalctl -u $UNIT_NAME"
	fi
	systemctl daemon-reload || fail "systemctl daemon-reload 失败"
	if [[ -e "$CONFIG_PATH" ]]; then
		rm -f "$CONFIG_PATH" || fail "删除配置失败：$CONFIG_PATH"
	fi
	cleanup_legacy_mark_artifacts
	echo "已停止并移除 $UNIT_NAME 与 $CONFIG_PATH，并清理旧 SO_MARK 遗留二进制（保留 $TUN_BIN 与 $EXCLUDE_FILE）"
	exit 0
fi

if ((DRY_RUN)); then
	uids="$(resolve_exclude_uids)"
    if tun_uid="$(id -u "$SERVICE_USER" 2>/dev/null)"; then
        uids="${uids:+$uids,}$tun_uid"
    fi
	tmp="$(mktemp)"
	trap 'rm -f "$tmp"' EXIT
	exclude_src="$EXCLUDE_FILE"
	if [[ -n "$EXCLUDE_FILE_ARG" ]]; then
		[[ -L "$EXCLUDE_FILE_ARG" ]] && fail "排除文件不能是符号链接：$EXCLUDE_FILE_ARG"
		[[ -f "$EXCLUDE_FILE_ARG" ]] || fail "排除文件不存在：$EXCLUDE_FILE_ARG"
		exclude_src="$EXCLUDE_FILE_ARG"
	fi
	render_config "$TEMPLATE" "$exclude_src" "$tmp" "$uids"
	check_address_conflict "$tmp"
	cat "$tmp"
	if sb="$(find_sing_box)"; then
		verify_version "$sb"
		"$sb" check -c "$tmp" || fail "sing-box 配置检查失败"
		echo "sing-box check 通过（$sb）" >&2
	else
		echo "未找到 sing-box，跳过 version/check" >&2
	fi
	exit 0
fi

[[ $(id -u) -eq 0 ]] || fail "请用 sudo 运行：sudo $0"
for required in runuser setcap getcap; do
	command -v "$required" >/dev/null 2>&1 || fail "缺少命令：$required"
done

if ! SING_BOX_SRC="$(find_sing_box)"; then
	fail "未找到 sing-box，请用 --sing-box 指定路径"
fi
[[ -f "$SING_BOX_SRC" && ! -L "$SING_BOX_SRC" ]] || fail "sing-box 必须是普通文件（非符号链接）：$SING_BOX_SRC"
if [[ -n "$EXCLUDE_FILE_ARG" ]]; then
	[[ -f "$EXCLUDE_FILE_ARG" && ! -L "$EXCLUDE_FILE_ARG" ]] || fail "排除文件必须是普通文件（非符号链接）：$EXCLUDE_FILE_ARG"
fi
UIDS="$(resolve_exclude_uids)"
if [[ -z "$UIDS" ]]; then
	fail "必须指定 --proxytool-user <专用用户> 或 --exclude-uid <uid>；未排除 proxytool 控制平面 UID 会与 TUN 形成路由环，且不应排除普通登录用户"
fi

validate_config_dir

WORKDIR="$(mktemp -d)"
if [[ -e "$UNIT_PATH" || -L "$UNIT_PATH" ]]; then
	cp -a "$UNIT_PATH" "$WORKDIR/unit"
	HAD_UNIT=1
fi
if systemctl is-active --quiet "$UNIT_NAME" 2>/dev/null; then
	UNIT_WAS_ACTIVE=1
	systemctl stop "$UNIT_NAME" >/dev/null 2>&1 || true
fi
if [[ -e "$CONFIG_PATH" ]]; then
	cp -a "$CONFIG_PATH" "$WORKDIR/config"
	HAD_CONFIG=1
fi
if [[ -e "$TUN_BIN" ]]; then
	cp -a "$TUN_BIN" "$WORKDIR/tun-bin"
	HAD_TUN_BIN=1
fi
if [[ -e "$EXCLUDE_FILE" ]]; then
	cp -a "$EXCLUDE_FILE" "$WORKDIR/exclude"
	HAD_EXCLUDE=1
fi
ROLLBACK_ARMED=1

echo "== 创建系统用户 =="
if ! id -u "$SERVICE_USER" >/dev/null 2>&1; then
	useradd --system --no-create-home --shell /usr/sbin/nologin "$SERVICE_USER" || fail "创建用户失败"
	USER_CREATED=1
fi

# 域名直连由 TUN 进程发起，排除自身，避免再次进入 TUN。
UIDS="$UIDS,$(id -u "$SERVICE_USER")"

echo "== 安装 sing-box-tun（root 属主，无文件 capability） =="
install -d -o root -g root -m 0755 "$BIN_DIR"
if [[ "$(readlink -f "$SING_BOX_SRC")" != "$(readlink -f "$TUN_BIN" 2>/dev/null || true)" ]]; then
	install -o root -g root -m 0755 "$SING_BOX_SRC" "$TUN_BIN" || fail "安装 $TUN_BIN 失败"
fi
setcap -r "$TUN_BIN" 2>/dev/null || true
if ! tun_cap_out="$(getcap "$TUN_BIN" 2>&1)"; then
	fail "getcap 执行失败（$TUN_BIN）：$tun_cap_out"
fi
[[ -z "$tun_cap_out" ]] || fail "$TUN_BIN 不允许带文件 capability：$tun_cap_out"
cleanup_legacy_mark_artifacts
echo "来源：$SING_BOX_SRC"
echo "安装：$TUN_BIN（无文件 capability，sha256 $(sha256sum "$TUN_BIN" | cut -d' ' -f1)）"
verify_version "$TUN_BIN" runuser -u "$SERVICE_USER" --

echo "== 生成配置 =="
install -d -o root -g root -m 0755 "$CONFIG_DIR"
if [[ -n "$EXCLUDE_FILE_ARG" ]]; then
	if [[ "$(readlink -f "$EXCLUDE_FILE_ARG")" != "$(readlink -f "$EXCLUDE_FILE" 2>/dev/null || true)" ]]; then
		install -o root -g root -m 0644 "$EXCLUDE_FILE_ARG" "$EXCLUDE_FILE" || fail "复制排除文件失败"
	fi
elif [[ ! -f "$EXCLUDE_FILE" ]]; then
	cat >"$EXCLUDE_FILE" <<'EXCLUDE_EOF'
# proxytool TUN 分流规则（每行一条，# 开头为注释）
# 取消以下两行注释即可默认直连，仅代理指定域名后缀
# default direct
# proxy googleapis.com
#   IP 或 CIDR（如 203.0.113.10、10.0.0.0/8）
#     → 写入 route_exclude_address，流量在路由层直接绕过 TUN
#   域名后缀（如 corp.example、*.example.com，通配符 * 会自动去掉）
#     → 写入 route 规则，TUN 嗅探 SNI/Host 后直连，不经代理
# 私网/保留地址段已内置在 systemd/tun.json 中，无需重复填写。
# 修改后重新运行本安装脚本即可生效。
#
# 可选示例：将 .cn 域名后缀设为直连（默认不启用，避免隐式改变代理策略）
# *.cn
EXCLUDE_EOF
fi
chown root:root "$EXCLUDE_FILE" || fail "设置排除文件属主失败"
chmod 0644 "$EXCLUDE_FILE" || fail "设置排除文件权限失败"
validate_exclude_file "$EXCLUDE_FILE"

tmp_cfg="$(mktemp "$CONFIG_DIR/.tun.json.XXXXXX")"
render_config "$TEMPLATE" "$EXCLUDE_FILE" "$tmp_cfg" "$UIDS"
chown root:"$SERVICE_USER" "$tmp_cfg"
chmod 0640 "$tmp_cfg"
check_address_conflict "$tmp_cfg"
runuser -u "$SERVICE_USER" -- "$TUN_BIN" check -c "$tmp_cfg" || fail "sing-box check 失败"
mv -f "$tmp_cfg" "$CONFIG_PATH"

echo "== 安装并启动服务 =="
install -o root -g root -m 0644 "$UNIT_SRC" "$UNIT_PATH"
systemctl daemon-reload || fail "systemctl daemon-reload 失败"
if ((ENABLE)); then
	systemctl enable "$UNIT_NAME" >/dev/null || fail "systemctl enable 失败"
fi
systemctl restart "$UNIT_NAME" || {
	journalctl -u "$UNIT_NAME" -n 30 --no-pager >&2 || true
	fail "服务启动失败"
}
sleep 1
if ! systemctl is-active --quiet "$UNIT_NAME"; then
	journalctl -u "$UNIT_NAME" -n 30 --no-pager >&2 || true
	fail "服务未处于 active 状态"
fi
ROLLBACK_ARMED=0

cat <<INFO_EOF
== 完成 ==
TUN 服务：$UNIT_NAME（默认未 enable 开机自启，需要可加 --enable）
上游端口：127.0.0.1:$PORT（需先启动 proxytool run --port $PORT）
TUN 二进制：$TUN_BIN（无文件 capability；仅 systemd 授予 CAP_NET_ADMIN）
exclude_uid：$UIDS
分流规则：$EXCLUDE_FILE（root 属主，修改后重新运行本脚本生效）

状态检查：
  systemctl status $UNIT_NAME
  sudo getpcaps \$(pgrep -x sing-box)   # TUN 进程应仅 CAP_NET_ADMIN
  ip link show proxytool0
  ip route show table 2022
  curl --noproxy '*' https://api.ip.sb/geoip

停止 TUN：sudo systemctl stop $UNIT_NAME
INFO_EOF
