#!/usr/bin/env bash
# proxytool 部署脚本共享库（由 install-server/uninstall-server/install-tun/migrate 引用）

set -euo pipefail

# 允许测试在临时根目录执行只读/配置生成逻辑；生产保持空字符串。
ROOT="${PROXYTOOL_ROOT:-}"
ROOT="${ROOT%/}"
SYSTEMCTL="${PROXYTOOL_SYSTEMCTL:-systemctl}"

LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(dirname "$(dirname "$LIB_DIR")")"
TUN_TEMPLATE="$REPO_ROOT/deploy/systemd/tun.json"
TUN_UNIT_SRC="$REPO_ROOT/deploy/systemd/proxytool-tun.service"
SERVER_UNIT_SRC="$REPO_ROOT/deploy/systemd/proxytool-server@.service"
WAIT_READY_SRC="$LIB_DIR/wait-proxy-ready.py"

SYSTEMD_UNIT_DIR="$ROOT/etc/systemd/system"
SERVER_UNIT_TEMPLATE="$SYSTEMD_UNIT_DIR/proxytool-server@.service"
SERVER_UNIT_PREFIX="proxytool-server@"
STATE_ROOT="$ROOT/var/lib/proxytool"
LIBEXEC_ROOT="$ROOT/usr/local/libexec/proxytool"
RUN_ROOT="$ROOT/run/proxytool"
TMPFILES_DIR="$ROOT/etc/tmpfiles.d"
TUN_CONFIG_DIR="$ROOT/etc/proxytool"
TUN_CONFIG="$TUN_CONFIG_DIR/tun.json"
TUN_EXCLUDE_FILE="$TUN_CONFIG_DIR/tun-exclude.txt"
TUN_CONFIG_TEMPLATE_DST="$TUN_CONFIG"
TUN_UNIT_NAME="proxytool-tun.service"
TUN_UNIT_PATH="$SYSTEMD_UNIT_DIR/$TUN_UNIT_NAME"
TUN_USER="proxytool-tun"
TUN_BIN="$LIBEXEC_ROOT/sing-box-tun"
WAIT_READY_BIN="$LIBEXEC_ROOT/wait-proxy-ready"
CLIENT_GROUP="proxytool-client"
DEFAULT_TUN_PORT=10808

fail() {
	echo "错误：$*" >&2
	exit 1
}

warn() {
	echo "警告：$*" >&2
}

info() {
	echo "$*"
}

require_root() {
	[[ $(id -u) -eq 0 ]] || fail "请用 sudo 运行：sudo $0 $*"
}

require_cmd() {
	local c
	for c in "$@"; do
		command -v "$c" >/dev/null 2>&1 || fail "缺少命令：$c"
	done
}

server_user() {
	printf 'proxytool-%s\n' "$1"
}

validate_server_name() {
	local name="$1"
	[[ -n "$name" ]] || fail "部署名不能为空"
	[[ "$name" =~ ^[a-z0-9][a-z0-9-]*$ ]] || fail "非法部署名：$name（仅允许小写字母、数字、连字符，且以字母或数字开头）"
	(( ${#name} <= 31 )) || fail "部署名过长：$name（最多 31 字符）"
	local user
	user="$(server_user "$name")"
	(( ${#user} <= 32 )) || fail "系统用户名过长：$user"
}

validate_port() {
	local port="$1"
	[[ "$port" =~ ^[0-9]+$ ]] || fail "非法端口：$port"
	(( port >= 1 && port <= 55535 )) || fail "端口超出范围 1..55535（须为 port+10000 探测端口预留空间）：$port"
}

validate_root_file() {
	local path="$1"
	[[ ! -L "$path" ]] || fail "文件不能是符号链接：$path"
	[[ -f "$path" ]] || fail "文件不是普通文件：$path"
	[[ "$(stat -c '%u' "$path")" == "0" ]] || fail "文件必须属于 root：$path"
	local mode
	mode="$(stat -c '%a' "$path")"
	if (( (8#$mode & 8#022) != 0 )); then
		fail "文件不能对组或其他用户可写：$path（mode $mode）"
	fi
}

validate_config_dir() {
	[[ ! -L "$TUN_CONFIG_DIR" ]] || fail "配置目录不能是符号链接：$TUN_CONFIG_DIR"
	if [[ -e "$TUN_CONFIG_DIR" ]]; then
		[[ -d "$TUN_CONFIG_DIR" ]] || fail "配置路径不是目录：$TUN_CONFIG_DIR"
		[[ "$(stat -c '%u' "$TUN_CONFIG_DIR")" == "0" ]] || fail "配置目录必须属于 root：$TUN_CONFIG_DIR"
	fi
}

ensure_client_group() {
	if ! getent group "$CLIENT_GROUP" >/dev/null 2>&1; then
		groupadd --system "$CLIENT_GROUP" || fail "创建系统组 $CLIENT_GROUP 失败"
	fi
}

# 禁止 Server 专用用户属于 proxytool-client 控制面管理组（主组、附加组与组成员列表均不得命中）。
ensure_server_not_in_client_group() {
	local user="$1"
	id -u "$user" >/dev/null 2>&1 || return 0
	local group_entry client_gid members
	group_entry="$(getent group "$CLIENT_GROUP" || true)"
	[[ -n "$group_entry" ]] || return 0
	client_gid="$(printf '%s\n' "$group_entry" | cut -d: -f3)"
	members="$(printf '%s\n' "$group_entry" | cut -d: -f4)"
	if id -G "$user" 2>/dev/null | tr ' ' '\n' | grep -qx "$client_gid"; then
		fail "安全边界冲突：Server 用户 $user 不得属于组 $CLIENT_GROUP（gid=$client_gid）"
	fi
	if [[ ",$members," == *",$user,"* ]]; then
		fail "安全边界冲突：Server 用户 $user 不得出现在组 $CLIENT_GROUP 成员列表中"
	fi
}

# 校验系统级可执行文件及其父目录均由 root 持有、非符号链接且不可被非 root 写入（S04）。
validate_trusted_root_executable() {
	local path="$1"
	[[ -n "$path" ]] || fail "可执行文件路径为空"
	[[ ! -L "$path" ]] || fail "可执行文件不能是符号链接：$path"
	[[ -f "$path" && -x "$path" ]] || fail "可执行文件不存在或不可执行：$path"
	local uid mode
	uid="$(stat -c '%u' "$path")"
	mode="$(stat -c '%a' "$path")"
	[[ "$uid" == "0" ]] || fail "受信任可执行文件必须属于 root（当前 uid=$uid）：$path"
	if (( (8#$mode & 8#022) != 0 )); then
		fail "受信任可执行文件不能对组或其他用户可写：$path（mode $mode）"
	fi
	local stop_dir="${ROOT:-/}"
	local cur
	cur="$(dirname "$path")"
	while true; do
		[[ ! -L "$cur" ]] || fail "受信任可执行文件的父目录不能是符号链接：$cur"
		uid="$(stat -c '%u' "$cur")"
		mode="$(stat -c '%a' "$cur")"
		[[ "$uid" == "0" ]] || fail "受信任可执行文件的父目录必须属于 root（当前 uid=$uid）：$cur"
		if (( (8#$mode & 8#022) != 0 )); then
			fail "受信任可执行文件的父目录不能对组或其他用户可写：$cur（mode $mode）"
		fi
		[[ "$cur" == "$stop_dir" || "$cur" == "/" ]] && break
		cur="$(dirname "$cur")"
	done
}

# 提示源二进制非 root 持有或可被非 root 修改（脚本不会以 root 执行源文件）。
warn_if_untrusted_source() {
	local path="$1" label="${2:-二进制}"
	local uid mode
	uid="$(stat -c '%u' "$path" 2>/dev/null || echo unknown)"
	mode="$(stat -c '%a' "$path" 2>/dev/null || echo 000)"
	if [[ "$uid" != "0" ]] || (( (8#$mode & 8#022) != 0 )); then
		warn "源 $label（$path，uid=$uid mode=$mode）可被非 root 修改；脚本不会以 root 执行该文件，将复制为 root 持有副本后在非特权 UID 下校验，请确认来源可信"
	fi
}

# 仅在确认安装副本由 root 持有且不可写后，以指定非特权 UID 执行校验命令（S04）。
run_as_unprivileged_binary_check() {
	local user="$1" bin="$2"
	shift 2
	validate_trusted_root_executable "$bin"
	[[ "$user" != "root" ]] || fail "拒绝使用 root 执行二进制校验：$bin"
	runuser -u "$user" -- "$bin" "$@"
}

# 发现部署名集合：持久数据目录 ∪ 部署二进制目录 ∪ systemd 具体实例/启用链接（忽略模板本体）。
# 输出按字典序排序、去重。
discover_deployments() {
	local exclude_name="${1:-}"
	local -A seen=()
	local d base unit b inst names
	if [[ -d "$STATE_ROOT" ]]; then
		shopt -s nullglob
		for d in "$STATE_ROOT"/*/data; do
			if [[ -d "$d" ]]; then
				names="$(basename "$(dirname "$d")")"
				if [[ -n "$exclude_name" && "$names" == "$exclude_name" ]]; then
					continue
				fi
				validate_server_name "$names"
				seen["$names"]=1
			fi
		done
		shopt -u nullglob
	fi
	if [[ -d "$LIBEXEC_ROOT" ]]; then
		shopt -s nullglob
		for d in "$LIBEXEC_ROOT"/*/proxytool-server; do
			if [[ -e "$d" ]]; then
				names="$(basename "$(dirname "$d")")"
				if [[ -n "$exclude_name" && "$names" == "$exclude_name" ]]; then
					continue
				fi
				validate_server_name "$names"
				seen["$names"]=1
			fi
		done
		shopt -u nullglob
	fi
	for base in "$SYSTEMD_UNIT_DIR" "$ROOT/run/systemd/system"; do
		[[ -d "$base" ]] || continue
		while IFS= read -r -d '' unit; do
			b="$(basename "$unit")"
			[[ "$b" == "proxytool-server@.service" ]] && continue
			case "$b" in
			proxytool-server@*.service)
				inst="${b#proxytool-server@}"
				inst="${inst%.service}"
				[[ -n "$inst" ]] || continue
				if [[ -n "$exclude_name" && "$inst" == "$exclude_name" ]]; then
					continue
				fi
				validate_server_name "$inst"
				seen["$inst"]=1
				;;
			esac
		done < <(find "$base" -maxdepth 3 \( -type f -o -type l \) -name 'proxytool-server@*.service' -print0 2>/dev/null || true)
	done
	if ((${#seen[@]} > 0)); then
		printf '%s\n' "${!seen[@]}" | LC_ALL=C sort
	fi
}

resolve_deployment_uid() {
	local name="$1" user uid
	user="$(server_user "$name")"
	uid="$(id -u "$user" 2>/dev/null || true)"
	[[ -n "$uid" ]] || fail "发现部署 $name，但用户 $user 无法解析（UID 缺失），拒绝生成 TUN 豁免配置"
	[[ "$uid" =~ ^[0-9]+$ ]] || fail "部署 $name 的用户 $user UID 非法：$uid"
	[[ "$uid" != "0" ]] || fail "部署 $name 不允许使用 root UID"
	printf '%s\n' "$uid"
}

# 输出 exclude_uid 逗号列表：全部发现部署 UID + proxytool-tun UID。
# require_tun=1 时 proxytool-tun 必须可解析（安装 TUN 或重生成已有 TUN 配置）。
collect_exclude_uids() {
	local require_tun="${1:-0}"
	local exclude_name="${2:-}"
	local names out="" name uid tun_uid
	names="$(discover_deployments "$exclude_name")" || exit 1
	while IFS= read -r name; do
		[[ -n "$name" ]] || continue
		uid="$(resolve_deployment_uid "$name")" || exit 1
		if [[ ",$out," != *",$uid,"* ]]; then
			out="${out:+$out,}$uid"
		fi
	done <<<"$names"
	tun_uid="$(id -u "$TUN_USER" 2>/dev/null || true)"
	if [[ -n "$tun_uid" ]]; then
		[[ "$tun_uid" =~ ^[0-9]+$ && "$tun_uid" != "0" ]] || fail "TUN 用户 $TUN_USER UID 非法：$tun_uid"
		if [[ ",$out," != *",$tun_uid,"* ]]; then
			out="${out:+$out,}$tun_uid"
		fi
	elif ((require_tun)); then
		fail "用户 $TUN_USER 不存在或无法解析，无法生成 TUN 豁免配置"
	fi
	printf '%s\n' "$out"
}

# 由模板生成 TUN 配置：写入 upstream 端口、exclude_uid，并合并 root 属主的分流规则文件。
render_tun_config() {
	local template="$1"
	local exclude_file="$2"
	local out="$3"
	local port="$4"
	local uids="$5"
	[[ -f "$template" ]] || fail "TUN 模板不存在：$template"
	python3 - "$template" "$port" "$exclude_file" "$out" "$uids" <<'PY'
import ipaddress
import json
import os
import re
import sys

template, port, exclude_file, out, uids_raw = (
    sys.argv[1],
    int(sys.argv[2]),
    sys.argv[3],
    sys.argv[4],
    sys.argv[5],
)
with open(template, encoding="utf-8") as fh:
    cfg = json.load(fh)

found_upstream = False
for outbound in cfg["outbounds"]:
    if outbound.get("type") == "socks" and outbound.get("server") == "127.0.0.1":
        outbound["server_port"] = port
        found_upstream = True
if not found_upstream:
    raise SystemExit("TUN 模板缺少 127.0.0.1 socks 上游")

tun = next(i for i in cfg["inbounds"] if i.get("type") == "tun")
uids = []
for item in filter(None, (x.strip() for x in uids_raw.split(","))):
    uid = int(item)
    if uid <= 0:
        raise SystemExit(f"非法 exclude_uid：{uid}")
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

check_tun_address_conflict() {
	local cfg="$1"
	python3 - "$cfg" <<'PY' || fail "TUN 地址与本机现有网络冲突，请调整 deploy/systemd/tun.json 的 address"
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
            if addr.version == cur.version and (
                addr.network.overlaps(cur.network) or addr.ip == cur.ip
            ):
                print(f"TUN 地址 {addr} 与本机接口 {dev} 的 {cur} 冲突", file=sys.stderr)
                raise SystemExit(1)
PY
}

tun_config_port() {
	local cfg="$1"
	python3 - "$cfg" <<'PY'
import json, sys
cfg = json.load(open(sys.argv[1], encoding="utf-8"))
for ob in cfg.get("outbounds", []):
    if ob.get("type") == "socks" and ob.get("server") == "127.0.0.1":
        port = ob.get("server_port")
        if isinstance(port, int) and 1 <= port <= 55535:
            print(port)
            raise SystemExit(0)
raise SystemExit("无法从 TUN 配置解析合法上游端口（1..=55535）")
PY
}

tun_config_exists() {
	[[ -e "$TUN_CONFIG" || -L "$TUN_CONFIG" || -e "$TUN_UNIT_PATH" || -L "$TUN_UNIT_PATH" ]]
}

default_tun_exclude_content() {
	cat <<'EOF'
# proxytool TUN 分流规则（每行一条，# 开头为注释）
# 取消以下两行注释即可默认直连，仅代理指定域名后缀
# default direct
# proxy googleapis.com
#   IP 或 CIDR（如 203.0.113.10、10.0.0.0/8）
#     → 写入 route_exclude_address，流量在路由层直接绕过 TUN
#   域名后缀（如 corp.example、*.example.com，通配符 * 会自动去掉）
#     → 写入 route 规则，TUN 嗅探 SNI/Host 后直连，不经代理
# 私网/保留地址段已内置在 deploy/systemd/tun.json 中，无需重复填写。
# 修改后重新运行安装脚本或迁移脚本即可生效。
#
# 可选示例：将 .cn 域名后缀设为直连（默认不启用，避免隐式改变代理策略）
# *.cn
EOF
}

ensure_tun_exclude_file() {
	local src="${1:-}"
	validate_config_dir
	install -d -o root -g root -m 0755 "$TUN_CONFIG_DIR"
	if [[ -n "$src" ]]; then
		[[ -f "$src" && ! -L "$src" ]] || fail "排除规则必须是普通文件（非符号链接）：$src"
		if [[ "$(readlink -f "$src")" != "$(readlink -f "$TUN_EXCLUDE_FILE" 2>/dev/null || true)" ]]; then
			local tmp
			tmp="$(mktemp "$TUN_CONFIG_DIR/.tun-exclude.XXXXXX")"
			install -o root -g root -m 0644 "$src" "$tmp"
			mv -f "$tmp" "$TUN_EXCLUDE_FILE"
		fi
	elif [[ ! -f "$TUN_EXCLUDE_FILE" ]]; then
		local tmp
		tmp="$(mktemp "$TUN_CONFIG_DIR/.tun-exclude.XXXXXX")"
		default_tun_exclude_content >"$tmp"
		chmod 0644 "$tmp"
		mv -f "$tmp" "$TUN_EXCLUDE_FILE"
	fi
	validate_root_file "$TUN_EXCLUDE_FILE"
}

# 校验并原子替换 TUN 配置；若 TUN 服务处于 active，重启使其加载新豁免列表。
install_tun_config_file() {
	local tmp_cfg="$1"
	local label="${2:-更新 TUN 配置}"
	validate_config_dir
	check_tun_address_conflict "$tmp_cfg"
	if id -u "$TUN_USER" >/dev/null 2>&1; then
		chown root:"$TUN_USER" "$tmp_cfg"
		chmod 0640 "$tmp_cfg"
	fi
	if [[ -x "$TUN_BIN" ]] && command -v runuser >/dev/null 2>&1 && id -u "$TUN_USER" >/dev/null 2>&1; then
		run_as_unprivileged_binary_check "$TUN_USER" "$TUN_BIN" check -c "$tmp_cfg" || fail "sing-box check 失败：$tmp_cfg"
	fi
	local backup=""
	if [[ -f "$TUN_CONFIG" && ! -L "$TUN_CONFIG" ]]; then
		backup="$(mktemp "$TUN_CONFIG_DIR/.tun.json.old.XXXXXX")"
		cp -a "$TUN_CONFIG" "$backup"
	fi
	install -o root -g "$TUN_USER" -m 0640 "$tmp_cfg" "$TUN_CONFIG.tmp.$$"
	mv -f "$TUN_CONFIG.tmp.$$" "$TUN_CONFIG"
	rm -f "$tmp_cfg"
	local was_active=0
	if [[ "$SYSTEMCTL" != "true" ]] && "$SYSTEMCTL" is-active --quiet "$TUN_UNIT_NAME" 2>/dev/null; then
		was_active=1
	fi
	if ((was_active)); then
		if ! "$SYSTEMCTL" restart "$TUN_UNIT_NAME"; then
			if [[ -n "$backup" ]]; then
				mv -f "$backup" "$TUN_CONFIG"
				"$SYSTEMCTL" restart "$TUN_UNIT_NAME" >/dev/null 2>&1 || true
			else
				rm -f "$TUN_CONFIG"
			fi
			fail "$label 后重启 $TUN_UNIT_NAME 失败，已恢复旧配置"
		fi
		echo "$label：$TUN_CONFIG（TUN 已重启加载新豁免 UID）"
	else
		[[ -n "$backup" ]] && rm -f "$backup"
		echo "$label：$TUN_CONFIG"
	fi
}

# 按当前发现的部署（可选排除某部署）重生成已有 TUN 配置；未安装 TUN 时直接返回。
regenerate_tun_config_if_installed() {
	local exclude_name="${1:-}"
	tun_config_exists || return 0
	validate_config_dir
	validate_root_file "$TUN_EXCLUDE_FILE"
	local port="$DEFAULT_TUN_PORT"
	if [[ -f "$TUN_CONFIG" ]]; then
		port="$(tun_config_port "$TUN_CONFIG")" || fail "读取现有 TUN 配置端口失败：$TUN_CONFIG"
	fi
	local uids
	uids="$(collect_exclude_uids 1 "$exclude_name")" || exit 1
	local tmp
	tmp="$(mktemp "$TUN_CONFIG_DIR/.tun.json.XXXXXX")"
	render_tun_config "$TUN_TEMPLATE" "$TUN_EXCLUDE_FILE" "$tmp" "$port" "$uids"
	install_tun_config_file "$tmp" "已同步 TUN 豁免 UID"
}

check_no_file_caps() {
	local bin="$1" out
	if ! command -v getcap >/dev/null 2>&1; then
		warn "缺少 getcap，跳过文件 capability 检查：$bin"
		return 0
	fi
	if ! out="$(getcap "$bin" 2>&1)"; then
		fail "getcap 执行失败（$bin）：$out"
	fi
	[[ -z "$out" ]] || fail "$bin 不允许带文件 capability：$out"
}

# 检测指定 UID/路径相关的残留旧进程（迁移停服后确认所有写入者退出）。
# 参数：<label> <old_db_path_regex> <singbox_dir_regex> <old_bin_regex>
wait_writers_stopped() {
	local label="$1"
	local db_re="$2"
	local sb_re="$3"
	local bin_re="$4"
	local i remain
	for i in $(seq 1 80); do
		remain="$(python3 - "$db_re" "$sb_re" "$bin_re" <<'PY'
import os, re, sys
db_re, sb_re, bin_re = [re.compile(x) for x in sys.argv[1:4]]
hits = []
my = str(os.getpid())
for entry in os.listdir("/proc"):
    if not entry.isdigit() or entry == my:
        continue
    pid = entry
    try:
        raw = open(f"/proc/{pid}/cmdline", "rb").read()
    except OSError:
        continue
    cmd = b" ".join(raw.split(b"\0")).decode("utf-8", "replace")
    matched = bool(cmd) and any(r.search(cmd) for r in (db_re, sb_re, bin_re))
    if not matched:
        try:
            fds = os.listdir(f"/proc/{pid}/fd")
        except OSError:
            fds = []
        for fd in fds:
            try:
                link = os.readlink(f"/proc/{pid}/fd/{fd}")
            except OSError:
                continue
            if db_re.search(link):
                matched = True
                break
    if matched:
        hits.append(f"{pid}:{cmd[:160]}")
if hits:
    print("; ".join(hits))
PY
)"
		if [[ -z "$remain" ]]; then
			return 0
		fi
		sleep 0.25
	done
	warn "$label 仍有相关进程未退出：$remain"
	return 1
}
