#!/usr/bin/env bash
# 阶段二迁移：proxytool 用户级部署 -> systemd 系统服务（专用 UID proxytool，无 capability）
#
# 准备（不停止旧服务）：sudo scripts/migrate-systemd.sh --prepare [--known-hosts <file>]
# 正式迁移（要求 SSH 认证已通过）：sudo scripts/migrate-systemd.sh [--user <login>]
# 回滚（使用持久化状态恢复原始状态）：sudo scripts/migrate-systemd.sh --rollback
# 预览：scripts/migrate-systemd.sh --dry-run ...
set -euo pipefail

MODE=""
DRY_RUN=0
LOGIN_USER=""
HOME_DIR=""
LOGIN_UID=""
LOGIN_GID=""
PROXYTOOL_SRC=""
SING_BOX_SRC=""
OLD_CONFIG_ARG=""
OLD_DATA_ARG=""
KNOWN_HOSTS_ARG=""
# 默认复用登录用户已有 SSH 私钥（与原用户级部署相同的 clone 方式）；
# 仅当有仓库管理权限、需要只读 Deploy key 时才用 --deploy-keys 切换到每仓库独立密钥。
USE_LOGIN_KEY=1
LOGIN_KEY_PATH=""

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(dirname "$SCRIPT_DIR")"
UNIT_SERVER_SRC="$REPO_ROOT/systemd/proxytool-server.service"
UNIT_PROXY_SRC="$REPO_ROOT/systemd/proxytool.service"

NEW_BASE="/var/lib/proxytool"
NEW_CONFIG="$NEW_BASE/config"
NEW_DATA="$NEW_BASE/data"
NEW_SSH="$NEW_BASE/.ssh"
MANAGED_MARKER="/etc/proxytool/managed"
TUN_UNIT="proxytool-tun.service"
UNIT_DIR="/etc/systemd/system"
BIN_DIR="/usr/local/libexec/proxytool"
PROXYTOOL_BIN="$BIN_DIR/proxytool"
SINGBOX_BIN="$BIN_DIR/sing-box"
SERVICE_USER="proxytool"
CLIENT_GROUP="proxytool-client"

STATE_DIR="/var/lib/proxytool-migration"
STATE_FILE="$STATE_DIR/state.json"
LOCK_FILE="$STATE_DIR/lock"

WORKDIR=""
OLD_CONFIG_DIR=""
OLD_DATA_DIR=""
OLD_UNITS_EXISTED=0
OLD_SERVER_ENABLED=""
OLD_SERVER_ACTIVE=""
OLD_PROXY_ENABLED=""
OLD_PROXY_ACTIVE=""
OLD_SERVER_PID=""
ROLLBACK_ARMED=0
BACKUP_DIR=""

usage() {
	cat <<'USAGE'
用法：
  sudo scripts/migrate-systemd.sh --prepare [--known-hosts <file>]
      创建专用用户/组、独立 SSH deploy key、可信 known_hosts，并验证全部 git+ssh 订阅认证。
      不停止旧服务；认证未通过时退出非零，旧服务保持运行。
  sudo scripts/migrate-systemd.sh [--user <login>]
      停止旧用户服务 -> 离线一致性备份/迁移 -> 启动系统服务 -> 验证跨 UID RPC 权限。
      必须已通过 --prepare 且所有订阅认证通过；拒绝重复迁移。
  sudo scripts/migrate-systemd.sh --rollback
      按 /var/lib/proxytool-migration/state.json 恢复迁移前 enabled/active 状态；
      先停止/禁用 TUN，验证失败返回非零。
  sudo scripts/migrate-systemd.sh --repair-ssh
      已迁移部署修复：从备份/旧目录恢复 git+ssh 订阅，准备并检查只读 deploy key 后重启服务。
  scripts/migrate-systemd.sh --dry-run [--prepare|--user <login>]
      只显示计划，不修改系统。

选项：
  --user <name>         原登录用户（默认 SUDO_USER；正式迁移默认取 state.json 记录）
  --config-dir <dir>    旧配置目录（默认 <home>/.config/proxytool）
  --data-dir <dir>      旧数据目录（默认 <home>/.local/share/proxytool）
  --known-hosts <file>  额外可信 known_hosts 文件（用于补齐旧 known_hosts 缺失的主机公钥）
  --use-login-key       默认行为：复用登录用户已有 SSH 私钥（复制到 /var/lib/proxytool/.ssh/clone_key，0600），
                        与原用户级部署使用同一把密钥 clone；该副本保留原 GitHub 账号权限
  --login-key <path>    指定要复用的登录用户私钥路径（默认 <home>/.ssh/id_ed25519）
  --deploy-keys         不复制个人私钥：为每个唯一仓库生成独立只读 Deploy key（需有仓库管理权限才能添加）
  --proxytool <path>    指定 proxytool 二进制源
  --sing-box <path>     指定 sing-box 二进制源
  -h, --help            显示帮助
USAGE
}

fail() {
	echo "错误：$*" >&2
	exit 1
}

resolve_login_user() {
	local u="$LOGIN_USER"
	if [[ -z "$u" ]]; then
		u="${SUDO_USER:-}"
	fi
	if [[ -z "$u" || "$u" == "root" ]]; then
		fail "请用普通用户经 sudo 运行，或用 --user <name> 指定登录用户"
	fi
	local entry
	entry="$(getent passwd "$u" || true)"
	[[ -n "$entry" ]] || fail "用户不存在：$u"
	LOGIN_USER="$u"
	HOME_DIR="$(printf '%s\n' "$entry" | cut -d: -f6)"
	LOGIN_UID="$(id -u "$u")"
	LOGIN_GID="$(id -g "$u")"
	[[ -n "$HOME_DIR" && -d "$HOME_DIR" ]] || fail "用户 home 不存在：$HOME_DIR"
}

run_as_login() {
	if [[ $(id -u) -eq 0 ]]; then
		runuser -u "$LOGIN_USER" -- env \
			HOME="$HOME_DIR" \
			XDG_RUNTIME_DIR="/run/user/$LOGIN_UID" \
			DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$LOGIN_UID/bus" \
			"$@"
	else
		env HOME="$HOME_DIR" \
			XDG_RUNTIME_DIR="/run/user/$LOGIN_UID" \
			DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$LOGIN_UID/bus" \
			"$@"
	fi
}

user_systemctl() {
	run_as_login systemctl --user "$@"
}

user_show_prop() {
	local unit="$1" prop="$2" out
	if ! out="$(user_systemctl show "$unit" -p "$prop" --value 2>&1)"; then
		echo "查询用户单元 $unit 的 $prop 失败：$out" >&2
		return 1
	fi
	printf '%s\n' "$out"
}

state_get() {
	local key="$1" out
	if out="$(python3 - "$STATE_FILE" "$key" <<'PY'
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
else:
    print(val)
PY
)"; then
		printf '%s\n' "$out"
	else
		fail "读取迁移状态失败：$STATE_FILE 损坏或不可读"
	fi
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
else:
    data[key] = value
tmp = f"{path}.tmp.{os.getpid()}"
with open(tmp, "w", encoding="utf-8") as fh:
    json.dump(data, fh, ensure_ascii=False, indent=2)
    fh.write("\n")
os.replace(tmp, path)
PY
}

acquire_lock() {
	install -d -o root -g root -m 0700 "$STATE_DIR"
	exec 9>"$LOCK_FILE"
	flock -n 9 || fail "已有迁移/回滚任务在运行（锁 $LOCK_FILE）"
}

resolve_source_binaries() {
	if [[ -z "$PROXYTOOL_SRC" ]]; then
		for p in "$HOME_DIR/.cargo/bin/proxytool" "$REPO_ROOT/target/release/proxytool"; do
			if [[ -x "$p" ]]; then
				PROXYTOOL_SRC="$p"
				break
			fi
		done
	fi
	[[ -n "$PROXYTOOL_SRC" ]] || fail "未找到 proxytool 二进制，请用 --proxytool 指定"
	[[ -f "$PROXYTOOL_SRC" && ! -L "$PROXYTOOL_SRC" ]] || fail "proxytool 必须是普通文件（非符号链接）：$PROXYTOOL_SRC"

	if [[ -z "$SING_BOX_SRC" ]]; then
		for p in "$HOME_DIR/.local/bin/sing-box" "$BIN_DIR/sing-box"; do
			if [[ -x "$p" ]]; then
				SING_BOX_SRC="$p"
				break
			fi
		done
	fi
	[[ -n "$SING_BOX_SRC" ]] || SING_BOX_SRC="$(command -v sing-box || true)"
	[[ -n "$SING_BOX_SRC" ]] || fail "未找到 sing-box，请用 --sing-box 指定"
	[[ -f "$SING_BOX_SRC" && ! -L "$SING_BOX_SRC" ]] || fail "sing-box 必须是普通文件（非符号链接）：$SING_BOX_SRC"
}

resolve_old_dirs() {
	OLD_CONFIG_DIR="${OLD_CONFIG_ARG:-$HOME_DIR/.config/proxytool}"
	OLD_DATA_DIR="${OLD_DATA_ARG:-$HOME_DIR/.local/share/proxytool}"
	run_as_login test -f "$OLD_CONFIG_DIR/config.toml" || fail "找不到旧配置 $OLD_CONFIG_DIR/config.toml（可用 --config-dir 指定）"
	run_as_login test -f "$OLD_CONFIG_DIR/subs.json" || fail "找不到旧订阅清单 $OLD_CONFIG_DIR/subs.json（可用 --config-dir 指定）"
	run_as_login test -f "$OLD_DATA_DIR/state.db" || fail "找不到旧数据库 $OLD_DATA_DIR/state.db（可用 --data-dir 指定）"
	run_as_login test ! -L "$OLD_CONFIG_DIR/config.toml" || fail "旧 config.toml 不应是符号链接"
	run_as_login test ! -L "$OLD_CONFIG_DIR/subs.json" || fail "旧 subs.json 不应是符号链接"
	run_as_login test ! -L "$OLD_DATA_DIR/state.db" || fail "旧 state.db 不应是符号链接"
}

ensure_service_account() {
	getent group "$SERVICE_USER" >/dev/null || groupadd --system "$SERVICE_USER"
	getent group "$CLIENT_GROUP" >/dev/null || groupadd --system "$CLIENT_GROUP"
	if ! id -u "$SERVICE_USER" >/dev/null 2>&1; then
		useradd --system --gid "$SERVICE_USER" --home-dir "$NEW_BASE" --no-create-home --shell /usr/sbin/nologin "$SERVICE_USER"
	fi
	local entry uid gid home shell service_gid
	entry="$(getent passwd "$SERVICE_USER" || true)"
	[[ -n "$entry" ]] || fail "无法读取专用用户 $SERVICE_USER 的 passwd 记录"
	uid="$(printf '%s\n' "$entry" | cut -d: -f3)"
	gid="$(printf '%s\n' "$entry" | cut -d: -f4)"
	home="$(printf '%s\n' "$entry" | cut -d: -f6)"
	shell="$(printf '%s\n' "$entry" | cut -d: -f7)"
	service_gid="$(getent group "$SERVICE_USER" | cut -d: -f3)"
	[[ "$uid" != "0" ]] || fail "$SERVICE_USER 不允许使用 uid=0"
	[[ "$home" == "$NEW_BASE" ]] || fail "已存在 $SERVICE_USER home=$home，期望 $NEW_BASE"
	[[ "$gid" == "$service_gid" ]] || fail "已存在 $SERVICE_USER 主组 gid=$gid，期望 $SERVICE_USER($service_gid)"
	case "$shell" in
	/usr/sbin/nologin | /bin/false | /usr/sbin/false) ;;
	*) fail "已存在 $SERVICE_USER 登录 shell=$shell，期望 nologin/false" ;;
	esac
	usermod -aG "$CLIENT_GROUP" "$LOGIN_USER" || fail "将 $LOGIN_USER 加入 $CLIENT_GROUP 失败"
	install -d -o "$SERVICE_USER" -g "$SERVICE_USER" -m 0700 "$NEW_BASE" "$NEW_CONFIG" "$NEW_DATA" "$NEW_SSH"
}

as_proxytool() {
	# 切到专用用户可访问的 home，避免继承调用方 cwd（如 /home/was/...）导致 EACCES
	runuser -u "$SERVICE_USER" -- env HOME="$NEW_BASE" sh -eu -c 'cd "$1"; shift; exec "$@"' sh "$NEW_BASE" "$@"
}

# 以 proxytool 身份原子写入自有目录中的文件（root 不进入目标目录写文件）
as_proxytool_write() {
	local path="$1" mode="$2"
	runuser -u "$SERVICE_USER" -- sh -eu -c '
		cd "$3"
		umask 077
		dst="$1"; mode="$2"
		tmp="$dst.tmp.$$"
		cat >"$tmp"
		chmod "$mode" "$tmp"
		mv -f "$tmp" "$dst"
	' sh "$path" "$mode" "$NEW_BASE"
}

# 公开仓库匿名 HTTPS clone 预检（不读取用户凭据、不走代理环境）
git_public_ls_remote() {
	local repo="$1"
	as_proxytool env \
		-u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u http_proxy -u https_proxy -u all_proxy \
		GIT_TERMINAL_PROMPT=0 GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null GIT_ASKPASS= SSH_ASKPASS= \
		timeout 25 git -c credential.helper= -C "$NEW_BASE" ls-remote "$repo" HEAD >/dev/null 2>&1
}

# 生成每个订阅候选：优先尝试把 git+ssh 转成公开 git+https（只读 clone，无需 deploy key）
plan_subs_candidates() {
	local subs_json="$1" out_tsv="$2"
	python3 - "$subs_json" >"$out_tsv" <<'PY'
import hashlib, json, re, sys, urllib.parse
subs = json.load(open(sys.argv[1], encoding="utf-8"))
if not isinstance(subs, list) or not subs:
    raise SystemExit("订阅清单为空或格式非法")
for i, item in enumerate(subs):
    name = str(item.get("name") or (i + 1))
    url = str(item.get("url", ""))
    cand_url = ""
    ssh_repo = ""
    lookup = ""
    key_name = ""
    if url.startswith("git+"):
        spec = url[4:]
        frag = ""
        if "#" in spec:
            repo, frag = spec.split("#", 1)
        else:
            repo = spec
        u = urllib.parse.urlparse(repo)
        if u.scheme == "ssh" and u.hostname:
            host, port = u.hostname, u.port
            netloc = f"[{host}]" if ":" in host else host
            if port and port != 22:
                netloc = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
            https_repo = f"https://{netloc}{u.path}"
            cand_url = "git+" + https_repo + (("#" + frag) if "#" in spec else "")
            ssh_repo = repo
            lookup = f"[{host}]:{port}" if port and port != 22 else host
            safe = re.sub(r"[^A-Za-z0-9._-]+", "_", f"{host}{u.path}")[:40].strip("_")
            digest = hashlib.sha1(repo.encode("utf-8")).hexdigest()[:8]
            key_name = f"deploy_key_{safe}_{digest}" if safe else f"deploy_key_{digest}"
        elif u.scheme in ("http", "https", "git"):
            cand_url = url
    print("\t".join([str(i), name, url, cand_url, ssh_repo, lookup, key_name]))
PY
}

apply_subs_choices() {
	local orig_subs="$1" choices_tsv="$2" resolved_json="$3"
	python3 - "$orig_subs" "$choices_tsv" "$resolved_json" <<'PY'
import json, sys
orig, choices_file, out = sys.argv[1], sys.argv[2], sys.argv[3]
subs = json.load(open(orig, encoding="utf-8"))
choices = {}
for line in open(choices_file, encoding="utf-8"):
    parts = line.rstrip("\n").split("\t")
    if len(parts) >= 2:
        choices[int(parts[0])] = parts[1]
if len(choices) != len(subs):
    raise SystemExit(f"存在未解析的订阅：{len(subs) - len(choices)} 个")
for i, item in enumerate(subs):
    item["url"] = choices[i]
with open(out, "w", encoding="utf-8") as fh:
    json.dump(subs, fh, ensure_ascii=False, indent=2)
    fh.write("\n")
PY
}

# 解析最终订阅（已解析 HTTPS/SSH/raw）为预检行：mode<TAB>name<TAB>repo<TAB>lookup<TAB>key
parse_resolved_repos() {
	local subs_json="$1" out_tsv="$2"
	python3 - "$subs_json" >"$out_tsv" <<'PY'
import hashlib, json, re, sys, urllib.parse
subs = json.load(open(sys.argv[1], encoding="utf-8"))
for i, item in enumerate(subs):
    name = str(item.get("name") or (i + 1))
    url = str(item.get("url", ""))
    if url.startswith("git+"):
        spec = url[4:]
        repo = spec.split("#", 1)[0]
        u = urllib.parse.urlparse(repo)
        if u.scheme == "ssh" and u.hostname:
            host, port = u.hostname, u.port
            lookup = f"[{host}]:{port}" if port and port != 22 else host
            safe = re.sub(r"[^A-Za-z0-9._-]+", "_", f"{host}{u.path}")[:40].strip("_")
            digest = hashlib.sha1(repo.encode("utf-8")).hexdigest()[:8]
            key_name = f"deploy_key_{safe}_{digest}" if safe else f"deploy_key_{digest}"
            print("\t".join(["ssh", name, repo, lookup, key_name]))
        elif u.scheme in ("http", "https", "git"):
            print("\t".join(["https", name, repo, "", ""]))
        else:
            raise SystemExit(f"订阅 {name} 的 git URL 非法：{repo}")
    else:
        print("\t".join(["raw", name, url, "", ""]))
PY
}

# 从旧用户已有 known_hosts（以及可选 --known-hosts）提取对应主机公钥；不自动信任 ssh-keyscan
build_trusted_known_hosts() {
	local repos_tsv="$1" out_file="$2"
	: >"$out_file"
	local missing=()
	local lookups
	lookups="$(cut -f4 "$repos_tsv" | sort -u)"
	while IFS= read -r host; do
		[[ -n "$host" ]] || continue
		local matched=0
		if [[ -f "$HOME_DIR/.ssh/known_hosts" ]]; then
			if run_as_login ssh-keygen -F "$host" -f "$HOME_DIR/.ssh/known_hosts" >"$WORKDIR/kh.raw" 2>/dev/null; then
				grep -v '^#' "$WORKDIR/kh.raw" >"$WORKDIR/kh.one" || true
				if [[ -s "$WORKDIR/kh.one" ]]; then
					cat "$WORKDIR/kh.one" >>"$out_file"
					matched=1
				fi
			fi
		fi
		if [[ -n "$KNOWN_HOSTS_ARG" ]]; then
			if ssh-keygen -F "$host" -f "$KNOWN_HOSTS_ARG" >"$WORKDIR/kh.raw" 2>/dev/null; then
				grep -v '^#' "$WORKDIR/kh.raw" >"$WORKDIR/kh.one" || true
				if [[ -s "$WORKDIR/kh.one" ]]; then
					cat "$WORKDIR/kh.one" >>"$out_file"
					matched=1
				fi
			fi
		fi
		((matched)) || missing+=("$host")
	done <<<"$lookups"
	if ((${#missing[@]} > 0)); then
		echo "以下 SSH 订阅主机的可信 known_hosts 记录缺失：${missing[*]}" >&2
		echo "请先核对主机公钥指纹，把可信条目放入文件后用 --known-hosts <file> 重新运行 --prepare；脚本不会自动信任 ssh-keyscan 结果。" >&2
		return 1
	fi
	sort -u "$out_file" -o "$out_file"
	[[ -s "$out_file" ]]
}

# 按 SSH 订阅仓库生成独立 deploy key 与受控 ssh config（仅在仍有 git+ssh 订阅时需要）
prepare_ssh() {
	local repos_tsv="$1"
	local cfg="$NEW_SSH/config"
	local identity_file
	if ((USE_LOGIN_KEY)); then
		local src_key="${LOGIN_KEY_PATH:-$HOME_DIR/.ssh/id_ed25519}"
		run_as_login test -f "$src_key" || fail "登录用户 SSH 私钥不存在：$src_key"
		run_as_login test ! -L "$src_key" || fail "登录用户 SSH 私钥不能是符号链接：$src_key"
		# 以登录用户读取私钥，经管道由 proxytool 写入自有目录（root 不写目标目录）
		run_as_login cat "$src_key" | as_proxytool_write "$NEW_SSH/clone_key" 0600 ||
			fail "复制登录用户 SSH 私钥到 $NEW_SSH/clone_key 失败"
		identity_file="$NEW_SSH/clone_key"
	else
		local key_name key key_names
		key_names="$(cut -f5 "$repos_tsv" | sort -u)"
		while IFS= read -r key_name; do
			[[ -n "$key_name" ]] || continue
			key="$NEW_SSH/$key_name"
			if [[ ! -f "$key" ]]; then
				as_proxytool ssh-keygen -q -t ed25519 -N "" -C "$key_name" -f "$key"
			fi
			as_proxytool chmod 0600 "$key"
			as_proxytool chmod 0644 "$key.pub"
		done <<<"$key_names"
	fi

	if [[ -f "$cfg" && ! -L "$cfg" ]] && ! grep -q '^# proxytool-managed-config$' "$cfg"; then
		echo "保留已有自定义 SSH config：$cfg（不自动覆盖）"
		return 0
	fi
	{
		printf '%s\n' '# proxytool-managed-config' 'Host *'
		if ((USE_LOGIN_KEY)); then
			printf '    IdentityFile %s\n' "$identity_file"
		else
			local key_name
			while IFS= read -r key_name; do
				[[ -n "$key_name" ]] || continue
				printf '    IdentityFile %s/%s\n' "$NEW_SSH" "$key_name"
			done <<<"$key_names"
		fi
		printf '%s\n' '    IdentitiesOnly yes' '    IdentityAgent none' '    BatchMode yes' '    StrictHostKeyChecking yes' '    ConnectTimeout 8'
	} | as_proxytool_write "$cfg" 0600
}

check_ssh_auth() {
	local repos_tsv="$1"
	local failed=0 _mode name repo _lookup _key
	while IFS=$'\t' read -r _mode name repo _lookup _key; do
		[[ -n "$repo" ]] || continue
		if as_proxytool env GIT_TERMINAL_PROMPT=0 GIT_SSH_COMMAND="ssh -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=8" \
			timeout 25 git -C "$NEW_BASE" ls-remote "$repo" HEAD >/dev/null 2>"$WORKDIR/auth.log"; then
			echo "[SSH 认证通过] $name"
		else
			echo "[SSH 认证失败] $name ($repo): $(tail -2 "$WORKDIR/auth.log" | tr '\n' ' ')" >&2
			failed=1
		fi
	done <"$repos_tsv"
	((failed == 0))
}

check_trusted_sources() {
	local repos_tsv="$1"
	if ! cut -f1 "$repos_tsv" | grep -q '^ssh$'; then
		return 0
	fi
	[[ -f "$NEW_SSH/config" && ! -L "$NEW_SSH/config" ]] || return 1
	[[ -s "$NEW_SSH/known_hosts" && ! -L "$NEW_SSH/known_hosts" ]] || return 1
	if ((USE_LOGIN_KEY)); then
		[[ -f "$NEW_SSH/clone_key" && ! -L "$NEW_SSH/clone_key" ]] || return 1
		return 0
	fi
	local _mode _name _repo _lookup key_name
	while IFS=$'\t' read -r _mode _name _repo _lookup key_name; do
		[[ -n "$key_name" ]] || continue
		[[ -f "$NEW_SSH/$key_name" && ! -L "$NEW_SSH/$key_name" ]] || return 1
	done <"$repos_tsv"
	return 0
}

# 对最终订阅清单执行全部预检（HTTPS 匿名 ls-remote / 剩余 SSH）
check_resolved_auth() {
	local subs_json="$1" repos_tsv="$2"
	parse_resolved_repos "$subs_json" "$repos_tsv"
	local failed=0 mode name repo _lookup _key
	while IFS=$'\t' read -r mode name repo _lookup _key; do
		[[ -n "$name" ]] || continue
		case "$mode" in
		https)
			if git_public_ls_remote "$repo"; then
				echo "[HTTPS clone 通过] $name ($repo)"
			else
				echo "[HTTPS clone 失败] $name ($repo)（公开仓库匿名只读 clone 不可用）" >&2
				failed=1
			fi
			;;
		ssh)
			if as_proxytool env GIT_TERMINAL_PROMPT=0 GIT_SSH_COMMAND="ssh -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=8" \
				timeout 25 git -C "$NEW_BASE" ls-remote "$repo" HEAD >/dev/null 2>"$WORKDIR/auth.log"; then
				echo "[SSH 认证通过] $name ($repo)"
			else
				echo "[SSH 认证失败] $name ($repo): $(tail -2 "$WORKDIR/auth.log" | tr '\n' ' ')" >&2
				failed=1
			fi
			;;
		raw)
			echo "[跳过预检] $name：非 git 订阅 URL（$repo）" >&2
			;;
		esac
	done <"$repos_tsv"
	((failed == 0))
}

do_prepare() {
	[[ $(id -u) -eq 0 ]] || fail "请用 sudo 运行：sudo $0 --prepare"
	resolve_login_user
	acquire_lock
	local st_status
	st_status="$(state_get status)"
	case "$st_status" in
	migrated | verified | migrating | rollback_failed)
		fail "当前迁移状态为 $st_status，不能重新执行 --prepare"
		;;
	esac
	if [[ -e "$MANAGED_MARKER" ]] || [[ -f "$UNIT_DIR/proxytool-server.service" ]]; then
		fail "检测到系统托管标记/单元，可能已迁移；请先回滚或人工确认"
	fi
	resolve_old_dirs
	ensure_service_account

	run_as_login cat "$OLD_CONFIG_DIR/subs.json" >"$WORKDIR/subs.json"
	local old_subs_sha
	old_subs_sha="$(sha256sum "$WORKDIR/subs.json" | cut -d' ' -f1)"
	plan_subs_candidates "$WORKDIR/subs.json" "$WORKDIR/candidates.tsv"
	: >"$WORKDIR/choices.tsv"
	: >"$WORKDIR/ssh-repos.tsv"
	# 注意：HTTP(S) 在本机常态被拦截（git ls-remote 可能侥幸通过，但实际 fetch 会挂起），
	# 因此迁移保持原有 git+ssh 订阅协议，不做 HTTP 自动转换；每个独立仓库使用只读 deploy key。
	local idx name orig_url cand_url ssh_repo lookup key_name chosen
	while IFS=$'\t' read -r idx name orig_url cand_url ssh_repo lookup key_name; do
		[[ -n "$name" ]] || continue
		chosen="$orig_url"
		if [[ -z "$ssh_repo" && -z "$cand_url" ]]; then
			echo "[警告] $name 不是 git+ 订阅，跳过 clone 预检" >&2
		fi
		printf '%s\t%s\n' "$idx" "$chosen" >>"$WORKDIR/choices.tsv"
		if [[ -n "$ssh_repo" ]]; then
			printf 'ssh\t%s\t%s\t%s\t%s\n' "$name" "$ssh_repo" "$lookup" "$key_name" >>"$WORKDIR/ssh-repos.tsv"
		fi
	done <"$WORKDIR/candidates.tsv"
	apply_subs_choices "$WORKDIR/subs.json" "$WORKDIR/choices.tsv" "$WORKDIR/resolved-subs.json"

	# 仅当仍有 SSH 订阅时准备 deploy key / known_hosts / SSH 预检
	if [[ -s "$WORKDIR/ssh-repos.tsv" ]]; then
		prepare_ssh "$WORKDIR/ssh-repos.tsv"
		if ! build_trusted_known_hosts "$WORKDIR/ssh-repos.tsv" "$WORKDIR/known_hosts"; then
			state_set status str "awaiting_host_keys"
			state_set login_user str "$LOGIN_USER"
			state_set old_config_dir str "$OLD_CONFIG_DIR"
			state_set old_data_dir str "$OLD_DATA_DIR"
			fail "可信 known_hosts 不完整，未切换服务；补齐后重新运行 --prepare"
		fi
		as_proxytool_write "$NEW_SSH/known_hosts" 0644 <"$WORKDIR/known_hosts"
	fi

	# 保存准备结果（root 状态目录，0600），正式迁移使用；不改动旧服务/旧订阅
	install -o root -g root -m 0600 "$WORKDIR/resolved-subs.json" "$STATE_DIR/prepared-subs.json"
	state_set status str "awaiting_auth"
	state_set login_user str "$LOGIN_USER"
	state_set old_config_dir str "$OLD_CONFIG_DIR"
	state_set old_data_dir str "$OLD_DATA_DIR"
	state_set old_subs_sha256 str "$old_subs_sha"
	state_set prepared_subs_path str "$STATE_DIR/prepared-subs.json"
	state_set use_login_key bool "$([[ $USE_LOGIN_KEY -eq 1 ]] && echo true || echo false)"

	if ! check_resolved_auth "$WORKDIR/resolved-subs.json" "$WORKDIR/resolved-repos.tsv"; then
		state_set status str "awaiting_auth"
		if [[ -s "$WORKDIR/ssh-repos.tsv" ]]; then
			if ((USE_LOGIN_KEY)); then
				echo "已复用登录用户 SSH 私钥（$NEW_SSH/clone_key），但 SSH 认证仍失败；请确认该密钥可访问对应 GitHub 仓库" >&2
			else
				echo "" >&2
				echo "仍有订阅需要 SSH Deploy key；请将以下公钥分别作为只读 Deploy key 添加到对应仓库（不要勾选 write）：" >&2
				while IFS=$'\t' read -r _mode name ssh_repo _lookup key_name; do
					[[ -n "$key_name" ]] || continue
					echo "  [$name] $ssh_repo <- $NEW_SSH/$key_name.pub" >&2
					cat "$NEW_SSH/$key_name.pub" >&2
				done <"$WORKDIR/ssh-repos.tsv"
			fi
		fi
		fail "订阅认证/克隆预检未全部通过，旧服务保持运行；修复后重新运行 --prepare"
	fi
	if [[ -s "$WORKDIR/ssh-repos.tsv" ]]; then
		check_trusted_sources "$WORKDIR/resolved-repos.tsv" || fail "SSH 凭证/known_hosts 未就绪"
	fi
	state_set status str "prepared"
	echo "== 准备完成（旧服务未受影响；TUN 未启动） =="
	echo "已完成订阅解析（公开仓库自动转为匿名只读 git+https clone；私有/不可达 HTTPS 的订阅保留 git+ssh 并生成独立 deploy key）"
	while IFS=$'\t' read -r idx name orig_url cand_url ssh_repo lookup key_name; do
		[[ -n "$name" ]] || continue
		local selected
		selected="$(awk -F'\t' -v i="$idx" '$1==i {print $2}' "$WORKDIR/choices.tsv")"
		if [[ "$selected" != "$orig_url" ]]; then
			echo "  [$name] 迁移后 URL: $selected"
		fi
	done <"$WORKDIR/candidates.tsv"
	if [[ -s "$WORKDIR/ssh-repos.tsv" ]]; then
		if ((USE_LOGIN_KEY)); then
			echo "SSH 认证使用登录用户私钥副本：$NEW_SSH/clone_key（0600，仅 proxytool 可读）"
			echo "注意：该密钥保留原 GitHub 账号权限，并非只读 Deploy key；仅适用于本机个人环境"
		else
			echo "仍需人工添加 Deploy key 的 SSH 订阅："
			while IFS=$'\t' read -r _mode name ssh_repo _lookup key_name; do
				[[ -n "$key_name" ]] || continue
				echo "  [$name] $ssh_repo -> $NEW_SSH/$key_name.pub"
				cat "$NEW_SSH/$key_name.pub"
			done <"$WORKDIR/ssh-repos.tsv"
		fi
	else
		echo "全部订阅无需 SSH 认证"
	fi
	echo "下一步：sudo scripts/migrate-systemd.sh"
}

backup_sqlite_to_stdout() {
	local src="$1"
	run_as_login python3 - "$src" <<'PY'
import sqlite3, sys
src = sys.argv[1]
sc = sqlite3.connect(src)
mem = sqlite3.connect(":memory:")
with mem:
    sc.backup(mem)
sc.close()
res = mem.execute("PRAGMA integrity_check").fetchone()
if not res or res[0] != "ok":
    raise SystemExit(f"SQLite integrity_check 失败: {res}")
sys.stdout.buffer.write(mem.serialize())
mem.close()
PY
}

db_counts() {
	python3 - "$1" <<'PY'
import sqlite3, sys
conn = sqlite3.connect(sys.argv[1])
nodes = conn.execute("SELECT COUNT(*) FROM nodes").fetchone()[0]
subs = conn.execute("SELECT COUNT(*) FROM subs").fetchone()[0]
res = conn.execute("PRAGMA integrity_check").fetchone()
conn.close()
if not res or res[0] != "ok":
    raise SystemExit(f"integrity_check 失败: {res}")
print(f"{nodes} {subs}")
PY
}

subs_counts() {
	python3 - "$1" <<'PY'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
print(len(data))
PY
}

check_no_file_caps() {
	local bin="$1" out
	if ! out="$(getcap "$bin" 2>&1)"; then
		fail "getcap 执行失败（$bin）：$out"
	fi
	[[ -z "$out" ]] || fail "$bin 仍带文件 capability：$out"
}

stop_tun_for_rollback() {
	command -v ip >/dev/null 2>&1 || {
		echo "缺少 ip 命令，无法确认 proxytool0 已解除" >&2
		return 1
	}
	local load
	if ! load="$(systemctl show "$TUN_UNIT" -p LoadState --value 2>&1)"; then
		echo "查询 $TUN_UNIT 状态失败：$load" >&2
		return 1
	fi
	if [[ "$load" != "not-found" ]]; then
		local active file_state
		if ! active="$(systemctl show "$TUN_UNIT" -p ActiveState --value 2>&1)"; then
			echo "查询 $TUN_UNIT ActiveState 失败：$active" >&2
			return 1
		fi
		if [[ "$active" != "inactive" && "$active" != "failed" ]]; then
			systemctl stop "$TUN_UNIT" || return 1
		fi
		if ! active="$(systemctl show "$TUN_UNIT" -p ActiveState --value 2>&1)"; then
			echo "查询 $TUN_UNIT ActiveState 失败：$active" >&2
			return 1
		fi
		[[ "$active" == "inactive" || "$active" == "failed" ]] || {
			echo "$TUN_UNIT 未停止（$active）" >&2
			return 1
		}
		if [[ -f "$UNIT_DIR/$TUN_UNIT" ]]; then
			systemctl disable "$TUN_UNIT" >/dev/null 2>&1 || true
			if ! file_state="$(systemctl show "$TUN_UNIT" -p UnitFileState --value 2>&1)"; then
				echo "查询 $TUN_UNIT UnitFileState 失败：$file_state" >&2
				return 1
			fi
			[[ "$file_state" != "enabled" ]] || {
				echo "$TUN_UNIT 仍为 enabled" >&2
				return 1
			}
		fi
	fi
	local i
	for i in $(seq 1 20); do
		if ! ip link show proxytool0 >/dev/null 2>&1; then
			return 0
		fi
		sleep 0.25
	done
	echo "proxytool0 仍存在，TUN 未解除" >&2
	return 1
}

rollback_to_user_units() {
	local failures=0
	rb_fail() {
		echo "[回滚失败] $*" >&2
		failures=$((failures + 1))
	}

	local status
	status="$(state_get status)"
	local orig_status
	if [[ "$status" == "rollback_failed" ]]; then
		orig_status="$(state_get rollback_from_status)"
		[[ -n "$orig_status" ]] || orig_status="migrated"
	else
		orig_status="$status"
		state_set rollback_from_status str "$orig_status"
	fi

	# 屏障 1：TUN 必须先停止/禁用且 proxytool0 消失；失败立即中止，不切换业务服务
	if ! stop_tun_for_rollback; then
		echo "[回滚中止] TUN 未完全解除，未切换业务服务" >&2
		return 1
	fi

	# 屏障 2：停止系统单元并保证不能重新启动；失败立即中止，不清理数据/标记/旧服务
	local u load active file_state
	for u in proxytool.service proxytool-server.service; do
		if ! load="$(systemctl show "$u" -p LoadState --value 2>&1)"; then
			echo "[回滚中止] 查询系统单元 $u 失败：$load" >&2
			return 1
		fi
		if [[ "$load" != "not-found" || -f "$UNIT_DIR/$u" ]]; then
			if ! active="$(systemctl show "$u" -p ActiveState --value 2>&1)"; then
				echo "[回滚中止] 查询 $u ActiveState 失败：$active" >&2
				return 1
			fi
			if [[ "$active" != "inactive" && "$active" != "failed" ]]; then
				systemctl stop "$u" || {
					echo "[回滚中止] 停止系统 $u 失败" >&2
					return 1
				}
			fi
			if ! active="$(systemctl show "$u" -p ActiveState --value 2>&1)"; then
				echo "[回滚中止] 查询 $u ActiveState 失败：$active" >&2
				return 1
			fi
			if [[ "$active" != "inactive" && "$active" != "failed" ]]; then
				echo "[回滚中止] 系统 $u 仍在运行（$active）" >&2
				return 1
			fi
			if ! file_state="$(systemctl show "$u" -p UnitFileState --value 2>&1)"; then
				echo "[回滚中止] 查询 $u UnitFileState 失败：$file_state" >&2
				return 1
			fi
			if [[ "$file_state" == "enabled" ]]; then
				systemctl disable "$u" || {
					echo "[回滚中止] 禁用系统 $u 失败" >&2
					return 1
				}
				if ! file_state="$(systemctl show "$u" -p UnitFileState --value 2>&1)"; then
					echo "[回滚中止] 查询 $u UnitFileState 失败：$file_state" >&2
					return 1
				fi
				[[ "$file_state" != "enabled" ]] || {
					echo "[回滚中止] 系统 $u 仍为 enabled，可能被重新拉起" >&2
					return 1
				}
			fi
			if [[ -f "$UNIT_DIR/$u" ]]; then
				rm -f "$UNIT_DIR/$u" || {
					echo "[回滚中止] 删除 $UNIT_DIR/$u 失败" >&2
					return 1
				}
			fi
		fi
	done
	systemctl daemon-reload || {
		echo "[回滚中止] systemctl daemon-reload 失败" >&2
		return 1
	}
	# 确认没有 proxytool 专用 UID 的残留业务/探测子进程
	if id -u "$SERVICE_USER" >/dev/null 2>&1; then
		local i procs
		for i in $(seq 1 40); do
			procs="$(pgrep -u "$SERVICE_USER" 2>/dev/null || true)"
			[[ -z "$procs" ]] && break
			sleep 0.25
		done
		if [[ -n "${procs:-}" ]]; then
			echo "[回滚中止] $SERVICE_USER 仍有残留进程：$procs" >&2
			return 1
		fi
	fi

	# 非关键清理：在删除托管标记前清理未完成的迁移数据（旧 server 仍被标记阻止拉起）
	if [[ "$orig_status" == "migrating" ]] && id -u "$SERVICE_USER" >/dev/null 2>&1; then
		as_proxytool sh -eu -c '
			rm -f "$1/config.toml" "$1/subs.json" "$2/state.db" "$2"/.state.db.*
			rm -rf "$2/git-cache"
		' sh "$NEW_CONFIG" "$NEW_DATA" || rb_fail "清理未完成的迁移数据失败"
	fi

	# 屏障 3：删除托管标记；失败则不启动旧服务
	if [[ -e "$MANAGED_MARKER" ]]; then
		rm -f "$MANAGED_MARKER" || {
			echo "[回滚中止] 删除托管标记失败，未启动旧服务" >&2
			return 1
		}
	fi
	if [[ -e "$MANAGED_MARKER" ]]; then
		echo "[回滚中止] 托管标记仍存在，未启动旧服务" >&2
		return 1
	fi

	# 恢复旧用户级服务的 enabled/active 状态
	local old_server_file="$HOME_DIR/.config/systemd/user/proxytool-server.service"
	local old_proxy_file="$HOME_DIR/.config/systemd/user/proxytool.service"
	local old_server_enabled old_server_active old_proxy_enabled old_proxy_active
	old_server_enabled="$(state_get old_server_enabled)"
	old_server_active="$(state_get old_server_active)"
	old_proxy_enabled="$(state_get old_proxy_enabled)"
	old_proxy_active="$(state_get old_proxy_active)"
	for v in "$old_server_enabled" "$old_server_active" "$old_proxy_enabled" "$old_proxy_active"; do
		[[ "$v" == "true" || "$v" == "false" ]] || {
			rb_fail "state.json 缺少有效的旧服务状态记录"
			break
		}
	done

	if [[ -f "$old_server_file" ]]; then
		user_systemctl daemon-reload >/dev/null 2>&1 || rb_fail "用户 systemd daemon-reload 失败"

		if [[ "$old_server_enabled" == "true" ]]; then
			user_systemctl enable proxytool-server.service >/dev/null 2>&1 || rb_fail "启用旧 proxytool-server 失败"
		else
			user_systemctl disable proxytool-server.service >/dev/null 2>&1 || true
		fi
		if [[ -f "$old_proxy_file" ]]; then
			if [[ "$old_proxy_enabled" == "true" ]]; then
				user_systemctl enable proxytool.service >/dev/null 2>&1 || rb_fail "启用旧 proxytool.service 失败"
			else
				user_systemctl disable proxytool.service >/dev/null 2>&1 || true
			fi
		elif [[ "$old_proxy_enabled" == "true" ]]; then
			rb_fail "旧 proxytool.service 单元文件缺失，无法恢复 enabled 状态"
		fi

		# active 状态恢复与校验（严格查询）
		local cur_active
		if [[ "$old_server_active" == "true" ]]; then
			user_systemctl start proxytool-server.service >/dev/null 2>&1 || rb_fail "启动旧 proxytool-server 失败"
			local i
			for i in $(seq 1 40); do
				cur_active="$(user_show_prop proxytool-server.service ActiveState)" || {
					cur_active="query-failed"
					break
				}
				[[ "$cur_active" == "active" ]] && break
				sleep 0.5
			done
			[[ "$cur_active" == "active" ]] || rb_fail "旧 proxytool-server 未恢复 active（$cur_active）"
		else
			user_systemctl stop proxytool-server.service >/dev/null 2>&1 || true
			if ! cur_active="$(user_show_prop proxytool-server.service ActiveState)"; then
				rb_fail "查询旧 proxytool-server ActiveState 失败"
			elif [[ "$cur_active" == "active" || "$cur_active" == "activating" ]]; then
				rb_fail "旧 proxytool-server 应保持 inactive 但状态为 $cur_active"
			fi
		fi
		if [[ -f "$old_proxy_file" ]]; then
			if [[ "$old_proxy_active" == "true" ]]; then
				user_systemctl start --no-block proxytool.service >/dev/null 2>&1 || rb_fail "启动旧 proxytool.service 失败"
				local i
				for i in $(seq 1 60); do
					cur_active="$(user_show_prop proxytool.service ActiveState)" || {
						cur_active="query-failed"
						break
					}
					[[ "$cur_active" == "active" ]] && break
					sleep 0.5
				done
				[[ "$cur_active" == "active" ]] || rb_fail "旧 proxytool.service 未恢复 active（$cur_active）"
			else
				user_systemctl stop proxytool.service >/dev/null 2>&1 || true
				if ! cur_active="$(user_show_prop proxytool.service ActiveState)"; then
					rb_fail "查询旧 proxytool.service ActiveState 失败"
				elif [[ "$cur_active" == "active" || "$cur_active" == "activating" ]]; then
					rb_fail "旧 proxytool.service 应保持 inactive 但状态为 $cur_active"
				fi
			fi
		fi
	else
		if [[ "$old_server_enabled" == "true" || "$old_server_active" == "true" ]]; then
			rb_fail "旧用户单元文件缺失，无法恢复迁移前状态"
		fi
	fi

	# 严格校验 enabled 状态与迁移前一致（查询失败不算 false）
	local cur_file_state
	if [[ -f "$old_server_file" ]]; then
		if ! cur_file_state="$(user_show_prop proxytool-server.service UnitFileState)"; then
			rb_fail "查询旧 proxytool-server UnitFileState 失败"
		else
			if [[ "$old_server_enabled" == "true" ]]; then
				[[ "$cur_file_state" == "enabled" ]] || rb_fail "旧 proxytool-server enabled 状态未恢复（$cur_file_state）"
			else
				[[ "$cur_file_state" != "enabled" ]] || rb_fail "旧 proxytool-server 不应为 enabled"
			fi
		fi
	fi
	if [[ -f "$old_proxy_file" ]]; then
		if ! cur_file_state="$(user_show_prop proxytool.service UnitFileState)"; then
			rb_fail "查询旧 proxytool.service UnitFileState 失败"
		else
			if [[ "$old_proxy_enabled" == "true" ]]; then
				[[ "$cur_file_state" == "enabled" ]] || rb_fail "旧 proxytool.service enabled 状态未恢复（$cur_file_state）"
			else
				[[ "$cur_file_state" != "enabled" ]] || rb_fail "旧 proxytool.service 不应为 enabled"
			fi
		fi
	fi

	# 旧 server 原为 active 时验证旧 RPC 可用
	if [[ "$old_server_active" == "true" && -f "$old_server_file" ]]; then
		local old_cli="$HOME_DIR/.cargo/bin/proxytool"
		local old_data old_config
		old_data="$(state_get old_data_dir)"
		old_config="$(state_get old_config_dir)"
		if [[ -x "$old_cli" ]]; then
			local ok_rpc=0 i
			for i in $(seq 1 20); do
				if run_as_login env PROXYTOOL_DATA_DIR="$old_data" PROXYTOOL_CONFIG_DIR="$old_config" "$old_cli" status >/dev/null 2>&1; then
					ok_rpc=1
					break
				fi
				sleep 0.5
			done
			((ok_rpc)) || rb_fail "旧 RPC 未恢复可用"
		else
			rb_fail "旧 CLI 二进制缺失，无法验证 RPC：$old_cli"
		fi
	fi

	if ((failures > 0)); then
		state_set status str "rollback_failed"
		echo "回滚未通过（$failures 项失败），请按上面日志修复后重新执行 --rollback" >&2
		return 1
	fi
	if [[ "$orig_status" == "migrating" ]]; then
		state_set status str "prepared"
	else
		state_set status str "rolled_back"
	fi
	echo "回滚验证通过：TUN 已停止并禁用、系统服务已停止移除、托管标记已删除、旧服务状态已恢复" >&2
	return 0
}

do_migrate() {
	[[ $(id -u) -eq 0 ]] || fail "请用 sudo 运行：sudo $0"
	acquire_lock

	[[ -f "$STATE_FILE" ]] || fail "未找到迁移状态 $STATE_FILE；请先运行 sudo $0 --prepare 并完成 deploy key 授权"
	local st_status st_login st_config st_data
	st_status="$(state_get status)"
	st_login="$(state_get login_user)"
	st_config="$(state_get old_config_dir)"
	st_data="$(state_get old_data_dir)"
	[[ "$st_status" == "prepared" ]] || fail "迁移状态为 $st_status，必须先通过 --prepare 使状态为 prepared 才能正式迁移"
	if [[ -n "$LOGIN_USER" && "$LOGIN_USER" != "$st_login" ]]; then
		fail "--user=$LOGIN_USER 与 state.json 记录的 $st_login 不一致"
	fi
	LOGIN_USER="$st_login"
	[[ -n "$LOGIN_USER" ]] || fail "state.json 缺少 login_user"
	resolve_login_user
	resolve_source_binaries

	# 拒绝重复迁移/覆盖运行中的新数据
	if [[ -e "$MANAGED_MARKER" || -f "$UNIT_DIR/proxytool-server.service" || -f "$UNIT_DIR/proxytool.service" ]]; then
		fail "检测到系统托管标记或单元，迁移已执行或未清理；拒绝重复迁移（回滚请用 --rollback）"
	fi
	if systemctl is-active --quiet proxytool-server.service 2>/dev/null; then
		fail "系统 proxytool-server.service 正在运行，拒绝重复迁移"
	fi
	if [[ -f "$NEW_DATA/state.db" || -f "$NEW_CONFIG/config.toml" || -f "$NEW_CONFIG/subs.json" ]]; then
		fail "目标数据目录已存在业务数据（$NEW_DATA/state.db 或 $NEW_CONFIG/*），拒绝重复迁移；请先确认并人工清理或回滚"
	fi

	OLD_CONFIG_DIR="$st_config"
	OLD_DATA_DIR="$st_data"
	[[ -n "$OLD_CONFIG_DIR" && -n "$OLD_DATA_DIR" ]] || fail "state.json 缺少旧路径记录，请重新运行 --prepare"
	if [[ -n "$OLD_CONFIG_ARG" && "$OLD_CONFIG_ARG" != "$OLD_CONFIG_DIR" ]]; then
		fail "--config-dir 与 state.json 记录不一致"
	fi
	if [[ -n "$OLD_DATA_ARG" && "$OLD_DATA_ARG" != "$OLD_DATA_DIR" ]]; then
		fail "--data-dir 与 state.json 记录不一致"
	fi
	run_as_login test -f "$OLD_CONFIG_DIR/config.toml" || fail "旧 config.toml 不存在：$OLD_CONFIG_DIR"
	run_as_login test -f "$OLD_CONFIG_DIR/subs.json" || fail "旧 subs.json 不存在：$OLD_CONFIG_DIR"
	run_as_login test -f "$OLD_DATA_DIR/state.db" || fail "旧 state.db 不存在：$OLD_DATA_DIR"

	run_as_login cat "$OLD_CONFIG_DIR/subs.json" >"$WORKDIR/subs.json"
	local old_subs_sha expected_sha prepared_subs
	old_subs_sha="$(sha256sum "$WORKDIR/subs.json" | cut -d' ' -f1)"
	expected_sha="$(state_get old_subs_sha256)"
	[[ -n "$expected_sha" && "$old_subs_sha" == "$expected_sha" ]] || fail "subs.json 与 --prepare 时不一致，请重新运行 --prepare"
	prepared_subs="$(state_get prepared_subs_path)"
	[[ -n "$prepared_subs" && -f "$prepared_subs" && ! -L "$prepared_subs" ]] || fail "缺少 prepare 生成的订阅清单：$prepared_subs；请重新运行 --prepare"
	cp "$prepared_subs" "$WORKDIR/resolved-subs.json"
	USE_LOGIN_KEY=0
	[[ "$(state_get use_login_key)" == "true" ]] && USE_LOGIN_KEY=1
	if ! check_resolved_auth "$WORKDIR/resolved-subs.json" "$WORKDIR/resolved-repos.tsv"; then
		fail "订阅认证/克隆预检未全部通过；旧服务保持运行，未执行迁移"
	fi
	check_trusted_sources "$WORKDIR/resolved-repos.tsv" || fail "SSH 凭证/known_hosts 未就绪，请重新运行 --prepare"

	# 严格记录旧服务状态（systemctl show 明确字段；查询失败或过渡状态直接拒绝迁移）
	OLD_UNITS_EXISTED=0
	if [[ -f "$HOME_DIR/.config/systemd/user/proxytool-server.service" ]]; then
		OLD_UNITS_EXISTED=1
	fi
	local unit load active_state file_state pid
	for unit in proxytool-server.service proxytool.service; do
		if ! load="$(user_show_prop "$unit" LoadState)"; then
			fail "查询旧单元 $unit LoadState 失败，拒绝迁移"
		fi
		[[ "$load" == "loaded" ]] || fail "旧单元 $unit LoadState=$load（预期 loaded），拒绝迁移"
		if ! active_state="$(user_show_prop "$unit" ActiveState)"; then
			fail "查询旧单元 $unit ActiveState 失败，拒绝迁移"
		fi
		case "$active_state" in
		active | inactive) ;;
		*) fail "旧单元 $unit ActiveState=$active_state（过渡/异常状态），拒绝迁移" ;;
		esac
		if ! file_state="$(user_show_prop "$unit" UnitFileState)"; then
			fail "查询旧单元 $unit UnitFileState 失败，拒绝迁移"
		fi
		case "$file_state" in
		enabled | disabled) ;;
		*) fail "旧单元 $unit UnitFileState=$file_state（仅支持 enabled/disabled），拒绝迁移" ;;
		esac
		if ! pid="$(user_show_prop "$unit" MainPID)"; then
			fail "查询旧单元 $unit MainPID 失败，拒绝迁移"
		fi
		if [[ "$unit" == "proxytool-server.service" ]]; then
			OLD_SERVER_ENABLED="$file_state"
			OLD_SERVER_ACTIVE="$active_state"
			OLD_SERVER_PID="$pid"
			if [[ "$active_state" == "active" ]] && { ! [[ "$pid" =~ ^[0-9]+$ ]] || ((pid == 0)); }; then
				fail "旧 proxytool-server 处于 active 但 MainPID=$pid 非法，拒绝迁移"
			fi
		else
			OLD_PROXY_ENABLED="$file_state"
			OLD_PROXY_ACTIVE="$active_state"
		fi
	done
	OLD_SERVER_ENABLED="$([[ "$OLD_SERVER_ENABLED" == "enabled" ]] && echo true || echo false)"
	OLD_SERVER_ACTIVE="$([[ "$OLD_SERVER_ACTIVE" == "active" ]] && echo true || echo false)"
	OLD_PROXY_ENABLED="$([[ "$OLD_PROXY_ENABLED" == "enabled" ]] && echo true || echo false)"
	OLD_PROXY_ACTIVE="$([[ "$OLD_PROXY_ACTIVE" == "active" ]] && echo true || echo false)"
	state_set old_server_enabled bool "$OLD_SERVER_ENABLED"
	state_set old_server_active bool "$OLD_SERVER_ACTIVE"
	state_set old_proxy_enabled bool "$OLD_PROXY_ENABLED"
	state_set old_proxy_active bool "$OLD_PROXY_ACTIVE"
	state_set login_user str "$LOGIN_USER"
	state_set old_config_dir str "$OLD_CONFIG_DIR"
	state_set old_data_dir str "$OLD_DATA_DIR"
	state_set status str "migrating"

	# 提前建立托管标记，阻止 CLI 在迁移窗口重新拉起旧 server；随后才停止旧服务
	ROLLBACK_ARMED=1
	install -d -o root -g root -m 0755 /etc/proxytool
	printf '%s\n' "$SERVICE_USER" >"$MANAGED_MARKER"
	chmod 0644 "$MANAGED_MARKER"

	echo "== 停止旧用户级服务 =="
	if [[ "$OLD_PROXY_ACTIVE" == "true" ]]; then
		user_systemctl stop proxytool.service || fail "停止旧 proxytool.service 失败"
	fi
	if [[ "$OLD_SERVER_ACTIVE" == "true" ]]; then
		user_systemctl stop proxytool-server.service || fail "停止旧 proxytool-server.service 失败"
	fi
	if [[ "$OLD_SERVER_PID" =~ ^[0-9]+$ ]] && ((OLD_SERVER_PID > 0)); then
		local i
		for i in $(seq 1 40); do
			[[ ! -d "/proc/$OLD_SERVER_PID" ]] && break
			sleep 0.5
		done
		[[ ! -d "/proc/$OLD_SERVER_PID" ]] || fail "旧 proxytool-server 进程未退出（pid=$OLD_SERVER_PID）"
	fi
	# 确认没有其他 detached server 在运行（避免离线备份期间写库）
	local leftover
	leftover="$(pgrep -af '(^|/)proxytool serve' 2>/dev/null || true)"
	[[ -z "$leftover" ]] || fail "仍存在 proxytool serve 进程：$leftover"
	# 停服后确认 active/inactive 与禁用结果（严格查询，disable 失败不忽略）
	local unit active_state file_state
	for unit in proxytool.service proxytool-server.service; do
		if ! active_state="$(user_show_prop "$unit" ActiveState)"; then
			fail "查询旧单元 $unit 停止后 ActiveState 失败"
		fi
		case "$active_state" in
		inactive | failed) ;;
		*) fail "旧单元 $unit 停止后仍为 $active_state" ;;
		esac
		if ! file_state="$(user_show_prop "$unit" UnitFileState)"; then
			fail "查询旧单元 $unit UnitFileState 失败"
		fi
		if [[ "$file_state" == "enabled" ]]; then
			user_systemctl disable "$unit" >/dev/null 2>&1 || fail "禁用旧单元 $unit 失败"
			if ! file_state="$(user_show_prop "$unit" UnitFileState)"; then
				fail "查询旧单元 $unit UnitFileState 失败"
			fi
			[[ "$file_state" != "enabled" ]] || fail "旧单元 $unit 仍为 enabled（disable 未生效）"
		fi
	done
	# M17：停服后重新读取 subs.json，与 prepare/预检快照字节比较；发生变化中止迁移并回滚
	run_as_login cat "$OLD_CONFIG_DIR/subs.json" >"$WORKDIR/subs.after.json"
	local after_sha
	after_sha="$(sha256sum "$WORKDIR/subs.after.json" | cut -d' ' -f1)"
	if [[ "$after_sha" != "$old_subs_sha" ]]; then
		fail "subs.json 在迁移预检期间发生变化，请重新运行 --prepare 后重试"
	fi
	rm -f "$WORKDIR/subs.after.json"

	echo "== 读取旧数据（以登录用户身份）并生成一致性备份 =="
	run_as_login cat "$OLD_CONFIG_DIR/config.toml" >"$WORKDIR/config.toml"
	BACKUP_DIR="/var/backups/proxytool-$(date +%Y%m%d-%H%M%S)"
	install -d -o root -g root -m 0700 "$BACKUP_DIR"
	cp -a "$WORKDIR/config.toml" "$BACKUP_DIR/config.toml"
	cp -a "$WORKDIR/subs.json" "$BACKUP_DIR/subs.json"
	cp -a "$WORKDIR/resolved-subs.json" "$BACKUP_DIR/subs.resolved.json"
	backup_sqlite_to_stdout "$OLD_DATA_DIR/state.db" >"$WORKDIR/state.db"
	[[ -s "$WORKDIR/state.db" ]] || fail "SQLite 一致性备份为空"
	cp -a "$WORKDIR/state.db" "$BACKUP_DIR/state.db"
	chmod 0600 "$BACKUP_DIR/state.db"
	state_set backup_dir str "$BACKUP_DIR"
	old_db_counts="$(db_counts "$WORKDIR/state.db")"
	old_subs_count="$(subs_counts "$WORKDIR/subs.json")"
	[[ "$(subs_counts "$WORKDIR/resolved-subs.json")" == "$old_subs_count" ]] || fail "迁移后订阅清单条数不一致"

	echo "== 写入目标业务数据（以 proxytool 身份） =="
	as_proxytool_write "$NEW_CONFIG/config.toml" 0600 <"$WORKDIR/config.toml"
	as_proxytool_write "$NEW_CONFIG/subs.json" 0600 <"$WORKDIR/resolved-subs.json"
	as_proxytool sh -eu -c 'umask 077; cat > "$1"' sh "$NEW_DATA/.state.db.import" <"$WORKDIR/state.db"
	runuser -u "$SERVICE_USER" -- python3 - "$NEW_DATA/.state.db.import" "$NEW_DATA/state.db" <<'PY'
import os, sqlite3, sys
src, dst = sys.argv[1], sys.argv[2]
conn = sqlite3.connect(src)
res = conn.execute("PRAGMA integrity_check").fetchone()
if not res or res[0] != "ok":
    conn.close()
    raise SystemExit(f"目标 SQLite integrity_check 失败: {res}")
conn.close()
os.replace(src, dst)
PY
	as_proxytool chmod 0600 "$NEW_DATA/state.db"
	if run_as_login test -d "$OLD_DATA_DIR/git-cache"; then
		run_as_login tar -C "$OLD_DATA_DIR" -cf - git-cache | as_proxytool tar -C "$NEW_DATA" -xf -
	fi
	new_db_counts="$(as_proxytool python3 - "$NEW_DATA/state.db" <<'PY'
import sqlite3, sys
conn = sqlite3.connect(sys.argv[1])
nodes = conn.execute("SELECT COUNT(*) FROM nodes").fetchone()[0]
subs = conn.execute("SELECT COUNT(*) FROM subs").fetchone()[0]
res = conn.execute("PRAGMA integrity_check").fetchone()
conn.close()
if not res or res[0] != "ok":
    raise SystemExit(f"integrity_check 失败: {res}")
print(f"{nodes} {subs}")
PY
)"
	new_subs_count="$(as_proxytool python3 - "$NEW_CONFIG/subs.json" <<'PY'
import json, sys
print(len(json.load(open(sys.argv[1], encoding="utf-8"))))
PY
)"
	[[ "$new_db_counts" == "$old_db_counts" ]] || fail "节点/订阅记录数不一致：旧=$old_db_counts 新=$new_db_counts"
	[[ "$new_subs_count" == "$old_subs_count" ]] || fail "订阅清单条数不一致：旧=$old_subs_count 新=$new_subs_count"
	echo "数据校验通过：nodes/subs=$new_db_counts，subs.json=$new_subs_count 条"

	echo "== 安装 root 属主二进制 =="
	install -d -o root -g root -m 0755 "$BIN_DIR"
	if [[ "$(readlink -f "$PROXYTOOL_SRC")" != "$(readlink -f "$PROXYTOOL_BIN" 2>/dev/null || true)" ]]; then
		install -o root -g root -m 0755 "$PROXYTOOL_SRC" "$PROXYTOOL_BIN" || fail "安装 proxytool 失败"
	fi
	if [[ "$(readlink -f "$SING_BOX_SRC")" != "$(readlink -f "$SINGBOX_BIN" 2>/dev/null || true)" ]]; then
		install -o root -g root -m 0755 "$SING_BOX_SRC" "$SINGBOX_BIN" || fail "安装 sing-box 失败"
	fi
	setcap -r "$PROXYTOOL_BIN" 2>/dev/null || true
	setcap -r "$SINGBOX_BIN" 2>/dev/null || true
	check_no_file_caps "$PROXYTOOL_BIN"
	check_no_file_caps "$SINGBOX_BIN"
	as_proxytool "$PROXYTOOL_BIN" --version >/dev/null || fail "校验 proxytool 失败"
	as_proxytool "$SINGBOX_BIN" version | head -1

	echo "== 安装并启动系统服务 =="
	install -o root -g root -m 0644 "$UNIT_SERVER_SRC" "$UNIT_DIR/proxytool-server.service"
	install -o root -g root -m 0644 "$UNIT_PROXY_SRC" "$UNIT_DIR/proxytool.service"
	systemctl daemon-reload || fail "systemctl daemon-reload 失败"
	systemctl enable proxytool-server.service proxytool.service >/dev/null || fail "systemctl enable 失败"
	systemctl restart proxytool-server.service || {
		journalctl -u proxytool-server.service -n 40 --no-pager >&2 || true
		fail "proxytool-server.service 启动失败"
	}
	local i
	for i in $(seq 1 40); do
		[[ -S /run/proxytool/server.sock ]] && break
		sleep 0.25
	done
	systemctl is-active --quiet proxytool-server.service || fail "proxytool-server.service 未处于 active"
	[[ -S /run/proxytool/server.sock ]] || fail "server 未创建 /run/proxytool/server.sock"
	sock_meta="$(stat -c '%U:%G %a' /run/proxytool/server.sock)"
	[[ "$sock_meta" == "$SERVICE_USER:$CLIENT_GROUP 660" ]] || fail "socket 权限不符合预期：$sock_meta（期望 $SERVICE_USER:$CLIENT_GROUP 660）"
	run_dir_meta="$(stat -c '%U:%G %a' /run/proxytool)"
	[[ "$run_dir_meta" == "$SERVICE_USER:$SERVICE_USER 755" ]] || fail "/run/proxytool 权限不符合预期：$run_dir_meta（期望 $SERVICE_USER:$SERVICE_USER 755）"

	echo "== 验证跨 UID RPC 与权限边界 =="
	rpc_service="$(as_proxytool env PROXYTOOL_MANAGED=1 PROXYTOOL_SOCKET=/run/proxytool/server.sock "$PROXYTOOL_BIN" status 2>&1 || true)"
	[[ "$rpc_service" == *"server pid="* ]] || fail "服务用户 RPC 自检失败：$rpc_service"

	CLIENT_GID="$(getent group "$CLIENT_GROUP" | cut -d: -f3)"
	[[ -n "$CLIENT_GID" ]] || fail "找不到客户端组 $CLIENT_GROUP 的 gid"
	rpc_client="$(setpriv --reuid="$LOGIN_UID" --regid="$LOGIN_GID" --groups="$LOGIN_GID,$CLIENT_GID" -- \
		env HOME="$HOME_DIR" PROXYTOOL_MANAGED=1 PROXYTOOL_SOCKET=/run/proxytool/server.sock \
		"$PROXYTOOL_BIN" status 2>&1 || true)"
	[[ "$rpc_client" == *"server pid="* ]] || fail "客户端组成员（$LOGIN_USER + $CLIENT_GROUP）RPC 访问失败：$rpc_client"

	if setpriv --reuid=65534 --regid=65534 --groups=65534 -- \
		env HOME=/tmp PROXYTOOL_MANAGED=1 PROXYTOOL_SOCKET=/run/proxytool/server.sock \
		"$PROXYTOOL_BIN" status >"$WORKDIR/unauth.log" 2>&1; then
		fail "非授权用户（nobody）竟能访问 RPC socket"
	fi
	grep -Eqi 'permission|权限|denied' "$WORKDIR/unauth.log" || fail "非授权访问失败原因不是权限拒绝：$(cat "$WORKDIR/unauth.log")"
	if setpriv --reuid="$LOGIN_UID" --regid="$LOGIN_GID" --groups="$LOGIN_GID,$CLIENT_GID" -- \
		sh -c 'test -r "$1" || exit 1' sh "$NEW_DATA/state.db"; then
		fail "登录用户不应能直接读取 $NEW_DATA/state.db"
	fi
	if setpriv --reuid="$LOGIN_UID" --regid="$LOGIN_GID" --groups="$LOGIN_GID,$CLIENT_GID" -- \
		sh -c 'test -r "$1" || exit 1' sh "$NEW_SSH/deploy_key"; then
		fail "登录用户不应能直接读取 $NEW_SSH/deploy_key"
	fi

	systemctl start --no-block proxytool.service || fail "提交 proxytool.service 启动失败"
	state_set status str "migrated"
	state_set backup_dir str "$BACKUP_DIR"
	ROLLBACK_ARMED=0

	cat <<INFO_EOF
== 阶段二迁移完成（TUN 仍未启动） ==
状态记录：$STATE_FILE（status=migrated；阶段二业务验收通过后才进入阶段三）
系统服务：proxytool-server.service / proxytool.service（已 enable）
数据目录：$NEW_BASE（config=$NEW_CONFIG, data=$NEW_DATA）
旧数据：  $OLD_CONFIG_DIR / $OLD_DATA_DIR 保持不变；一致性备份：$BACKUP_DIR
RPC：     /run/proxytool/server.sock（$sock_meta；服务用户与 $CLIENT_GROUP 成员可访问）
SSH：     deploy key 与全部订阅认证已通过（独立于个人 ~/.ssh）

仍需完成的阶段二验收（TUN 关闭状态；旧会话需重新登录或 newgrp $CLIENT_GROUP）：
  proxytool status && proxytool list | head
  proxytool sub update <每个订阅>        # 验证独立 deploy key
  proxytool switch --port 10808
  停止/恢复节点故障测试；journalctl -u proxytool-server -n 50
阶段二验收通过后再执行阶段三：
  sudo scripts/install-tun.sh --proxytool-user proxytool
回滚（先停 TUN，再恢复迁移前旧服务状态）：
  sudo scripts/migrate-systemd.sh --rollback
INFO_EOF
}


# 修复已迁移但仍使用 HTTP 订阅 URL 的系统部署：恢复原 SSH 订阅、准备 deploy key 并在认证通过后重启服务
do_repair_ssh() {
	[[ $(id -u) -eq 0 ]] || fail "请用 sudo 运行：sudo $0 --repair-ssh"
	acquire_lock
	[[ -f "$STATE_FILE" ]] || fail "未找到迁移状态 $STATE_FILE"
	local st_status st_login backup_dir
	st_status="$(state_get status)"
	st_login="$(state_get login_user)"
	backup_dir="$(state_get backup_dir)"
	[[ -n "$st_login" ]] || fail "state.json 缺少 login_user"
	LOGIN_USER="$st_login"
	resolve_login_user
	case "$st_status" in
	migrated | verified) ;;
	*) fail "仅支持已迁移状态执行 --repair-ssh（当前状态：$st_status）" ;;
	esac
	ensure_service_account
	local subs_src=""
	if [[ -n "$backup_dir" && -f "$backup_dir/subs.json" && ! -L "$backup_dir/subs.json" ]]; then
		cp "$backup_dir/subs.json" "$WORKDIR/subs.json"
		subs_src="$backup_dir/subs.json"
	elif [[ -f "$OLD_CONFIG_DIR/subs.json" ]]; then
		run_as_login cat "$OLD_CONFIG_DIR/subs.json" >"$WORKDIR/subs.json"
		subs_src="$OLD_CONFIG_DIR/subs.json"
	else
		fail "找不到原始 SSH 订阅清单（备份或旧目录）"
	fi
	echo "恢复订阅来源：$subs_src"
	plan_subs_candidates "$WORKDIR/subs.json" "$WORKDIR/candidates.tsv"
	: >"$WORKDIR/ssh-repos.tsv"
	local idx name orig_url cand_url ssh_repo lookup key_name
	while IFS=$'\t' read -r idx name orig_url cand_url ssh_repo lookup key_name; do
		[[ -n "$name" ]] || continue
		[[ -n "$ssh_repo" ]] || fail "订阅 $name 不是 git+ssh 来源，无法用 SSH 恢复：$orig_url"
		printf 'ssh\t%s\t%s\t%s\t%s\n' "$name" "$ssh_repo" "$lookup" "$key_name" >>"$WORKDIR/ssh-repos.tsv"
	done <"$WORKDIR/candidates.tsv"
	prepare_ssh "$WORKDIR/ssh-repos.tsv"
	if ! build_trusted_known_hosts "$WORKDIR/ssh-repos.tsv" "$WORKDIR/known_hosts"; then
		fail "可信 known_hosts 不完整，未修改运行中配置"
	fi
	as_proxytool_write "$NEW_SSH/known_hosts" 0644 <"$WORKDIR/known_hosts"
	if ! check_ssh_auth "$WORKDIR/ssh-repos.tsv"; then
		if ((USE_LOGIN_KEY)); then
			echo "已复用登录用户 SSH 私钥（$NEW_SSH/clone_key），但克隆预检仍失败；请确认该密钥可访问对应仓库" >&2
		else
			echo "" >&2
			echo "请将以下只读 Deploy key 分别添加到对应仓库后，再执行一次 sudo $0 --repair-ssh：" >&2
			local _mode sname srepo _lookup skey
			while IFS=$'\t' read -r _mode sname srepo _lookup skey; do
				[[ -n "$skey" ]] || continue
				echo "  [$sname] $srepo <- $NEW_SSH/$skey.pub" >&2
				cat "$NEW_SSH/$skey.pub" >&2
			done <"$WORKDIR/ssh-repos.tsv"
		fi
		fail "SSH 认证未全部通过；运行中的迁移配置未修改"
	fi
	as_proxytool_write "$NEW_CONFIG/subs.json" 0600 <"$WORKDIR/subs.json"
	state_set old_subs_sha256 str "$(sha256sum "$WORKDIR/subs.json" | cut -d' ' -f1)"
	state_set use_login_key bool "$([[ $USE_LOGIN_KEY -eq 1 ]] && echo true || echo false)"
	systemctl restart proxytool-server.service || fail "重启 proxytool-server 失败"
	systemctl reset-failed proxytool.service >/dev/null 2>&1 || true
	systemctl start --no-block proxytool.service || fail "重启 proxytool.service 失败"
	echo "已将 /var/lib/proxytool/config/subs.json 恢复为 git+ssh，并重启系统服务。可重新执行 proxytool sub update 验证。"
}

cleanup() {
	local rc=$?
	trap - EXIT
	if ((rc != 0 && ROLLBACK_ARMED)); then
		ROLLBACK_ARMED=0
		echo "迁移失败，开始自动回滚..." >&2
		if rollback_to_user_units; then
			echo "自动回滚完成（旧数据未改动，新数据已清理/保留供排查）" >&2
		else
			echo "自动回滚未完全成功，请人工检查；旧数据目录仍未被改动" >&2
		fi
	fi
	if [[ -n "$WORKDIR" && -d "$WORKDIR" ]]; then
		rm -rf "$WORKDIR"
	fi
	exit "$rc"
}
trap cleanup EXIT

while [[ $# -gt 0 ]]; do
	case "$1" in
	--prepare)
		[[ -z "$MODE" ]] || fail "只能指定一个操作模式（--prepare/--rollback/--repair-ssh）"
		MODE="prepare"
		shift
		;;
	--rollback)
		[[ -z "$MODE" ]] || fail "只能指定一个操作模式（--prepare/--rollback/--repair-ssh）"
		MODE="rollback"
		shift
		;;
	--repair-ssh)
		[[ -z "$MODE" ]] || fail "只能指定一个操作模式（--prepare/--rollback/--repair-ssh）"
		MODE="repair_ssh"
		shift
		;;
	--dry-run)
		DRY_RUN=1
		shift
		;;
	--user)
		LOGIN_USER="${2:?--user 需要参数}"
		shift 2
		;;
	--config-dir)
		OLD_CONFIG_ARG="${2:?--config-dir 需要参数}"
		shift 2
		;;
	--data-dir)
		OLD_DATA_ARG="${2:?--data-dir 需要参数}"
		shift 2
		;;
	--known-hosts)
		KNOWN_HOSTS_ARG="${2:?--known-hosts 需要参数}"
		shift 2
		;;
	--use-login-key)
		USE_LOGIN_KEY=1
		shift
		;;
	--deploy-keys)
		USE_LOGIN_KEY=0
		shift
		;;
	--login-key)
		LOGIN_KEY_PATH="${2:?--login-key 需要参数}"
		USE_LOGIN_KEY=1
		shift 2
		;;
	--proxytool)
		PROXYTOOL_SRC="${2:?--proxytool 需要参数}"
		shift 2
		;;
	--sing-box)
		SING_BOX_SRC="${2:?--sing-box 需要参数}"
		shift 2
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

if ((DRY_RUN)); then
	if [[ "$MODE" == "rollback" ]]; then
		fail "--dry-run 与 --rollback 不能同时使用"
	fi
	[[ -z "$KNOWN_HOSTS_ARG" || -f "$KNOWN_HOSTS_ARG" ]] || fail "--known-hosts 文件不存在：$KNOWN_HOSTS_ARG"
fi
if [[ "$MODE" == "rollback" && -n "$KNOWN_HOSTS_ARG" ]]; then
	fail "--rollback 不能与 --known-hosts 同时使用"
fi

if ((DRY_RUN)); then
	resolve_login_user
	OLD_CONFIG_DIR="${OLD_CONFIG_ARG:-$HOME_DIR/.config/proxytool}"
	OLD_DATA_DIR="${OLD_DATA_ARG:-$HOME_DIR/.local/share/proxytool}"
	if [[ -z "$MODE" ]]; then
		resolve_source_binaries
	fi
	echo "== dry-run 计划 =="
	echo "模式：${MODE:-migrate}"
	echo "登录用户：$LOGIN_USER (uid=$LOGIN_UID, home=$HOME_DIR)"
	[[ -n "$PROXYTOOL_SRC" ]] && echo "proxytool 源：$PROXYTOOL_SRC"
	[[ -n "$SING_BOX_SRC" ]] && echo "sing-box 源：$SING_BOX_SRC"
	echo "旧配置目录：$OLD_CONFIG_DIR"
	echo "旧数据目录：$OLD_DATA_DIR"
	echo "旧用户单元：$(user_systemctl list-unit-files 'proxytool*' --no-legend 2>/dev/null | tr '\n' ' ' || true)"
	echo "旧 server active=$(user_systemctl is-active proxytool-server.service 2>/dev/null || true) enabled=$(user_systemctl is-enabled proxytool-server.service 2>/dev/null || true)"
	echo "旧 proxy  active=$(user_systemctl is-active proxytool.service 2>/dev/null || true) enabled=$(user_systemctl is-enabled proxytool.service 2>/dev/null || true)"
	if [[ -f "$STATE_FILE" ]]; then
		echo "迁移状态文件：$STATE_FILE status=$(state_get status) login_user=$(state_get login_user)"
	fi
	echo "（dry-run 不修改任何系统状态）"
	exit 0
fi

[[ $(id -u) -eq 0 ]] || fail "请用 sudo 运行：sudo $0"
for c in systemctl runuser useradd groupadd usermod ssh-keygen git python3 setpriv getcap setcap flock tar ip timeout; do
	command -v "$c" >/dev/null 2>&1 || fail "缺少命令：$c"
done

case "$MODE" in
rollback)
	acquire_lock
	[[ -f "$STATE_FILE" ]] || fail "未找到迁移状态 $STATE_FILE，无法按记录回滚"
	LOGIN_USER="$(state_get login_user)"
	[[ -n "$LOGIN_USER" ]] || fail "state.json 缺少 login_user"
	resolve_login_user
	status_now="$(state_get status)"
	case "$status_now" in
	prepared | awaiting_auth | awaiting_ssh_auth | awaiting_host_keys)
		fail "当前状态为 $status_now（尚未正式迁移），旧服务未改动，无需回滚"
		;;
	rolled_back)
		echo "迁移已回滚（状态 rolled_back），无需重复操作"
		exit 0
		;;
	esac
	if rollback_to_user_units; then
		exit 0
	fi
	exit 1
	;;
prepare)
	WORKDIR="$(mktemp -d)"
	chmod 0700 "$WORKDIR"
	do_prepare
	;;
repair_ssh)
	WORKDIR="$(mktemp -d)"
	chmod 0700 "$WORKDIR"
	do_repair_ssh
	;;
"")
	WORKDIR="$(mktemp -d)"
	chmod 0700 "$WORKDIR"
	do_migrate
	;;
*)
	fail "未知模式：$MODE"
	;;
esac
