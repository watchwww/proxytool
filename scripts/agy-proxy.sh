#!/usr/bin/env bash
# 仅为本次 agy 及其子进程设置代理，避免复用带旧环境的共享服务。
set -euo pipefail
port="${PROXYTOOL_PORT:-11808}"
if [[ ! "$port" =~ ^[1-9][0-9]{0,4}$ ]] || ((port > 65535)); then
    echo "代理端口必须在 1..65535" >&2
    exit 2
fi
proxy="http://127.0.0.1:$port"
export HTTP_PROXY="$proxy" HTTPS_PROXY="$proxy" ALL_PROXY="$proxy"
export http_proxy="$proxy" https_proxy="$proxy" all_proxy="$proxy"
export NO_PROXY="localhost,127.0.0.1,::1,${NO_PROXY:-${no_proxy:-}}"
export no_proxy="$NO_PROXY"
exec agy --no-server "$@"
