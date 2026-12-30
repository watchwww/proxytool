#!/usr/bin/env bash
# 只生成配置，不修改路由或服务。
set -euo pipefail
cd "$(dirname "$0")/.."
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
preview() {
    bash -c 'source deploy/scripts/lib.sh; render_tun_config "$TUN_TEMPLATE" "$1" "$2" "$DEFAULT_TUN_PORT" 1234' _ "$tmp/rules" "$tmp/config.json"
}
printf '%s\n' 'default direct' 'proxy *.Googleapis.com' 'private.googleapis.com' '203.0.113.0/24' > "$tmp/rules"
preview
python3 - "$tmp/config.json" <<'PY'
import json, sys
cfg = json.load(open(sys.argv[1]))
tun = cfg["inbounds"][0]
assert 1234 in tun["exclude_uid"]
assert "203.0.113.0/24" in tun["route_exclude_address"]
route = cfg["route"]
assert route["auto_detect_interface"] and route["final"] == "direct"
assert route["rules"] == [
    {"action":"sniff"},
    {"domain_suffix":["private.googleapis.com"],"outbound":"direct"},
    {"domain_suffix":["googleapis.com"],"outbound":"proxy-to-proxytool"},
]
PY
echo 'default direct' > "$tmp/rules"
preview
python3 -c 'import json,sys; r=json.load(open(sys.argv[1]))["route"]; assert r["final"]=="direct" and not r["rules"]' "$tmp/config.json"
echo 'corp.example' > "$tmp/rules"
preview
python3 -c 'import json,sys; r=json.load(open(sys.argv[1]))["route"]; assert r["rules"][-1]=={"inbound":"tun-in","outbound":"proxy-to-proxytool"}' "$tmp/config.json"
for bad in 'proxy example.com' 'default direct\nproxy https://example.com' 'default direct\nproxy 1.2.3.4'; do
    printf '%b\n' "$bad" > "$tmp/rules"
    if preview 2>/dev/null; then echo "误接受非法规则 $bad" >&2; exit 1; fi
done
