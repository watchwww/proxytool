#!/usr/bin/env python3
"""等待 main Proxy Ready：读取 TUN 配置中的本地 mixed 端口并做 SOCKS5 握手（不访问外网）。"""

import json
import os
import socket
import sys
import time

CONFIG_PATH = os.environ.get("PROXYTOOL_TUN_CONFIG", "/etc/proxytool/tun.json")


def load_port() -> int:
    with open(CONFIG_PATH, encoding="utf-8") as fh:
        cfg = json.load(fh)
    for outbound in cfg.get("outbounds", []):
        if (
            outbound.get("type") == "socks"
            and outbound.get("server") == "127.0.0.1"
            and isinstance(outbound.get("server_port"), int)
        ):
            port = outbound["server_port"]
            if 1 <= port <= 55535:
                return port
    raise ValueError(f"{CONFIG_PATH} 中缺少 127.0.0.1 的 socks 上游配置")


def handshake(port: int) -> bool:
    sock = socket.create_connection(("127.0.0.1", port), timeout=0.5)
    try:
        sock.settimeout(0.5)
        sock.sendall(b"\x05\x01\x00")
        reply = b""
        while len(reply) < 2:
            chunk = sock.recv(2 - len(reply))
            if not chunk:
                return False
            reply += chunk
        return reply == b"\x05\x00"
    finally:
        sock.close()


def main() -> int:
    try:
        port = load_port()
    except Exception as exc:  # noqa: BLE001 - 启动前置检查给出明确错误
        print(f"读取 TUN 上游端口失败：{exc}", file=sys.stderr)
        return 2
    timeout = float(os.environ.get("PROXYTOOL_PROXY_READY_TIMEOUT_SECS", "25"))
    deadline = time.monotonic() + max(timeout, 0.1)
    last_error = ""
    while time.monotonic() < deadline:
        try:
            if handshake(port):
                print(f"main Proxy Ready：127.0.0.1:{port} 本地 SOCKS 握手成功")
                return 0
            last_error = "SOCKS 握手被拒绝"
        except OSError as exc:
            last_error = str(exc)
        time.sleep(0.2)
    print(
        f"等待 main Proxy Ready 超时（127.0.0.1:{port}，{timeout:.0f}s）：{last_error}",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
