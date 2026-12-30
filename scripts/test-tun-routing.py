"""复用生成的分流规则，用本地 TCP 入站模拟 TUN 已截获的连接。"""

import json
import pathlib
import socket
import ssl
import subprocess
import tempfile
import time


def listener():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen()
    sock.settimeout(3)
    return sock


def greeting(host, tls):
    if not tls:
        return f"GET / HTTP/1.1\r\nHost: {host}\r\n\r\n".encode()
    output = ssl.MemoryBIO()
    stream = ssl.create_default_context().wrap_bio(
        ssl.MemoryBIO(), output, server_hostname=host
    )
    try:
        stream.do_handshake()
    except ssl.SSLWantReadError:
        return output.read()
    raise AssertionError("未生成 TLS 握手")


def check(port, host, expected, *, tls=False):
    data = greeting(host, tls)
    with socket.create_connection(("127.0.0.1", port), timeout=3) as client:
        client.sendall(data)
        conn, _ = expected.accept()
        with conn:
            conn.settimeout(3)
            if expected is upstream:
                assert conn.recv(3, socket.MSG_WAITALL) == b"\x05\x01\x00"
                conn.sendall(b"\x05\x00")
                head = conn.recv(4, socket.MSG_WAITALL)
                assert head[:3] == b"\x05\x01\x00"
                length = conn.recv(1)[0] if head[3] == 3 else {1: 4, 4: 16}[head[3]]
                conn.recv(length + 2, socket.MSG_WAITALL)
                conn.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50")
            assert conn.recv(len(data), socket.MSG_WAITALL) == data, host


root = pathlib.Path(__file__).resolve().parent.parent
with tempfile.TemporaryDirectory() as tmp, listener() as direct, listener() as upstream:
    rules = pathlib.Path(tmp, "rules")
    rules.write_text(
        (root / "deploy/systemd/tun-agy.txt").read_text() + "local.play.googleapis.com\n"
    )
    rendered = pathlib.Path(tmp, "rendered.json")
    subprocess.check_call(
        [
            "bash",
            "-c",
            'source "$1"; render_tun_config "$TUN_TEMPLATE" "$2" "$3" "$4" 1234',
            "_",
            str(root / "deploy/scripts/lib.sh"),
            str(rules),
            str(rendered),
            str(upstream.getsockname()[1]),
        ]
    )
    cfg = json.loads(rendered.read_text())
    with listener() as reserved:
        port = reserved.getsockname()[1]
    cfg["inbounds"] = [
        {
            "type": "direct",
            "tag": "tun-in",
            "listen": "127.0.0.1",
            "listen_port": port,
            "override_address": "127.0.0.1",
            "override_port": direct.getsockname()[1],
        }
    ]
    config = pathlib.Path(tmp, "test.json")
    config.write_text(json.dumps(cfg))
    proc = subprocess.Popen(["sing-box", "run", "-c", config])
    try:
        for _ in range(100):
            if proc.poll() is not None:
                raise RuntimeError("sing-box 启动失败")
            try:
                check(port, "play.googleapis.com", upstream)
                break
            except ConnectionRefusedError:
                time.sleep(0.03)
        else:
            raise RuntimeError("入站未就绪")
        check(port, "oauth2.googleapis.com", upstream, tls=True)
        check(port, "local.play.googleapis.com", direct)
        check(port, "unrelated.example", direct, tls=True)
        check(port, "notplay.googleapis.com", direct)
        print("代理、直连例外、默认直连和域名边界均通过")
    finally:
        proc.terminate()
        proc.wait(timeout=5)
