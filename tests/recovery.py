"""独立服务恢复测试。使用回环网络和临时目录，不读写用户配置。"""
import http.server
import json
import os
from pathlib import Path
import signal
import socket
import sqlite3
import subprocess
import tempfile
import threading
import time
import uuid

binary = Path(__file__).resolve().parents[1] / "target/debug/proxytool"
uid = str(uuid.uuid4())


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait(check, timeout=25):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(0.2)
    raise AssertionError("等待超时")


class Fixture(http.server.BaseHTTPRequestHandler):
    updates = 0
    offline = False
    block = False
    blocked = threading.Event()
    resume = threading.Event()

    def do_GET(self):
        if self.path == "/sub":
            Fixture.updates += 1
            if Fixture.block:
                Fixture.blocked.set()
                Fixture.resume.wait(10)
            targets = bad if Fixture.updates == 1 or Fixture.offline else [upstream]
            body = "".join(f"vless://{uid}@localhost.:{p}?security=none&type=tcp#test\n" for p in targets)
        else:
            body = json.dumps({"ip": self.client_address[0]})
        self.send_response(200)
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *args):
        pass


with tempfile.TemporaryDirectory(prefix="proxytool-test-") as tmp:
    root = Path(tmp)
    env = dict(os.environ, XDG_CONFIG_HOME=tmp + "/config", XDG_DATA_HOME=tmp + "/data",
               PROXYTOOL_MANAGED="0", PROXYTOOL_WAIT_SERVER_SECS="3", NO_PROXY="*", no_proxy="*")
    env = {k: v for k, v in env.items() if not k.lower().endswith("_proxy")}
    conf = root / "config/proxytool"
    conf.mkdir(parents=True)
    data = root / "data/proxytool"
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{httpd.server_port}"
    upstream = port()
    bad = [port() for _ in range(3)]
    business = port()
    while business > 55000:
        business = port()
    (conf / "subs.json").write_text(json.dumps([{"name": "测试", "url": url + "/sub"}]))
    (conf / "config.toml").write_text(f"""
test_concurrency = 2
page_size = 100
listen_addr = "127.0.0.1"
ip_api_url = "{url}/ip"
probe_url = "{url}/test"
probe_timeout = 2
watch_interval_secs = 5
watch_cooldown_secs = 0
watch_fail_threshold = 1
update_cooldown_secs = 1
recover_retry_secs = 1
recover_max_retry_secs = 2
""")
    config = root / "upstream.json"
    config.write_text(json.dumps({
        "log": {"level": "error"},
        "inbounds": [{"type": "vless", "listen": "127.0.0.1", "listen_port": upstream, "users": [{"uuid": uid}]}],
        "outbounds": [{"type": "direct", "inet4_bind_address": "127.0.0.2"}]
    }))

    def cli(*args):
        return subprocess.check_output([binary, *args], env=env, timeout=40, text=True)

    def pid():
        with sqlite3.connect(data / "state.db") as db:
            row = db.execute("SELECT pid FROM running WHERE port=?", (business,)).fetchone()
            return row[0] if row else None

    node = subprocess.Popen(["sing-box", "run", "-c", config], env=env, stdout=subprocess.DEVNULL)
    server = subprocess.Popen([binary, "serve", "--foreground"], env=env)
    try:
        wait(lambda: (data / "server.sock").exists())
        cli("sub", "update")
        args = ["run", "--port", str(business), "--retries", "3"]
        output = cli(*args)
        assert "尝试 3/3" in output and Fixture.updates >= 2, output
        first = pid()
        assert first and first > 1
        # 批量更新未结束时，启动请求仍应独立验证并复用现有代理。
        Fixture.block = True
        update = subprocess.Popen([binary, "sub", "update"], env=env, stdout=subprocess.DEVNULL)
        assert Fixture.blocked.wait(5)
        cli(*args)
        assert update.poll() is None
        Fixture.resume.set()
        assert update.wait(timeout=5) == 0
        Fixture.block = False
        assert pid() == first
        os.kill(first, signal.SIGTERM)
        wait(lambda: pid() not in (first, None, 0))
        assert json.loads(subprocess.check_output([
            "curl", "--max-time", "5", "--noproxy", "", "-fsS", "-x",
            f"socks5h://127.0.0.1:{business}", url + "/ip"
        ]))["ip"] == "127.0.0.2"
        # 原出口失效，候选全坏时不能抢先停止业务进程。
        old = pid()
        Fixture.offline = True
        node.terminate()
        node.wait(timeout=5)
        count = Fixture.updates
        wait(lambda: Fixture.updates > count)
        assert pid() == old
        os.kill(old, 0)
        # 补充一个可用的新节点，验证看护通过临时端口筛选后自动替换。
        upstream = port()
        spec = json.loads(config.read_text())
        spec["inbounds"][0]["listen_port"] = upstream
        config.write_text(json.dumps(spec))
        node = subprocess.Popen(["sing-box", "run", "-c", config], env=env, stdout=subprocess.DEVNULL)
        Fixture.offline = False
        wait(lambda: pid() not in (old, None, 0))
        time.sleep(1)
        cli(*args)
        cli("stop", "--port", str(business))
        assert pid() is None
        cli("auto", "--follow", "--skip-probe", "--skip-update", "--skip-test", "--port", str(business))
        assert pid()
        cli("stop", "--port", str(business))
        Fixture.offline = True
        # 空闲端口进入持续恢复后，主动停止必须终止等待，不能随后复活。
        cli("sub", "update")
        pending = subprocess.Popen([binary, *args], env=env, stdout=subprocess.DEVNULL)
        count = Fixture.updates
        wait(lambda: Fixture.updates > count)
        cli("stop", "--port", str(business))
        assert pending.wait(timeout=5) != 0
        time.sleep(3)
        assert pid() is None
        print("启动恢复、并发更新、重复启动、重拉、切换、出口、快速上线及停止均通过")
    finally:
        server.terminate()
        server.wait(timeout=15)
        node.terminate()
        node.wait(timeout=5)
        httpd.shutdown()
