"""离线测试，只使用模拟地址和虚构的敏感参数。"""

import asyncio
import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "probe", Path(__file__).with_name("agy-probe.py")
)
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)

assert (
    probe.endpoint(b"CONNECT oauth2.googleapis.com:443 HTTP/1.1")
    == "oauth2.googleapis.com:443"
)
assert probe.endpoint(b"CONNECT account@host:443 HTTP/1.1") is None
assert probe.endpoint(b"GET /?code=secret HTTP/1.1") is None
assert probe.endpoint(b"CONNECT api.test/path:443 HTTP/1.1") is None
assert (
    probe.destination(
        '123 connect(7, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("1.2.3.4")}, 16) = -1 EINPROGRESS'
    )
    == "1.2.3.4:443"
)
assert (
    probe.destination('12 connect(7, {sa_family=AF_UNIX, sun_path="/tmp/private"}, 16)')
    is None
)
assert (
    probe.destination(
        '12 sendto(7, "x", 1, 0, {sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("8.8.8.8")}, 16) = 1'
    )
    == "8.8.8.8:53"
)
assert (
    probe.destination(
        '12 sendmsg(7, {msg_name={sa_family=AF_INET6, sin6_port=htons(443), inet_pton(AF_INET6, "2001:db8::1", &sin6_addr)}, msg_namelen=28}, 0) = 1'
    )
    == "[2001:db8::1]:443"
)


async def test():
    logs = []

    async def upstream(reader, writer):
        head = await reader.readuntil(b"\r\n\r\n")
        assert b"secret" not in head
        writer.write(b"HTTP/1.1 200 OK\r\n\r\n")
        assert await reader.readexactly(6) == b"secret"
        writer.write(b"ok")
        await writer.drain()
        writer.close()

    async with await asyncio.start_server(upstream, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]
        async with await asyncio.start_server(
            lambda r, w: probe.forward(r, w, port, logs.append, 1), "127.0.0.1", 0
        ) as proxy:
            r, w = await asyncio.open_connection(
                "127.0.0.1", proxy.sockets[0].getsockname()[1]
            )
            w.write(
                b"CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: secret\r\n\r\nsecret"
            )
            assert await asyncio.wait_for(r.read(), 3) == b"HTTP/1.1 200 OK\r\n\r\nok"
            w.close()
            await asyncio.sleep(0.02)
    assert (
        "secret" not in str(logs)
        and "example.com:443" in str(logs)
        and "200" in str(logs)
    )


asyncio.run(test())
