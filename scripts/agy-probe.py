#!/usr/bin/env python3
"""仅观察 agy 的连接元数据。终端和 HTTPS 内容都不进入日志。"""

import argparse
import asyncio
import ipaddress
import itertools
import os
import re
import shutil
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

LOOPBACK = "127.0.0.1"


def endpoint(line):
    match = re.fullmatch(
        rb"CONNECT ([A-Za-z0-9._-]{1,253}|\[[0-9a-fA-F:]+\]):([0-9]{1,5}) HTTP/1\.[01]",
        line,
    )
    if match and 0 < int(match[2]) <= 65535:
        return (match[1] + b":" + match[2]).decode("ascii")
    return None


def destination(line):
    match = re.search(
        r'sin6?_port=htons\((\d+)\).*?(?:inet_addr\(|inet_pton\(AF_INET6, )"([0-9a-fA-F.:]+)"',
        line,
    )
    if not match:
        return None
    try:
        ip = ipaddress.ip_address(match[2])
    except ValueError:
        return None
    return f"[{ip}]:{match[1]}" if ip.version == 6 else f"{ip}:{match[1]}"


async def copy_stream(reader, writer, counts, index):
    while chunk := await reader.read(65536):
        counts[index] += len(chunk)
        writer.write(chunk)
        await writer.drain()


async def forward(reader, writer, port, log, number):
    started = time.monotonic()
    remote = None
    counts = [0, 0]
    tasks = []
    tag = f"隧道#{number}"
    connected = False
    try:
        async with asyncio.timeout(25):
            header = await reader.readuntil(b"\r\n\r\n")
            host = endpoint(header.split(b"\r\n", 1)[0])
            if not host:
                log(f"{tag} 非 CONNECT 请求，未转发")
                writer.write(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")
                return
            tag += " " + host
            log(f"{tag} 请求代理")
            upstream, remote = await asyncio.open_connection(LOOPBACK, port)
            remote.write(
                f"CONNECT {host} HTTP/1.1\r\nHost: {host}\r\n\r\n".encode("ascii")
            )
            await remote.drain()
            response = await upstream.readuntil(b"\r\n\r\n")
            match = re.match(rb"HTTP/1\.[01] ([0-9]{3})\b", response)
            status = int(match[1]) if match else 502
            log(f"{tag} 上游 CONNECT={status} 耗时={time.monotonic() - started:.3f}s")
            if status != 200:
                writer.write(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                return
            writer.write(b"HTTP/1.1 200 OK\r\n\r\n")
            await writer.drain()
            connected = True
        tasks = [
            asyncio.create_task(copy_stream(reader, remote, counts, 0)),
            asyncio.create_task(copy_stream(upstream, writer, counts, 1)),
        ]
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            task.result()
    except (OSError, asyncio.IncompleteReadError, asyncio.LimitOverrunError) as exc:
        log(f"{tag} 连接异常 {type(exc).__name__}")
        if not connected and not writer.is_closing():
            writer.write(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
    finally:
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        if remote:
            remote.close()
        writer.close()
        log(
            f"{tag} 结束 上行={counts[0]}B 下行={counts[1]}B 总计={time.monotonic() - started:.3f}s"
        )


async def trace_connections(pipe, local, log):
    reader = asyncio.StreamReader()
    transport, _ = await asyncio.get_running_loop().connect_read_pipe(
        lambda: asyncio.StreamReaderProtocol(reader), pipe
    )
    try:
        async for raw in reader:
            line = raw.decode("ascii", "ignore")
            addr = destination(line)
            if addr and addr != local:
                pid = re.match(r"^(\d+)\s", line)
                result = re.search(r"= -1 ([A-Z0-9_]+)", line)
                log(
                    f"其他连接 pid={pid[1] if pid else '?'} {addr} {result[1] if result else ''}"
                )
    finally:
        transport.close()


def existing_agy_processes():
    """列出不属于本次探针的 agy 进程（只记录 pid 与可执行路径）。"""
    found = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        if pid in (os.getpid(), os.getppid()):
            continue
        try:
            comm = (entry / "comm").read_text(encoding="utf-8", errors="ignore").strip()
            exe = os.readlink(entry / "exe")
        except OSError:
            continue
        lower = exe.lower()
        if comm == "agy" or "antigravity" in lower or lower.endswith("/agy"):
            found.append((pid, exe))
    return found


async def run(args, log):
    seq = itertools.count(1)
    async with await asyncio.start_server(
        lambda r, w: forward(r, w, args.port, log, next(seq)), LOOPBACK, 0
    ) as server:
        local = f"{LOOPBACK}:{server.sockets[0].getsockname()[1]}"
        env = os.environ.copy()
        for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
            env[key] = env[key.lower()] = "http://" + local
        env["NO_PROXY"] = env["no_proxy"] = "localhost,127.0.0.1,::1"
        cmd = ["agy", "--no-server"]
        if not args.session:
            cmd.append("login")
        if args.status:
            cmd.append("--status")
        elif not args.browser and not args.session:
            cmd.append("--no-browser")
        trace = None
        fds = ()
        if not args.no_trace and shutil.which("strace"):
            rd, wr = os.pipe()
            fds = (wr,)
            cmd = [
                "strace",
                "-f",
                "-qq",
                "-s",
                "0",
                "-e",
                "trace=connect,sendto,sendmsg,sendmmsg",
                "-o",
                f"/dev/fd/{wr}",
                *cmd,
            ]
            trace = asyncio.create_task(
                trace_connections(os.fdopen(rd, "rb"), local, log)
            )
        for pid, exe in existing_agy_processes():
            log(f"警告 发现其他 agy 进程 pid={pid} exe={exe}，其请求不在本次跟踪范围")
        log(
            f"开始 本地探针={local} 上游={LOOPBACK}:{args.port} 观察其他连接={trace is not None} 跟踪=connect/sendto/sendmsg/sendmmsg"
        )
        try:
            proc = await asyncio.create_subprocess_exec(*cmd, env=env, pass_fds=fds)
        finally:
            for fd in fds:
                os.close(fd)
        try:
            code = await proc.wait()
        finally:
            if proc.returncode is None:
                proc.terminate()
                await proc.wait()
            if trace:
                try:
                    await asyncio.wait_for(trace, 1)
                except TimeoutError:
                    pass
        log(f"agy 退出码={code}")
        return code


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--port", type=int, default=11808, help="上游 mixed 端口，默认使用旧版 11808"
    )
    parser.add_argument(
        "--no-trace", action="store_true", help="仅记录 CONNECT，不跟踪其他连接"
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--session", action="store_true", help="启动 agy 交互主界面，跟踪整个会话"
    )
    mode.add_argument(
        "--browser", action="store_true", help="让 agy 打开浏览器，默认使用手动登录"
    )
    mode.add_argument("--status", action="store_true", help="只查询登录状态")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("端口应在 1..65535")
    if not shutil.which("agy"):
        parser.error("找不到 agy")
    directory = Path(__file__).resolve().parents[1] / "target" / "agy-probe"
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = (
        directory / f"{datetime.now(UTC).astimezone():%Y%m%d-%H%M%S}-{os.getpid()}.log"
    )
    print(f"连接日志 {path}\n登录码只在 agy 终端输入，请勿发到对话中。", flush=True)
    with os.fdopen(
        os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w", buffering=1
    ) as file:

        def log(message):
            print(
                datetime.now(UTC).astimezone().isoformat(timespec="milliseconds"),
                message,
                file=file,
            )

        return asyncio.run(run(args, log))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
