"""DMZ 服务端进程。

在 ``etl-srv`` 命名空间内运行，提供 L4 测试所需的服务：
  * TCP 8080 —— HTTP 风格服务，回显对端地址（用于验证 NAT 源地址转换）；
  * TCP 23  —— 明文服务，默认被防火墙策略拦截；
  * TCP 9001 —— 纯 echo 服务；
  * UDP 9000 —— UDP echo 服务。

服务以独立进程运行，PID 记录在状态目录里，便于停止与清理。
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import signal
import sys
import time
from dataclasses import asdict, dataclass

LOG = logging.getLogger("ethlab.services")


@dataclass(frozen=True)
class Service:
    proto: str
    port: int
    mode: str          # "http" | "echo"
    label: str
    bind: str = "0.0.0.0"   # 绑定地址（用于多 IP 主机的绑定语义验证）


#: 默认服务清单
SERVICES: tuple[Service, ...] = (
    Service("tcp", 8080, "http", "DMZ HTTP 服务"),
    Service("tcp", 23, "echo", "DMZ 明文服务(策略拦截目标)"),
    Service("tcp", 9001, "echo", "DMZ TCP echo"),
    Service("udp", 9000, "echo", "DMZ UDP echo"),
)

PID_FILE = "services.json"


def _http_response(peer: tuple[str, int], local: tuple[str, int] | None = None) -> bytes:
    body = (
        "ethlab-http-ok\n"
        f"peer={peer[0]}\n"
        f"peer_port={peer[1]}\n"
        + (f"local={local[0]}\n" if local else "")
    ).encode()
    head = (
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Connection: close\r\n"
        "\r\n"
    ).encode()
    return head + body


async def _handle_tcp(reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                      mode: str) -> None:
    peer = writer.get_extra_info("peername") or ("?", 0)
    local = writer.get_extra_info("sockname")
    try:
        data = await reader.read(4096)
        if not data:
            return
        if mode == "http":
            writer.write(_http_response(peer, local if isinstance(local, tuple) else None))
        else:
            writer.write(b"ECHO:" + data)
        await writer.drain()
    except (ConnectionResetError, BrokenPipeError):
        pass
    finally:
        try:
            writer.close()
        except Exception:  # pragma: no cover - 关闭异常无需处理
            pass


class _UdpProtocol(asyncio.DatagramProtocol):
    def __init__(self, mode: str) -> None:
        self.mode = mode

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        if self.mode == "http":
            self.transport.sendto(_http_response(addr), addr)
        else:
            self.transport.sendto(b"UDPECHO:" + data, addr)


async def _serve_tcp(service: Service) -> None:
    async def handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await _handle_tcp(reader, writer, service.mode)

    server = await asyncio.start_server(handler, host=service.bind, port=service.port)
    async with server:
        await server.serve_forever()


async def _serve_udp(service: Service) -> None:
    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(
        lambda: _UdpProtocol(service.mode), local_addr=(service.bind, service.port)
    )
    try:
        await asyncio.Event().wait()
    finally:
        transport.close()


async def _main_async(services: tuple[Service, ...]) -> None:
    tasks = []
    for svc in services:
        if svc.proto == "tcp":
            tasks.append(asyncio.create_task(_serve_tcp(svc)))
        else:
            tasks.append(asyncio.create_task(_serve_udp(svc)))
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, stop.set)
        except NotImplementedError:  # pragma: no cover
            pass
    await stop.wait()
    for task in tasks:
        task.cancel()


def start_services(state_dir: str, ns: str, src_path: str,
                   services: tuple[Service, ...] = SERVICES) -> int:
    """在指定命名空间内启动服务进程，返回 PID。"""
    import subprocess
    import sys

    env = dict(os.environ)
    env["PYTHONPATH"] = src_path + os.pathsep + env.get("PYTHONPATH", "")
    env.setdefault("PYTHONUNBUFFERED", "1")
    log_path = os.path.join(state_dir, "services.log")
    log_fp = open(log_path, "ab")
    cmd = ["ip", "netns", "exec", ns, sys.executable, "-m", "ethlab.services",
           "--serve", ",".join(f"{s.proto}:{s.port}:{s.mode}:{s.bind}" for s in services)]
    proc = subprocess.Popen(cmd, stdout=log_fp, stderr=subprocess.STDOUT, env=env,
                            start_new_session=True)
    with open(os.path.join(state_dir, PID_FILE), "w", encoding="utf-8") as fp:
        json.dump({"pid": proc.pid, "ns": ns, "services": [asdict(s) for s in services]},
                  fp, ensure_ascii=False, indent=2)
    return proc.pid


def stop_services(state_dir: str) -> None:
    """停止服务进程（等待其退出，避免端口未释放）。"""
    path = os.path.join(state_dir, PID_FILE)
    if not os.path.exists(path):
        return
    try:
        with open(path, encoding="utf-8") as fp:
            info = json.load(fp)
    except (OSError, json.JSONDecodeError):
        return
    pid = info.get("pid")
    if pid:
        try:
            os.kill(pid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            pass
        for _ in range(40):   # 最多等 2 秒
            try:
                os.kill(pid, 0)
                time.sleep(0.05)
            except OSError:
                break
    try:
        os.remove(path)
    except OSError:
        pass


def service_status(state_dir: str) -> list[dict]:
    """返回服务运行状态。"""
    path = os.path.join(state_dir, PID_FILE)
    if not os.path.exists(path):
        return []
    try:
        with open(path, encoding="utf-8") as fp:
            info = json.load(fp)
    except (OSError, json.JSONDecodeError):
        return []
    pid = info.get("pid")
    alive = False
    if pid:
        try:
            os.kill(pid, 0)
            alive = True
        except OSError:
            alive = False
    return [{"pid": pid, "ns": info.get("ns"), "alive": alive,
             "services": info.get("services", [])}]


def _parse_spec(spec: str) -> Service:
    parts = spec.split(":")
    proto = parts[0]
    port = int(parts[1])
    mode = parts[2] if len(parts) > 2 else "echo"
    bind = parts[3] if len(parts) > 3 else "0.0.0.0"
    return Service(proto, port, mode, f"{proto}/{port}", bind)


def main(argv: list[str] | None = None) -> int:
    """命令行入口：``python3 -m ethlab.services --serve tcp:8080:http,...``。"""
    import argparse

    parser = argparse.ArgumentParser(description="ethlab DMZ 服务")
    parser.add_argument("--serve", default=",".join(f"{s.proto}:{s.port}:{s.mode}" for s in SERVICES))
    args = parser.parse_args(argv)
    services = tuple(_parse_spec(s) for s in args.serve.split(",") if s.strip())
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    LOG.info("启动服务: %s", ", ".join(f"{s.proto}/{s.port}" for s in services))
    try:
        asyncio.run(_main_async(services))
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
