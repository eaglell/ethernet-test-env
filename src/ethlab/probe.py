"""网络探针：在目标命名空间内执行真实的协议交互。

之所以用独立模块而不是一行 ``python3 -c``：
  * 代码可读、可单测；
  * 输出统一为 JSON，便于断言与报告；
  * 可以复用同一份代码在任意命名空间内运行。

用法::

    ip netns exec etl-h1 python3 -m ethlab.probe tcp-connect 10.10.50.10 8080 3
"""

from __future__ import annotations

import json
import socket
import sys
import time


def _emit(payload: dict) -> int:
    print(json.dumps(payload, ensure_ascii=False))
    return 0 if payload.get("ok") else 1


def tcp_connect(host: str, port: int, timeout: float = 3.0) -> int:
    """建立 TCP 连接（可选读取首段 banner）。"""
    res: dict = {"ok": False, "kind": "tcp-connect", "host": host, "port": port}
    start = time.time()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((host, port))
        res["ok"] = True
        res["elapsed"] = round(time.time() - start, 4)
        try:
            sock.settimeout(1.0)
            data = sock.recv(512)
            res["banner"] = data.decode("utf-8", "replace")
        except (socket.timeout, OSError):
            res["banner"] = ""
    except (socket.timeout, TimeoutError):
        res["error"] = "timeout"
    except ConnectionRefusedError:
        res["error"] = "connection refused"
    except OSError as exc:
        res["error"] = str(exc)
    finally:
        sock.close()
    return _emit(res)


def tcp_exchange(host: str, port: int, payload: str, timeout: float = 3.0) -> int:
    """建立连接、发送数据、读取回显。"""
    res: dict = {"ok": False, "kind": "tcp-exchange", "host": host, "port": port}
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((host, port))
        sock.sendall(payload.encode())
        data = sock.recv(4096)
        res["ok"] = True
        res["response"] = data.decode("utf-8", "replace")
    except (socket.timeout, TimeoutError):
        res["error"] = "timeout"
    except ConnectionRefusedError:
        res["error"] = "connection refused"
    except OSError as exc:
        res["error"] = str(exc)
    finally:
        sock.close()
    return _emit(res)


def udp_echo(host: str, port: int, payload: str, timeout: float = 3.0) -> int:
    """UDP 请求/应答。"""
    res: dict = {"ok": False, "kind": "udp-echo", "host": host, "port": port}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(payload.encode(), (host, port))
        data, _peer = sock.recvfrom(4096)
        res["ok"] = True
        res["response"] = data.decode("utf-8", "replace")
    except (socket.timeout, TimeoutError):
        res["error"] = "timeout"
    except OSError as exc:
        res["error"] = str(exc)
    finally:
        sock.close()
    return _emit(res)


def http_get(host: str, port: int, path: str = "/", timeout: float = 3.0) -> int:
    """发送 HTTP GET 并返回状态行与响应体。"""
    res: dict = {"ok": False, "kind": "http-get", "host": host, "port": port}
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((host, port))
        sock.sendall(
            f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode()
        )
        chunks = []
        while True:
            data = sock.recv(4096)
            if not data:
                break
            chunks.append(data)
        raw = b"".join(chunks).decode("utf-8", "replace")
        head, _, body = raw.partition("\r\n\r\n")
        res["ok"] = True
        res["status"] = head.splitlines()[0] if head else ""
        res["body"] = body
    except (socket.timeout, TimeoutError):
        res["error"] = "timeout"
    except ConnectionRefusedError:
        res["error"] = "connection refused"
    except OSError as exc:
        res["error"] = str(exc)
    finally:
        sock.close()
    return _emit(res)


def raw_tcp_flags(host: str, port: int, timeout: float = 2.0) -> int:
    """发起一次带 SYN 的连接，只观察是否能完成握手（不发送应用数据）。"""
    return tcp_connect(host, port, timeout)


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        print(json.dumps({"ok": False, "error": "缺少参数"}))
        return 2
    kind, rest = argv[0], argv[1:]
    try:
        if kind == "tcp-connect":
            return tcp_connect(rest[0], int(rest[1]), float(rest[2]) if len(rest) > 2 else 3.0)
        if kind == "tcp-exchange":
            return tcp_exchange(rest[0], int(rest[1]), rest[2],
                                float(rest[3]) if len(rest) > 3 else 3.0)
        if kind == "udp-echo":
            return udp_echo(rest[0], int(rest[1]), rest[2],
                            float(rest[3]) if len(rest) > 3 else 3.0)
        if kind == "http-get":
            return http_get(rest[0], int(rest[1]), rest[2] if len(rest) > 2 else "/")
    except (IndexError, ValueError) as exc:
        print(json.dumps({"ok": False, "error": f"参数错误: {exc}"}, ensure_ascii=False))
        return 2
    print(json.dumps({"ok": False, "error": f"未知探针类型: {kind}"}, ensure_ascii=False))
    return 2


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
