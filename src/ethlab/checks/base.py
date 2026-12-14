"""检查项框架：注册、断言、上下文帮助方法。

每个检查项是一个普通函数，签名 ``fn(ctx) -> CheckResult``，
通过 :func:`registry.check` 装饰器注册，并按层（L2/L3/L4）归类。

设计要点：
  * 断言失败不抛异常而是返回带诊断信息的结果，方便批量执行；
  * 每个结果都带耗时与详细数据，可直接生成 JSON / HTML 报告。
"""

from __future__ import annotations

import json
import logging
import os
import re
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from typing import Callable

from .. import exec as ex
from .. import pcap
from ..config import Host, Topology, ns_name

LOG = logging.getLogger("ethlab.checks")

LAYERS = ("L2", "L3", "L4")


@dataclass
class CheckResult:
    """单个检查项的执行结果。"""

    name: str
    layer: str
    title: str
    passed: bool
    message: str = ""
    details: dict = field(default_factory=dict)
    duration: float = 0.0
    skipped: bool = False

    @property
    def status(self) -> str:
        if self.skipped:
            return "SKIP"
        return "PASS" if self.passed else "FAIL"

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "layer": self.layer,
            "title": self.title,
            "status": self.status,
            "passed": self.passed,
            "skipped": self.skipped,
            "message": self.message,
            "details": self.details,
            "duration": round(self.duration, 3),
        }


class CheckFailure(Exception):
    """断言失败。"""


def expect(condition: bool, message: str, **details) -> None:
    """断言；失败时抛出 :class:`CheckFailure`。"""
    if not condition:
        raise CheckFailure(message)


class Registry:
    """检查项注册表。"""

    def __init__(self) -> None:
        self._items: dict[tuple[str, str], dict] = {}

    def check(self, layer: str, name: str, title: str = "") -> Callable:
        layer = layer.upper()
        if layer not in LAYERS:
            raise ValueError(f"未知层次: {layer}")

        def deco(fn: Callable) -> Callable:
            key = (layer, name)
            if key in self._items:
                raise ValueError(f"检查项重复注册: {layer}/{name}")
            self._items[key] = {"fn": fn, "layer": layer, "name": name,
                                "title": title or fn.__doc__ or name}
            return fn

        return deco

    def select(self, layers: list[str] | None = None, names: list[str] | None = None
               ) -> list[dict]:
        items = list(self._items.values())
        if layers:
            wanted = {l.upper() for l in layers}
            items = [i for i in items if i["layer"] in wanted]
        if names:
            items = [i for i in items if i["name"] in names or i["layer"] in names]
        order = {l: i for i, l in enumerate(LAYERS)}
        items.sort(key=lambda i: (order.get(i["layer"], 99), i["name"]))
        return items

    def names(self) -> list[str]:
        return [f"{i['layer']}/{i['name']}" for i in self._items.values()]

    def __len__(self) -> int:
        return len(self._items)


registry = Registry()


class Context:
    """检查项执行上下文，提供被测拓扑与常用操作。"""

    def __init__(self, topo: Topology, state_dir: str | None = None) -> None:
        self.topo = topo
        self.state_dir = state_dir or os.path.join(
            os.environ.get("TMPDIR", "/tmp"), "ethlab")

    # -- 基本操作 ---------------------------------------------------- #
    def ns(self, suffix: str) -> str:
        return ns_name(suffix)

    def mac(self, suffix: str, iface: str = "eth0") -> str:
        """读取接口的 MAC 地址。"""
        res = self.run(["ip", "link", "show", iface], ns=self.ns(suffix))
        m = re.search(r"link/\S+\s+([0-9a-f:]{17})", res.stdout)
        return m.group(1) if m else ""

    def run(self, cmd: str | list[str], ns: str | None = None, check: bool = False,
            timeout: int = 20, env: dict | None = None):
        return ex.run(cmd, ns=ns, check=check, timeout=timeout, need_root=True, env=env)

    def probe(self, suffix: str, args: list[str], timeout: int = 20) -> dict:
        """在被测命名空间内运行探针，返回解析后的 JSON。"""
        ns = self.ns(suffix)
        cmd = [sys.executable, "-m", "ethlab.probe"] + [str(a) for a in args]
        res = self.run(cmd, ns=ns, timeout=timeout, env=self.python_env())
        text = res.stdout.strip() or res.stderr.strip()
        try:
            return json.loads(text.splitlines()[-1]) if text else {"ok": False, "error": "无输出"}
        except (json.JSONDecodeError, IndexError):
            return {"ok": False, "error": text[:400] or "无法解析探针输出"}

    @staticmethod
    def python_env() -> dict:
        """保证命名空间内的 Python 能导入 ethlab 包。"""
        import ethlab

        root = os.path.dirname(os.path.dirname(os.path.abspath(ethlab.__file__)))
        return {"PYTHONPATH": root + os.pathsep + os.environ.get("PYTHONPATH", "")}

    # -- 二层 -------------------------------------------------------- #
    def ping(self, suffix: str, dst: str, count: int = 3, timeout: float = 2.0) -> dict:
        """ICMP 连通性探测（返回 ok/loss/rtt）。"""
        ns = self.ns(suffix)
        res = self.run(
            ["ping", "-c", str(count), "-W", str(int(timeout)), "-q", dst],
            ns=ns, timeout=int(count * timeout) + 10)
        text = res.stdout
        ok = "0% packet loss" in text or "0.0% packet loss" in text
        loss = 0.0
        m = re.search(r"([\d.]+)% packet loss", text)
        if m:
            loss = float(m.group(1))
        rtt = None
        m = re.search(r"=\s*([\d.]+)/([\d.]+)/([\d.]+)", text)
        if m:
            rtt = float(m.group(2))
        return {"ok": ok and res.ok, "loss": loss, "rtt": rtt, "raw": text.strip()}

    def neighbours(self, suffix: str) -> list[str]:
        return ex.out_lines(["ip", "neigh", "show"], ns=self.ns(suffix), need_root=True)

    def capture(self, suffix: str, iface: str, expr: str = "", count: int = 20,
                timeout: int = 6) -> list[pcap.Packet]:
        """在命名空间内抓包并解析（返回报文列表）。"""
        ns = self.ns(suffix)
        fd, path = tempfile.mkstemp(prefix="ethlab-cap-", suffix=".pcap")
        os.close(fd)
        cmd = ["timeout", str(timeout), "tcpdump", "-i", iface, "-nn", "-s", "0",
               "-w", path, "-c", str(count)]
        if expr:
            cmd.append(expr)
        try:
            self.run(cmd, ns=ns, timeout=timeout + 8)
            return pcap.read_pcap(path)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def capture_while(self, suffix: str, iface: str, action, expr: str = "",
                      count: int = 20, timeout: int = 6) -> list[pcap.Packet]:
        """抓包的同时执行动作（回调），用于观测真实报文序列。"""
        ns = self.ns(suffix)
        fd, path = tempfile.mkstemp(prefix="ethlab-cap-", suffix=".pcap")
        os.close(fd)
        cmd = ["timeout", str(timeout), "tcpdump", "-i", iface, "-nn", "-s", "0",
               "-w", path, "-c", str(count)]
        if expr:
            cmd.append(expr)
        proc = subprocess.Popen(
            ["sudo", "-n", "ip", "netns", "exec", ns] + cmd if os.geteuid() != 0
            else ["ip", "netns", "exec", ns] + cmd,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(1.0)  # 等待 tcpdump 完成初始化
        try:
            action()
            proc.wait(timeout=timeout + 6)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
        finally:
            packets = pcap.read_pcap(path) if os.path.exists(path) else []
            if os.path.exists(path):
                os.remove(path)
        return packets

    # -- 三层 -------------------------------------------------------- #
    def route(self, suffix: str) -> str:
        return ex.out(["ip", "route", "show"], ns=self.ns(suffix), need_root=True)

    def sysctl(self, suffix: str, key: str) -> str:
        return ex.out(["sysctl", "-n", key], ns=self.ns(suffix), need_root=True)

    # -- 四层 -------------------------------------------------------- #
    def tcp_connect(self, suffix: str, host: str, port: int, timeout: float = 3.0) -> dict:
        return self.probe(suffix, ["tcp-connect", host, port, timeout])

    def tcp_exchange(self, suffix: str, host: str, port: int, payload: str,
                     timeout: float = 3.0) -> dict:
        return self.probe(suffix, ["tcp-exchange", host, port, payload, timeout])

    def udp_echo(self, suffix: str, host: str, port: int, payload: str = "ethlab",
                 timeout: float = 3.0) -> dict:
        return self.probe(suffix, ["udp-echo", host, port, payload, timeout])

    def http_get(self, suffix: str, host: str, port: int, path: str = "/") -> dict:
        return self.probe(suffix, ["http-get", host, port, path])

    def host_ip(self, host: Host) -> str:
        return host.ip

    def server_ip(self) -> str:
        return self.topo.dmz_server.ip

    def external_ip(self) -> str:
        return self.topo.external_host.ip
