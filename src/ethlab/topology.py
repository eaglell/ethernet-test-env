"""实验拓扑的构建 / 拆除 / 状态查询。

设计原则：
  * **幂等**：``up`` 可以重复执行，先清理再重建；
  * **隔离**：所有资源都带 ``etl-`` 前缀，绝不触碰宿主机既有网络；
  * **可观测**：每一步的命令都有日志，失败时能立刻定位到是哪条命令。

拓扑（数据平面）::

    ┌──────────────── etl-sw (二层交换机, bridge etl-br0) ───────────────┐
    │  VLAN10 ─ p-h1   VLAN20 ─ p-h2   VLAN30 ─ p-h3   trunk ─ p-h4     │
    │  p-dual / p-dualsub (单子接口双 IP / 跨网段双 IP)                   │
    │                       trunk ─ p-rt                                 │
    └──────────────────────────────┬──────────────────────────────────────┘
                                   │ 802.1Q trunk
                        ┌──────────▼──────────┐
                        │  etl-rt (三层路由)  │  SVI: v10/v20/v30 网关
                        │  10.10.99.1/30 ─────┼──── 互联 ──── 10.10.99.2/30
                        └─────────────────────┼──────────────────────────────┐
                                              │                              │
                        ┌─────────────────────▼─────────────┐   ┌────────────▼────────┐
                        │  etl-fw (防火墙 / 边界网关)      │   │  etl-ext (外部对端) │
                        │  fw0 互联 | fw1 DMZ | fw2 外部    │   │  10.10.40.10       │
                        │  nftables: filter + NAT + DNAT   │   └─────────────────────┘
                        └─────────────────────┬─────────────┘
                                              │ 10.10.50.0/24
                                     ┌────────▼────────┐
                                     │ etl-srv (DMZ)   │  TCP 8080 / 23, UDP 9000
                                     │ 10.10.50.10     │
                                     └─────────────────┘
"""

from __future__ import annotations

import json
import logging
import os
import time
from dataclasses import asdict

from . import exec as ex
from .config import DEFAULT_TOPOLOGY, Host, Topology, ns_name
from .firewall import ruleset

LOG = logging.getLogger("ethlab.topology")

BRIDGE = "etl-br0"
STATE_FILE = "lab.json"


def state_dir() -> str:
    """实验状态目录（保存状态文件与服务 PID）。"""
    path = os.environ.get("ETHLAB_STATE_DIR") or os.path.join(
        os.environ.get("TMPDIR", "/tmp"), "ethlab"
    )
    os.makedirs(path, exist_ok=True)
    return path


class Lab:
    """以太网测试验证环境。"""

    def __init__(self, topo: Topology = DEFAULT_TOPOLOGY, stp: bool = False) -> None:
        self.topo = topo
        self.stp = stp
        self.dir = state_dir()
        self._created: list[str] = []
        self._veth_seq = 0

    # ------------------------------------------------------------------ #
    # 公共接口
    # ------------------------------------------------------------------ #
    def up(self) -> dict:
        """创建完整拓扑（幂等）。"""
        started = time.time()
        LOG.info("开始部署实验拓扑 ...")
        self.down(quiet=True)

        self._create_namespaces()
        self._build_switch()
        self._build_hosts()
        self._build_router()
        self._build_firewall()
        self._build_dmz_and_external()

        info = {
            "created_at": time.time(),
            "elapsed": round(time.time() - started, 2),
            "namespaces": sorted(self._created),
            "bridge": BRIDGE,
            "stp": self.stp,
        }
        self._save_state(info)
        LOG.info("拓扑部署完成，用时 %.2fs", info["elapsed"])
        return info

    def down(self, quiet: bool = False) -> None:
        """拆除所有实验资源。"""
        from .services import stop_services

        if not quiet:
            LOG.info("拆除实验拓扑 ...")
        stop_services(self.dir)
        for suffix in self._all_suffixes():
            ns = ns_name(suffix)
            ex.run(["ip", "netns", "delete", ns], check=False, need_root=True)
        self._created = []
        state = os.path.join(self.dir, STATE_FILE)
        if os.path.exists(state):
            os.remove(state)

    def status(self) -> dict:
        """返回当前实验状态。"""
        result: dict = {"namespaces": [], "bridge": None, "services": [], "state_file": None}
        live = ex.out_lines(["ip", "netns", "list"])
        result["namespaces"] = [ln.split()[0] for ln in live if ln.strip()]
        sw = ns_name(self.topo.switch)
        if sw in result["namespaces"]:
            if ex.run(["ip", "link", "show", BRIDGE], ns=sw, check=False, need_root=True).ok:
                result["bridge"] = BRIDGE
        state_path = os.path.join(self.dir, STATE_FILE)
        if os.path.exists(state_path):
            with open(state_path, encoding="utf-8") as fp:
                result["state_file"] = json.load(fp)
        if ex.run(["ip", "link", "show", BRIDGE], ns=ns_name(self.topo.switch),
                  check=False, need_root=True).ok:
            result["bridge"] = BRIDGE
        from .services import service_status

        result["services"] = service_status(self.dir)
        return result

    # ------------------------------------------------------------------ #
    # 构建步骤
    # ------------------------------------------------------------------ #
    def _all_suffixes(self) -> list[str]:
        """所有命名空间后缀。"""
        out = [self.topo.switch, self.topo.router.suffix, self.topo.firewall.suffix]
        out += [h.suffix for h in self.topo.hosts]
        out += [self.topo.dmz_server.suffix, self.topo.external_host.suffix]
        return out

    def _ns_exists(self, ns: str) -> bool:
        return ex.run(["test", "-e", f"/var/run/netns/{ns}"], check=False).ok

    def _create_namespaces(self) -> None:
        for suffix in self._all_suffixes():
            ns = ns_name(suffix)
            LOG.info("创建命名空间 %s", ns)
            ex.run(["ip", "netns", "add", ns], need_root=True)
            ex.run(["ip", "link", "set", "lo", "up"], ns=ns, need_root=True)
            self._created.append(ns)

    def _veth(self, name_a: str, ns_a: str, name_b: str, ns_b: str) -> None:
        """创建 veth 对并分别放入两个命名空间。

        veth 对必须先在宿主命名空间创建，再分别移入目标命名空间；
        其中一端使用临时名，避免与宿主机的 ``eth0`` 等同名接口冲突。
        """
        self._veth_seq += 1
        tmp = f"etl-t{self._veth_seq}"
        ex.run(["ip", "link", "add", name_a, "type", "veth", "peer", "name", tmp],
               need_root=True)
        ex.run(["ip", "link", "set", name_a, "netns", ns_a], need_root=True)
        ex.run(["ip", "link", "set", tmp, "netns", ns_b], need_root=True)
        ex.run(["ip", "link", "set", "dev", tmp, "name", name_b], ns=ns_b, need_root=True)

    def _build_switch(self) -> None:
        """构建二层交换机：bridge + access/trunk 端口 + VLAN 过滤。

        交换机整体运行在 ``etl-sw`` 命名空间内，与宿主机网络完全隔离。
        """
        sw = ns_name(self.topo.switch)
        LOG.info("创建交换机 bridge %s (ns=%s)", BRIDGE, sw)
        ex.run(["ip", "link", "add", BRIDGE, "type", "bridge"], ns=sw, need_root=True)
        # 必须开启 VLAN 过滤，否则 access/trunk 口的标签处理不正确
        ex.run(["ip", "link", "set", BRIDGE, "type", "bridge", "vlan_filtering", "1"],
               ns=sw, need_root=True)
        ex.run(["ip", "link", "set", BRIDGE, "type", "bridge", "stp_state",
                "1" if self.stp else "0"], ns=sw, need_root=True)
        if self.stp:
            ex.run(["ip", "link", "set", BRIDGE, "type", "bridge", "forward_delay", "4"],
                   ns=sw, need_root=True, check=False)
        ex.run(["ip", "link", "set", BRIDGE, "up"], ns=sw, need_root=True)

        # --- 主机接入口 ----------------------------------------------- #
        for host in self.topo.hosts:
            port = f"p-{host.suffix}"
            self._veth(port, sw, "eth0", ns_name(host.suffix))
            ex.run(["ip", "link", "set", port, "master", BRIDGE], ns=sw, need_root=True)
            ex.run(["ip", "link", "set", port, "up"], ns=sw, need_root=True)
            if host.trunk:
                for vid in host.trunk_vlans:
                    ex.run(["bridge", "vlan", "add", "dev", port, "vid", str(vid)],
                           ns=sw, need_root=True)
            else:
                ex.run(["bridge", "vlan", "add", "dev", port, "vid", str(host.vlan),
                        "pvid", "untagged"], ns=sw, need_root=True)
            # 移除内核默认加入的 VLAN 1 成员关系，避免跨 VLAN 泄漏
            ex.run(["bridge", "vlan", "del", "dev", port, "vid", "1"],
                   ns=sw, need_root=True, check=False)

        # --- 到路由器的 trunk 口 ------------------------------------- #
        trunk = "p-rt"
        self._veth(trunk, sw, "rt0", ns_name(self.topo.router.suffix))
        ex.run(["ip", "link", "set", trunk, "master", BRIDGE], ns=sw, need_root=True)
        ex.run(["ip", "link", "set", trunk, "up"], ns=sw, need_root=True)
        vids = [str(v.vid) for v in self.topo.vlans]
        for vid in vids:
            ex.run(["bridge", "vlan", "add", "dev", trunk, "vid", vid], ns=sw, need_root=True)
        ex.run(["bridge", "vlan", "del", "dev", trunk, "vid", "1"],
               ns=sw, need_root=True, check=False)

    def _build_hosts(self) -> None:
        """配置接入主机（access 或 trunk 方式）。"""
        for host in self.topo.hosts:
            ns = ns_name(host.suffix)
            LOG.info("配置主机 %s (%s)", host.suffix, host.role)
            if host.trunk:
                ex.run(["ip", "link", "set", "eth0", "up"], ns=ns, need_root=True)
                # 同一 VLAN 子接口允许配置多个地址（第一个为首选地址/primary）
                created: set[int] = set()
                for vid, addr in host.trunk_ips:
                    sub = f"eth0.{vid}"
                    if vid not in created:
                        ex.run(["ip", "link", "add", "link", "eth0", "name", sub,
                                "type", "vlan", "id", str(vid)], ns=ns, need_root=True)
                        ex.run(["ip", "link", "set", sub, "up"], ns=ns, need_root=True)
                        created.add(vid)
                    if addr:
                        ex.run(["ip", "addr", "add", addr, "dev", sub],
                               ns=ns, need_root=True)
                iface = f"eth0.{host.vlan}"
            else:
                iface = "eth0"
                ex.run(["ip", "addr", "add", host.ip, "dev", iface], ns=ns, need_root=True)
            ex.run(["ip", "link", "set", iface, "up"], ns=ns, need_root=True)
            if host.gateway:
                ex.run(["ip", "route", "replace", "default", "via", host.gateway,
                        "dev", iface], ns=ns, need_root=True)
            for net, nexthop in host.routes:
                ex.run(["ip", "route", "replace", net, "via", nexthop, "dev", iface],
                       ns=ns, need_root=True)

    def _relax_rp_filter(self, ns: str, ifaces: list[str]) -> None:
        """关闭严格反向路径校验。

        实验拓扑中内网 -> DMZ 的回程路径是非对称的（经过防火墙 NAT），
        若保留 rp_filter=1，内核会直接丢弃这些报文。
        """
        ex.run(["sysctl", "-w", "net.ipv4.conf.all.rp_filter=0"], ns=ns, need_root=True)
        ex.run(["sysctl", "-w", "net.ipv4.conf.default.rp_filter=0"], ns=ns, need_root=True)
        for iface in ifaces:
            ex.run(["sysctl", "-w", f"net.ipv4.conf.{iface}.rp_filter=0"], ns=ns,
                   need_root=True, check=False)

    def _build_router(self) -> None:
        """构建三层路由器：VLAN 网关接口 + 互联网段 + 转发。"""
        router = self.topo.router
        ns = ns_name(router.suffix)
        LOG.info("配置路由器 %s", ns)

        # 路由器 <-> 防火墙 互联
        self._veth("fw0", ns_name(self.topo.firewall.suffix), "rt1", ns)
        ex.run(["ip", "link", "set", "rt1", "up"], ns=ns, need_root=True)
        ex.run(["ip", "addr", "add", router.uplink, "dev", "rt1"], ns=ns, need_root=True)

        # 到交换机的 trunk 口
        ex.run(["ip", "link", "set", "rt0", "up"], ns=ns, need_root=True)
        for vlan in self.topo.vlans:
            svi = router.svi_names.get(vlan.vid, f"rt-v{vlan.vid}")
            ex.run(["ip", "link", "add", "link", "rt0", "name", svi, "type", "vlan",
                    "id", str(vlan.vid)], ns=ns, need_root=True)
            ex.run(["ip", "addr", "add", f"{vlan.gateway}/{vlan.prefixlen}", "dev", svi],
                   ns=ns, need_root=True)
            ex.run(["ip", "link", "set", svi, "up"], ns=ns, need_root=True)

        ex.run(["sysctl", "-w", "net.ipv4.ip_forward=1"], ns=ns, need_root=True)
        # 关闭严格反向路径校验：实验中存在多路径/非对称路由
        self._relax_rp_filter(ns, ["rt0", "rt1"] + [f"rt-v{v.vid}" for v in self.topo.vlans])
        # 默认路由指向防火墙
        ex.run(["ip", "route", "replace", "default", "via", router.peer_uplink.split("/")[0],
                "dev", "rt1"], ns=ns, need_root=True)

    def _build_firewall(self) -> None:
        """构建防火墙：接口 + nftables(filter/NAT/DNAT)。"""
        fw = self.topo.firewall
        ns = ns_name(fw.suffix)
        LOG.info("配置防火墙 %s", ns)

        # 防火墙的三个物理口：互联口 / DMZ 口 / 外部口
        # DMZ 与外部口的对端在 srv / ext 命名空间
        self._veth("fw1", ns, "eth0", ns_name(self.topo.dmz_server.suffix))
        self._veth("fw2", ns, "eth0", ns_name(self.topo.external_host.suffix))

        ex.run(["ip", "link", "set", "fw0", "up"], ns=ns, need_root=True)
        ex.run(["ip", "addr", "add", fw.uplink, "dev", "fw0"], ns=ns, need_root=True)
        ex.run(["ip", "link", "set", "fw1", "up"], ns=ns, need_root=True)
        ex.run(["ip", "addr", "add", fw.dmz, "dev", "fw1"], ns=ns, need_root=True)
        ex.run(["ip", "link", "set", "fw2", "up"], ns=ns, need_root=True)
        ex.run(["ip", "addr", "add", fw.external, "dev", "fw2"], ns=ns, need_root=True)

        ex.run(["sysctl", "-w", "net.ipv4.ip_forward=1"], ns=ns, need_root=True)
        self._relax_rp_filter(ns, ["fw0", "fw1", "fw2"])
        # 默认路由指向路由器：否则 NAT 回程报文无处可去
        ex.run(["ip", "route", "replace", "default", "via",
                fw.peer_uplink.split("/")[0], "dev", "fw0"], ns=ns, need_root=True)

        text = ruleset()
        LOG.debug("灌入 nftables 规则:\n%s", text)
        ex.run(["nft", "-f", "-"], ns=ns, need_root=True, input_text=text)

    def _build_dmz_and_external(self) -> None:
        """配置 DMZ 服务器与外部对端主机（物理口已在防火墙侧创建）。"""
        srv = self.topo.dmz_server
        ext = self.topo.external_host

        srv_ns = ns_name(srv.suffix)
        ex.run(["ip", "link", "set", "eth0", "up"], ns=srv_ns, need_root=True)
        ex.run(["ip", "addr", "add", srv.ip, "dev", "eth0"], ns=srv_ns, need_root=True)
        if srv.gateway:
            ex.run(["ip", "route", "replace", "default", "via", srv.gateway, "dev", "eth0"],
                   ns=srv_ns, need_root=True)

        ext_ns = ns_name(ext.suffix)
        ex.run(["ip", "link", "set", "eth0", "up"], ns=ext_ns, need_root=True)
        ex.run(["ip", "addr", "add", ext.ip, "dev", "eth0"], ns=ext_ns, need_root=True)
        if ext.gateway:
            ex.run(["ip", "route", "replace", "default", "via", ext.gateway, "dev", "eth0"],
                   ns=ext_ns, need_root=True)

    # ------------------------------------------------------------------ #
    # 状态持久化
    # ------------------------------------------------------------------ #
    def _save_state(self, info: dict) -> None:
        payload = {
            "topology": self.topo_name(),
            "created_at": info["created_at"],
            "elapsed": info["elapsed"],
            "stp": self.stp,
            "bridge": BRIDGE,
            "hosts": {h.suffix: {"ip": h.ip, "vlan": h.vlan, "trunk": h.trunk,
                                 "gateway": h.gateway} for h in self.topo.hosts},
            "dmz_server": {"ip": self.topo.dmz_server.ip},
            "external_host": {"ip": self.topo.external_host.ip},
            "vlans": {str(v.vid): {"name": v.name, "subnet": v.subnet,
                                   "gateway": v.gateway} for v in self.topo.vlans},
        }
        with open(os.path.join(self.dir, STATE_FILE), "w", encoding="utf-8") as fp:
            json.dump(payload, fp, ensure_ascii=False, indent=2)

    def topo_name(self) -> str:
        return "default-3tier"

    def describe(self) -> str:
        """返回人类可读的拓扑描述。"""
        lines = [f"交换机: {ns_name(self.topo.switch)} (bridge {BRIDGE}, STP={'on' if self.stp else 'off'})"]
        for vlan in self.topo.vlans:
            members = ", ".join(h.suffix for h in self.topo.hosts
                                if h.vlan == vlan.vid or (h.trunk and vlan.vid in h.trunk_vlans))
            lines.append(f"  VLAN {vlan.vid} ({vlan.name}) {vlan.subnet} gw={vlan.gateway} 成员: {members}")
        lines.append(f"路由器: {ns_name(self.topo.router.suffix)} uplink={self.topo.router.uplink}")
        lines.append(f"防火墙: {ns_name(self.topo.firewall.suffix)} "
                     f"uplink={self.topo.firewall.uplink} dmz={self.topo.firewall.dmz} "
                     f"external={self.topo.firewall.external}")
        lines.append(f"DMZ服务器: {self.topo.dmz_server.suffix} {self.topo.dmz_server.ip}")
        lines.append(f"外部对端: {self.topo.external_host.suffix} {self.topo.external_host.ip}")
        return "\n".join(lines)
