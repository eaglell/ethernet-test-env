"""以太网测试验证环境的拓扑定义（声明式）。

所有资源（network namespace、veth、bridge、VLAN、IP）都在本模块集中描述，
拓扑构建器 :mod:`ethlab.topology` 只负责把这里的数据"翻译"成内核命令。

这样做的收益：
  * 增删一个节点只需要改一处；
  * 文档、报告、测试用例可以共用同一份数据源，不会出现"文档写的和实际跑的不一致"。

另外支持用 JSON 文件覆盖内置拓扑（见 :func:`load_topology`），
便于把"网段/端口/阈值"等参数外置到 ``configs/`` 目录，随环境调整而无需改代码。
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field, replace

#: 所有实验资源的统一前缀，避免与宿主机既有资源冲突
PREFIX = "etl"


def ns_name(suffix: str) -> str:
    """返回命名空间的完整名称，例如 ``etl-sw``。"""
    return f"{PREFIX}-{suffix}"


@dataclass(frozen=True)
class Vlan:
    """一个 802.1Q VLAN 及其 IP 网段。"""

    vid: int
    name: str
    subnet: str
    gateway: str
    #: 该 VLAN 上挂载的主机后缀（不含前缀），对应 access 口
    access_hosts: tuple[str, ...] = ()
    #: 是否在交换机上启用 STP 保护（默认全部启用）
    stp: bool = True

    @property
    def network(self) -> str:
        return self.subnet.split("/")[0]

    @property
    def prefixlen(self) -> int:
        return int(self.subnet.split("/")[1])

    @property
    def host_networks(self) -> tuple[str, ...]:
        """本 VLAN 对应的网段列表（当前一个 VLAN 一个网段）。"""
        return (self.subnet,)


@dataclass(frozen=True)
class Host:
    """接入交换机的一台主机（每个主机一个 network namespace）。"""

    suffix: str
    role: str
    vlan: int
    ip: str
    #: 是否为 trunk 口（多 VLAN 打标签接入）
    trunk: bool = False
    #: trunk 主机需要配置的 VLAN 子接口列表
    trunk_vlans: tuple[int, ...] = ()
    #: trunk 主机各 VLAN 子接口上的地址：(vid, ip/cidr)
    trunk_ips: tuple[tuple[int, str], ...] = ()
    #: 静态默认网关（None 表示只配置直连网段）
    gateway: str | None = None
    #: 自定义路由：目标网段 -> 下一跳
    routes: tuple[tuple[str, str], ...] = ()
    #: 该主机在宿主机侧的接口名
    switch_port: str = ""
    #: 是否为"跨 VLAN 同网段"隔离对照组（地址不属于本 VLAN 网段）
    isolation: bool = False

    @property
    def address(self) -> str:
        """去掉掩码的纯 IP 地址。"""
        return self.ip.split("/")[0]


@dataclass(frozen=True)
class Router:
    """三层路由器命名空间。"""

    suffix: str = "rt"
    #: VLAN 网关接口名（相对 router trunk 口）
    svi_names: dict[int, str] = field(default_factory=dict)
    #: 路由器 -> 防火墙 的互联网段
    uplink: str = "10.10.99.1/30"
    #: 防火墙互联口地址
    peer_uplink: str = "10.10.99.2/30"


@dataclass(frozen=True)
class Firewall:
    """防火墙 / 边界网关命名空间。"""

    suffix: str = "fw"
    #: 面向内网的接口（路由器侧）
    uplink: str = "10.10.99.2/30"
    #: 互联口对端（路由器侧地址），用于配置默认路由
    peer_uplink: str = "10.10.99.1/30"
    #: 面向 DMZ 的接口
    dmz: str = "10.10.50.1/24"
    #: 面向"外部网络"的接口
    external: str = "10.10.40.1/24"
    #: SNAT 网段（从这些网段出来的流量被 NAT）
    nat_sources: tuple[str, ...] = ()


@dataclass(frozen=True)
class Topology:
    """完整拓扑描述。"""

    vlans: tuple[Vlan, ...]
    hosts: tuple[Host, ...]
    router: Router
    firewall: Firewall
    #: DMZ 服务器（防火墙内侧）
    dmz_server: Host
    #: 外部主机（防火墙外侧）
    external_host: Host
    #: 交换机命名空间
    switch: str = "sw"

    def vlan(self, vid: int) -> Vlan:
        for v in self.vlans:
            if v.vid == vid:
                return v
        raise KeyError(f"VLAN {vid} 不存在")

    def host(self, suffix: str) -> Host:
        for h in self.hosts:
            if h.suffix == suffix:
                return h
        raise KeyError(f"主机 {suffix} 不存在")

    def ns_of(self, suffix: str) -> str:
        return ns_name(suffix)

    @classmethod
    def from_dict(cls, data: dict) -> "Topology":
        """从 JSON 字典构造拓扑（用于配置文件覆盖）。"""
        vlans = tuple(Vlan(**dict(v)) for v in data.get("vlans", []))
        hosts = []
        for item in data.get("hosts", []):
            item = dict(item)
            if "trunk_ips" in item:
                item["trunk_ips"] = tuple(tuple(x) for x in item["trunk_ips"])
            if "trunk_vlans" in item:
                item["trunk_vlans"] = tuple(item["trunk_vlans"])
            if "access_hosts" in item:
                item["access_hosts"] = tuple(item["access_hosts"])
            hosts.append(Host(**item))
        router = Router(**data.get("router", {})) if "router" in data else DEFAULT_TOPOLOGY.router
        firewall = (Firewall(**data.get("firewall", {})) if "firewall" in data
                    else DEFAULT_TOPOLOGY.firewall)
        dmz = data.get("dmz_server")
        external = data.get("external_host")
        return cls(
            vlans=vlans or DEFAULT_TOPOLOGY.vlans,
            hosts=tuple(hosts) or DEFAULT_TOPOLOGY.hosts,
            router=router,
            firewall=firewall,
            dmz_server=Host(**dmz) if dmz else DEFAULT_TOPOLOGY.dmz_server,
            external_host=Host(**external) if external else DEFAULT_TOPOLOGY.external_host,
            switch=data.get("switch", DEFAULT_TOPOLOGY.switch),
        )


#: 默认拓扑：三层结构 —— 接入交换机(L2) → 路由器(L3) → 防火墙/边界(L3/L4)
DEFAULT_TOPOLOGY = Topology(
    vlans=(
        Vlan(vid=10, name="eng", subnet="10.10.10.0/24", gateway="10.10.10.1",
             access_hosts=("h1",)),
        Vlan(vid=20, name="test", subnet="10.10.20.0/24", gateway="10.10.20.1",
             access_hosts=("h2",)),
        Vlan(vid=30, name="guest", subnet="10.10.30.0/24", gateway="10.10.30.1",
             access_hosts=("h3",)),
    ),
    hosts=(
        Host(suffix="h1", role="engineering workstation", vlan=10,
             ip="10.10.10.11/24", gateway="10.10.10.1"),
        Host(suffix="h2", role="test bench", vlan=20,
             ip="10.10.20.12/24", gateway="10.10.20.1"),
        Host(suffix="h3", role="guest device", vlan=30,
             ip="10.10.30.13/24", gateway="10.10.30.1"),
        Host(suffix="h4", role="trunk / 802.1Q tag tester", vlan=10,
             ip="10.10.10.14/24", trunk=True, trunk_vlans=(10, 20, 30),
             trunk_ips=((10, "10.10.10.14/24"), (20, "10.10.20.14/24"),
                         (30, "10.10.30.14/24")),
             gateway="10.10.10.1"),
        # 同网段不同 VLAN 的"隔离对照组"：二层不可达，三层（经路由器）可达
        Host(suffix="iso1", role="vlan isolation probe A", vlan=10,
             ip="10.10.60.11/24", isolation=True),
        Host(suffix="iso2", role="vlan isolation probe B", vlan=20,
             ip="10.10.60.12/24", isolation=True),
        # 单网卡 + 单 VLAN 子接口 + 两个 IP 的行为验证主机
        Host(suffix="dual", role="dual-IP on one VLAN sub-interface tester", vlan=10,
             ip="10.10.10.21/24", trunk=True, trunk_vlans=(10,),
             trunk_ips=((10, "10.10.10.21/24"), (10, "10.10.10.22/24")),
             gateway="10.10.10.1"),
        # 单网卡 + 单 VLAN 子接口 + 两个**不同网段**的 IP：
        # 第二个地址属于 VLAN30 的网段，但承载它的子接口仍是 VLAN10 —— 用于暴露
        # "IP 网段与二层广播域不匹配"造成的跨网段不可达问题
        Host(suffix="dualsub", role="dual-IP across two subnets on one sub-interface",
             vlan=10, ip="10.10.10.31/24", trunk=True, trunk_vlans=(10,),
             trunk_ips=((10, "10.10.10.31/24"), (10, "10.10.30.31/24")),
             gateway="10.10.10.1"),
    ),
    router=Router(),
    firewall=Firewall(),
    dmz_server=Host(suffix="srv", role="dmz service server", vlan=0,
                     ip="10.10.50.10/24", gateway="10.10.50.1"),
    external_host=Host(suffix="ext", role="external network peer", vlan=0,
                        ip="10.10.40.10/24", gateway="10.10.40.1"),
)


def default_config_path() -> str:
    """默认的拓扑覆盖文件路径（``configs/lab.json``）。"""
    env = os.environ.get("ETHLAB_CONFIG")
    if env:
        return env
    here = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    return os.path.join(here, "configs", "lab.json")


def load_topology(path: str | None = None) -> Topology:
    """加载拓扑：内置默认 + 可选 JSON 覆盖文件。

    覆盖文件不存在时返回 :data:`DEFAULT_TOPOLOGY`；
    存在时以文件内容为准（只需写需要改动的部分）。
    """
    path = path or default_config_path()
    if not path or not os.path.exists(path):
        return DEFAULT_TOPOLOGY
    with open(path, encoding="utf-8") as fp:
        data = json.load(fp)
    if not data:
        return DEFAULT_TOPOLOGY
    return Topology.from_dict(data)
