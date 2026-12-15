"""二层（Ethernet / 802.1Q）检查项。

覆盖：
  * 链路状态与地址配置
  * 交换机 MAC 地址表学习
  * ARP 解析
  * VLAN 隔离与广播域边界
  * 802.1Q 标签（VID）与 802.1p 优先级（PCP）验证
  * 端口状态与生成树
"""

from __future__ import annotations

import re

from ..topology import BRIDGE
from .base import CheckResult, Context, expect, registry

SW = "sw"


def _switch(ctx: Context):
    return ctx.ns(SW)


@registry.check("L2", "link_status", "接入链路 UP 状态与地址配置")
def link_status(ctx: Context) -> CheckResult:
    """所有接入主机的链路为 UP 且地址与规划一致。"""
    details: dict = {}
    for host in ctx.topo.hosts:
        res = ctx.run(["ip", "-br", "addr", "show"], ns=ctx.ns(host.suffix))
        lines = [ln for ln in res.stdout.splitlines() if host.address in ln]
        expect(bool(lines), f"{host.suffix} 上未找到地址 {host.address}\n{res.stdout}")
        state = lines[0].split()
        expect("UP" in state, f"{host.suffix} 的 {host.address} 链路状态不是 UP: {lines[0]}")
        details[host.suffix] = lines[0].strip()
    return CheckResult("link_status", "L2", "接入链路 UP 状态与地址配置", True,
                       f"{len(details)} 个接入主机链路正常", details)


@registry.check("L2", "mac_learning", "交换机 MAC 地址表学习")
def mac_learning(ctx: Context) -> CheckResult:
    """交换机应学习到各接入主机的源 MAC。

    为了让交换机真正学到 MAC，必须让主机**发出**帧：
    ping 自己的地址不会出网（走本地路由），因此这里额外 ping 一次网关。
    """
    for host in ctx.topo.hosts:
        ctx.ping(host.suffix, host.address, count=1, timeout=1)
        if host.gateway:
            ctx.ping(host.suffix, host.gateway, count=1, timeout=1)
    fdb = ctx.run(["bridge", "fdb", "show", "br", BRIDGE], ns=_switch(ctx)).stdout
    details: dict = {}
    missing: list[str] = []
    for host in ctx.topo.hosts:
        mac = ctx.mac(host.suffix)
        learned = mac and mac in fdb
        details[host.suffix] = {"mac": mac, "learned": bool(learned)}
        if not learned:
            missing.append(f"{host.suffix}({mac})")
    expect(not missing, f"交换机未学习到以下主机的 MAC: {', '.join(missing)}")
    return CheckResult("mac_learning", "L2", "交换机 MAC 地址表学习", True,
                       f"已学习 {len(details)} 个主机的 MAC", details)


@registry.check("L2", "arp_resolution", "VLAN 内 ARP 请求/应答")
def arp_resolution(ctx: Context) -> CheckResult:
    """同一 VLAN 内应能通过 ARP 解析网关地址。"""
    vlan = ctx.topo.vlan(10)
    ctx.run(["ip", "neigh", "flush", "all"], ns=ctx.ns("h1"))
    res = ctx.ping("h1", vlan.gateway, count=2, timeout=2)
    expect(res["ok"], f"h1 无法 ping 通网关 {vlan.gateway}: {res['raw']}")
    neigh = ctx.neighbours("h1")
    entry = [ln for ln in neigh if vlan.gateway in ln]
    expect(bool(entry), f"ARP 表中没有网关 {vlan.gateway} 的表项:\n" + "\n".join(neigh))
    expect("FAILED" not in entry[0], f"ARP 解析失败: {entry[0]}")
    return CheckResult("arp_resolution", "L2", "VLAN 内 ARP 请求/应答", True,
                       f"网关 {vlan.gateway} 解析成功", {"neighbour": entry[0].strip()})


@registry.check("L2", "vlan_isolation", "跨 VLAN 二层隔离（同网段不可达）")
def vlan_isolation(ctx: Context) -> CheckResult:
    """同网段、不同 VLAN 的两台主机之间二层不可达。"""
    iso1 = ctx.topo.host("iso1")
    iso2 = ctx.topo.host("iso2")
    ctx.run(["ip", "neigh", "flush", "all"], ns=ctx.ns("iso1"))
    res = ctx.ping("iso1", iso2.address, count=2, timeout=1)
    expect(not res["ok"],
           f"iso1(VLAN{iso1.vlan}) 不应能直接访问 iso2(VLAN{iso2.vlan})，二层隔离失效")
    return CheckResult("vlan_isolation", "L2", "跨 VLAN 二层隔离（同网段不可达）", True,
                       f"VLAN{iso1.vlan} 与 VLAN{iso2.vlan} 二层隔离生效",
                       {"target": iso2.address, "ping_output": res["raw"][-300:]})


@registry.check("L2", "broadcast_domain", "广播域边界（广播不跨 VLAN）")
def broadcast_domain(ctx: Context) -> CheckResult:
    """VLAN10 的广播不应出现在 VLAN20 的接入口。"""
    vlan20_port = "p-h2"

    def action() -> None:
        ctx.run(["ip", "neigh", "flush", "all"], ns=ctx.ns("h1"))
        ctx.ping("h1", "10.10.10.1", count=1, timeout=1)

    packets = ctx.capture_while(SW, vlan20_port, action, expr="", count=50, timeout=6)
    leaked = [p for p in packets if p.eth and p.eth.src == ctx.mac("h1")]
    expect(not leaked,
           f"VLAN20 接入口 {vlan20_port} 出现了 VLAN10 的帧，广播域边界失效")
    return CheckResult("broadcast_domain", "L2", "广播域边界（广播不跨 VLAN）", True,
                       f"VLAN20 端口未出现 VLAN10 的广播帧（抓包 {len(packets)} 帧）",
                       {"captured": len(packets), "leaked": len(leaked)})


@registry.check("L2", "vlan_tag_vid", "802.1Q 标签 VID 正确性")
def vlan_tag_vid(ctx: Context) -> CheckResult:
    """trunk 接入口上抓包，验证不同 VLAN 的帧带有正确的 VID。"""
    h4 = ctx.topo.host("h4")

    def action() -> None:
        for vid in h4.trunk_vlans:
            target = dict(h4.trunk_ips)[vid].split("/")[0]
            src = {10: "h1", 20: "h2", 30: "h3"}[vid]
            ctx.ping(src, target, count=2, timeout=2)

    packets = ctx.capture_while("h4", "eth0", action, expr="", count=60, timeout=8)
    tagged = [p for p in packets if p.eth and p.eth.vlan]
    expect(bool(tagged), "trunk 口未抓到带 802.1Q 标签的帧")
    seen: dict[str, int] = {}
    for pkt in tagged:
        seen[str(pkt.eth.vlan.vid)] = seen.get(str(pkt.eth.vlan.vid), 0) + 1
    expected = {str(v) for v in h4.trunk_vlans}
    missing = expected - set(seen)
    expect(not missing, f"trunk 上未见 VLAN {sorted(missing)} 的标签帧，实际: {seen}")
    return CheckResult("vlan_tag_vid", "L2", "802.1Q 标签 VID 正确性", True,
                       f"trunk 上观察到 VLAN {sorted(seen)} 的标签帧", {"vlan_counts": seen})


@registry.check("L2", "vlan_priority_pcp", "802.1p 优先级（PCP）重写与透传")
def vlan_priority_pcp(ctx: Context) -> CheckResult:
    """在 trunk 口把 VLAN10 出方向报文的 PCP 重写为 5，并抓包验证。

    这模拟了真实交换机/网关上的 **802.1p 优先级重标记 (remarking)**：
    ``tc ... action vlan modify id <vid> priority <pcp>``。
    """
    ctx.run(["tc", "qdisc", "add", "dev", "eth0", "clsact"], ns=ctx.ns("h4"), check=False)
    listing = ctx.run(["tc", "qdisc", "show", "dev", "eth0"], ns=ctx.ns("h4"), check=False)
    if "clsact" not in listing.stdout:
        return CheckResult("vlan_priority_pcp", "L2", "802.1p 优先级（PCP）重写与透传",
                           True, "内核不支持 clsact，跳过 PCP 重写验证",
                           {"skipped": True, "qdisc": listing.stdout.strip()[:200]},
                           skipped=True)
    marker = ctx.run(["tc", "filter", "add", "dev", "eth0", "egress", "protocol", "802.1Q",
                      "flower", "vlan_id", "10", "action", "vlan", "modify", "id", "10",
                      "priority", "5"], ns=ctx.ns("h4"), check=False)
    if not marker.ok:
        ctx.run(["tc", "qdisc", "del", "dev", "eth0", "clsact"], ns=ctx.ns("h4"), check=False)
        return CheckResult("vlan_priority_pcp", "L2", "802.1p 优先级（PCP）重写与透传",
                           True, "内核不支持 vlan modify 动作，跳过 PCP 重写验证",
                           {"skipped": True, "error": marker.stderr.strip()[:200]},
                           skipped=True)

    def action() -> None:
        ctx.ping("h1", "10.10.10.14", count=3, timeout=2)

    packets = ctx.capture_while("h4", "eth0", action, expr="icmp", count=20, timeout=8)
    h4_mac = ctx.mac("h4")
    egress = [p for p in packets if p.eth and p.eth.vlan and p.eth.src == h4_mac]
    ctx.run(["tc", "qdisc", "del", "dev", "eth0", "clsact"], ns=ctx.ns("h4"), check=False)
    expect(bool(egress), "未抓到本机发出的带 802.1Q 标签的报文")
    pcps = [p.eth.vlan.pcp for p in egress]
    expect(set(pcps) == {5},
           f"期望重写后的 PCP=5，实际观察到 {sorted(set(pcps))}（取值 {pcps}）")
    return CheckResult("vlan_priority_pcp", "L2", "802.1p 优先级（PCP）重写与透传", True,
                       f"trunk 上 PCP 被重写为 {sorted(set(pcps))}", {"pcps": pcps})


@registry.check("L2", "port_state", "交换机端口状态与转发能力")
def port_state(ctx: Context) -> CheckResult:
    """交换机各接入口应为转发状态（无生成树阻塞）。"""
    out = ctx.run(["bridge", "link", "show"], ns=_switch(ctx)).stdout
    details: dict = {}
    blocked: list[str] = []
    for host in ctx.topo.hosts:
        port = f"p-{host.suffix}"
        m = re.search(rf"^(\d+:\s*{re.escape(port)}:.*)$", out, re.M)
        state = m.group(1).strip() if m else ""
        details[port] = state
        if "disabled" in state or "blocked" in state:
            blocked.append(port)
    expect(not blocked, f"以下端口处于阻塞状态: {blocked}")
    expect(len(details) == len(ctx.topo.hosts),
           f"交换机端口数不符：期望 {len(ctx.topo.hosts)}，实际 {len(details)}")
    return CheckResult("port_state", "L2", "交换机端口状态与转发能力", True,
                       f"{len(details)} 个接入口均处于转发状态", details)


@registry.check("L2", "stp_state", "生成树协议状态")
def stp_state(ctx: Context) -> CheckResult:
    """校验交换机的 STP 配置（默认关闭以保证测试确定性）。"""
    out = ctx.run(["ip", "-d", "link", "show", BRIDGE], ns=_switch(ctx)).stdout
    m = re.search(r"stp_state (\d)", out)
    stp_state = int(m.group(1)) if m else -1
    details = {"stp_state": stp_state, "raw": out.strip()[:400]}
    if stp_state == 0:
        return CheckResult("stp_state", "L2", "生成树协议状态", True,
                           "STP 已关闭（实验默认，拓扑无环路）", details)
    expect(stp_state in (1, 2), f"STP 状态异常: {stp_state}")
    ports = ctx.run(["bridge", "link", "show"], ns=_switch(ctx)).stdout
    expect("blocking" not in ports, "STP 阻塞了部分端口，测试拓扑应无环路")
    return CheckResult("stp_state", "L2", "生成树协议状态", True,
                       f"STP 处于运行状态（stp_state={stp_state}）", details)
