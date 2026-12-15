"""三层（IP / 路由）检查项。

覆盖：
  * 网关可达性、跨 VLAN 路由、默认路由
  * TTL 逐跳递减与路径跳数
  * 路由器 ARP 表、转发开关
  * 静态路由下发与生效
  * MTU 一致性
"""

from __future__ import annotations

import re

from .base import CheckResult, Context, expect, registry

RT = "rt"


@registry.check("L3", "gateway_reach", "各 VLAN 网关可达性")
def gateway_reach(ctx: Context) -> CheckResult:
    """每个接入主机都应能 ping 通本 VLAN 的网关。"""
    details: dict = {}
    for host in ctx.topo.hosts:
        if not host.gateway:
            continue
        vlan = ctx.topo.vlan(host.vlan)
        res = ctx.ping(host.suffix, vlan.gateway, count=3, timeout=2)
        expect(res["ok"], f"{host.suffix} 无法访问网关 {vlan.gateway}: {res['raw']}")
        details[host.suffix] = {"gateway": vlan.gateway, "rtt": res["rtt"]}
    expect(bool(details), "没有可用的网关测试点")
    return CheckResult("gateway_reach", "L3", "各 VLAN 网关可达性", True,
                       f"{len(details)} 个主机均可达本 VLAN 网关", details)


@registry.check("L3", "inter_vlan_route", "跨 VLAN 三层路由")
def inter_vlan_route(ctx: Context) -> CheckResult:
    """VLAN10 的主机应能通过路由器访问 VLAN20 的主机。"""
    h1, h2 = ctx.topo.host("h1"), ctx.topo.host("h2")
    res = ctx.ping("h1", h2.address, count=4, timeout=2)
    expect(res["ok"], f"跨 VLAN 路由失败：h1 -> {h2.address}: {res['raw']}")
    expect(res["rtt"] is not None, "未取得往返时延")
    return CheckResult("inter_vlan_route", "L3", "跨 VLAN 三层路由", True,
                       f"h1 -> h2 跨 VLAN 互通，RTT≈{res['rtt']}ms",
                       {"target": h2.address, "rtt": res["rtt"], "loss": res["loss"]})


@registry.check("L3", "default_route", "默认路由与跨边界访问")
def default_route(ctx: Context) -> CheckResult:
    """内网主机通过默认路由访问外部网段（经路由器 + 防火墙）。"""
    ext = ctx.topo.external_host.address
    res = ctx.ping("h1", ext, count=4, timeout=2)
    expect(res["ok"], f"默认路由不通：h1 -> {ext}: {res['raw']}")
    route = ctx.route("h1")
    expect("default" in route, f"h1 缺少默认路由:\n{route}")
    return CheckResult("default_route", "L3", "默认路由与跨边界访问", True,
                       f"h1 经默认路由可达外部网段 {ext}", {"route": route.strip()})


@registry.check("L3", "ttl_decrement", "TTL 逐跳递减")
def ttl_decrement(ctx: Context) -> CheckResult:
    """跨一跳转发时，ICMP 回显的 TTL 应递减 1。"""
    h2 = ctx.topo.host("h2")

    def action() -> None:
        ctx.ping("h1", h2.address, count=2, timeout=2)

    packets = ctx.capture_while("h1", "eth0", action, expr="icmp", count=20, timeout=8)
    ttls = [(p.ip.src, p.ip.dst, p.ip.ttl, p.icmp.is_reply)
            for p in packets if p.ip and p.icmp]
    expect(bool(ttls), "未抓到 ICMP 报文")
    req = [t for t in ttls if not t[3]]
    rep = [t for t in ttls if t[3]]
    expect(bool(req) and bool(rep), f"ICMP 报文不完整（请求 {len(req)} / 应答 {len(rep)}）")
    expect(req[0][2] == 64, f"发起方 TTL 异常: {req[0][2]}（期望 64）")
    expect(rep[0][2] == 63,
           f"应答 TTL 未按跳递减: 请求 TTL={req[0][2]}, 应答 TTL={rep[0][2]}（期望 63）")
    return CheckResult("ttl_decrement", "L3", "TTL 逐跳递减", True,
                       f"请求 TTL={req[0][2]} → 应答 TTL={rep[0][2]}（经 1 跳）",
                       {"request": req[0], "reply": rep[0]})


@registry.check("L3", "path_hop_count", "到目标网络的路径跳数")
def path_hop_count(ctx: Context) -> CheckResult:
    """用 TTL 受限的 ping 逐跳探测路径。"""
    ext = ctx.topo.external_host.address
    hops: list[dict] = []
    reached = None
    for ttl in range(1, 6):
        res = ctx.run(["ping", "-c", "1", "-W", "1", "-t", str(ttl), ext],
                      ns=ctx.ns("h1"), timeout=8)
        text = res.stdout
        m = re.search(r"From (\S+) icmp_seq", text)
        if "Time to live exceeded" in text or "ttl exceeded" in text:
            hops.append({"ttl": ttl, "hop": m.group(1) if m else "?", "type": "exceeded"})
        elif res.ok:
            hops.append({"ttl": ttl, "hop": ext, "type": "reachable"})
            reached = ttl
            break
        else:
            hops.append({"ttl": ttl, "hop": "?", "type": "timeout"})
    expect(reached is not None, f"在 5 跳内未能到达 {ext}: {hops}")
    expect(reached >= 2, f"到 {ext} 的跳数为 {reached}，应至少经过路由器与防火墙两跳")
    first = hops[0].get("hop")
    gw = ctx.topo.vlan(10).gateway
    expect(first == gw, f"第一跳应为网关 {gw}，实际为 {first}")
    return CheckResult("path_hop_count", "L3", "到目标网络的路径跳数", True,
                       f"到 {ext} 共 {reached} 跳，第一跳为网关 {gw}", {"hops": hops})


@registry.check("L3", "router_arp_table", "路由器 ARP 表项")
def router_arp_table(ctx: Context) -> CheckResult:
    """路由器应学习到各 VLAN 网关的对端 MAC。"""
    for host in ctx.topo.hosts:
        if host.gateway:
            ctx.ping(host.suffix, host.gateway, count=1, timeout=1)
    table = ctx.run(["ip", "neigh", "show"], ns=ctx.ns(RT)).stdout
    lines = [ln.strip() for ln in table.splitlines() if ln.strip()]
    learned = [ln for ln in lines if "FAILED" not in ln]
    expect(bool(learned), "路由器 ARP 表为空")
    expect(any("10.10.10.1" in ln for ln in lines),
           f"路由器 ARP 表缺少 VLAN10 网关表项:\n" + "\n".join(lines))
    return CheckResult("router_arp_table", "L3", "路由器 ARP 表项", True,
                       f"路由器 ARP 表有 {len(learned)} 条有效表项",
                       {"entries": lines})


@registry.check("L3", "forwarding_enabled", "三层转发开关")
def forwarding_enabled(ctx: Context) -> CheckResult:
    """路由器与防火墙必须开启 IP 转发。"""
    details: dict = {}
    for suffix in (RT, "fw"):
        value = ctx.sysctl(suffix, "net.ipv4.ip_forward")
        details[suffix] = value
        expect(value == "1", f"{suffix} 未开启 IP 转发 (net.ipv4.ip_forward={value})")
    return CheckResult("forwarding_enabled", "L3", "三层转发开关", True,
                       "路由器与防火墙均已开启 IP 转发", details)


@registry.check("L3", "static_route", "静态路由下发与生效")
def static_route(ctx: Context) -> CheckResult:
    """在主机上下发一条静态路由并验证其生效。"""
    dmz = ctx.topo.dmz_server.address
    gw = ctx.topo.vlan(10).gateway
    ctx.run(["ip", "route", "replace", "10.10.50.0/24", "via", gw, "dev", "eth0"],
            ns=ctx.ns("h1"))
    try:
        res = ctx.ping("h1", dmz, count=3, timeout=2)
        expect(res["ok"], f"静态路由生效验证失败：h1 -> {dmz}: {res['raw']}")
        table = ctx.route("h1")
    finally:
        ctx.run(["ip", "route", "del", "10.10.50.0/24"], ns=ctx.ns("h1"), check=False)
    expect("10.10.50.0/24" in table, "静态路由未出现在路由表中")
    return CheckResult("static_route", "L3", "静态路由下发与生效", True,
                       f"静态路由 10.10.50.0/24 via {gw} 生效并可达 {dmz}",
                       {"route_table": table.strip()})


@registry.check("L3", "mtu_consistency", "MTU 一致性")
def mtu_consistency(ctx: Context) -> CheckResult:
    """链路上各接口 MTU 应一致（默认 1500）。"""
    details: dict = {}
    mismatched: list[str] = []
    for suffix, iface in (("h1", "eth0"), ("h2", "eth0"), ("h3", "eth0"),
                          ("h4", "eth0.10"), ("dual", "eth0.10"),
                          ("dualsub", "eth0.10"), (RT, "rt-v10"),
                          ("fw", "fw0"), ("srv", "eth0"), ("ext", "eth0")):
        out = ctx.run(["ip", "link", "show", iface], ns=ctx.ns(suffix)).stdout
        m = re.search(r"mtu (\d+)", out)
        mtu = int(m.group(1)) if m else -1
        details[f"{suffix}/{iface}"] = mtu
        if mtu != 1500:
            mismatched.append(f"{suffix}/{iface}={mtu}")
    expect(not mismatched, f"以下接口 MTU 与 1500 不一致: {mismatched}")
    return CheckResult("mtu_consistency", "L3", "MTU 一致性", True,
                       f"{len(details)} 个接口 MTU 均为 1500", details)
