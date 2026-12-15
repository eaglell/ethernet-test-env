"""单网卡 + 单 VLAN 子接口 + 两个**不同网段** IP 的行为验证。

实验主机 ``etl-dualsub``：``eth0``（网卡）→ ``eth0.10``（VLAN 10 子接口）
→ 同时配置 ``10.10.10.31/24``（VLAN10 网段）与 ``10.10.30.31/24``（VLAN30 网段）。

与 :mod:`ethlab.checks.dual_ip`（两个 IP 在**同一网段**）不同，本模块回答的是
"第二个 IP 换到另一个网段以后会怎样"。实测结论：

==========================  =====================================================
现象                          结论 / 风险
==========================  =====================================================
两个网段的直连路由            同一接口上并存两条直连路由，各自带 preferred source
源地址选择                    按**目的网段**选：目的在哪个网段就用那个网段的地址
                              （即使它是第二个添加的地址，也照样被选中）
主动 ARP 请求                 源协议地址 = 目标网段的地址，但请求仍发在 VLAN10 域里
跨网段可达性                  **双向不可达**：二层广播域与 IP 网段不匹配
第二个地址的掩码写错          /32 会让该网段直连路由消失，源地址"漂移"到第一个地址
服务绑定在跨网段 IP 上          网络上**任何主机都连不上**（不是绑定问题，是路由不通）
==========================  =====================================================
"""

from __future__ import annotations

import ipaddress
import os
import re
import shutil
import tempfile
import time

from .. import services as svc
from .base import CheckResult, Context, expect, registry

DUALSUB = "dualsub"
SW = "sw"
PEER_V10 = "h1"      # VLAN10 对照主机
PEER_V30 = "h3"      # VLAN30 对照主机（第二个 IP 所属网段的真实成员）


def _dualsub(ctx: Context) -> tuple:
    """返回 (主机, [(ip, cidr), ...][首选在前], 子接口名)。"""
    host = ctx.topo.host(DUALSUB)
    addrs = [(a.split("/")[0], a) for vid, a in host.trunk_ips if vid == host.vlan]
    iface = f"eth0.{host.vlan}"
    return host, addrs, iface


def _require_two(addrs: list) -> CheckResult | None:
    if len(addrs) < 2:
        return CheckResult("dual_subnet", "L3", "单子接口跨网段双 IP", True,
                           "拓扑未配置跨网段双 IP 主机，跳过", {"skipped": True}, skipped=True)
    return None


def _net_of(cidr: str) -> str:
    return str(ipaddress.ip_network(cidr, strict=False))


def _route_get(ctx: Context, dst: str) -> str:
    res = ctx.run(["ip", "route", "get", dst], ns=ctx.ns(DUALSUB))
    return res.stdout.strip()


def _src_of(route: str) -> str:
    m = re.search(r"\bsrc (\S+)", route)
    return m.group(1) if m else ""


# --------------------------------------------------------------------- #
# 二层：ARP 与广播域
# --------------------------------------------------------------------- #
@registry.check("L2", "dual_subnet_arp_source", "跨网段 ARP 请求的源地址与 VLAN 标签")
def dual_subnet_arp_source(ctx: Context) -> CheckResult:
    """目标在另一个网段时，ARP 请求用**那个网段的地址**做源，却仍发在原 VLAN 域内。"""
    host, addrs, iface = _dualsub(ctx)
    skip = _require_two(addrs)
    if skip:
        return skip
    secondary = addrs[1][0]
    peer = ctx.topo.host(PEER_V30)
    ctx.run(["ip", "neigh", "flush", "all"], ns=ctx.ns(DUALSUB))

    def action() -> None:
        ctx.ping(DUALSUB, peer.address, count=1, timeout=1)

    # 在交换机的 trunk 端口上抓包：既能看 ARP 内容，也能看 802.1Q 标签
    packets = ctx.capture_while(SW, "p-dualsub", action, expr="arp", count=10, timeout=8)
    reqs = [p for p in packets if p.arp and p.arp["op"] == 1
            and p.arp["target_ip"] == peer.address]
    expect(bool(reqs), f"未在交换机端口 p-dualsub 抓到针对 {peer.address} 的 ARP 请求")
    senders = sorted({p.arp["sender_ip"] for p in reqs})
    expect(senders == [secondary],
           f"ARP 请求的源协议地址为 {senders}，期望目标网段的地址 {secondary}"
           "（内核按目的网段选择源地址）")
    vids = sorted({p.eth.vlan.vid for p in reqs if p.eth and p.eth.vlan})
    expect(vids == [host.vlan],
           f"该 ARP 请求所在 VLAN 为 {vids}，期望 {host.vlan}——"
           "二层广播域与 IP 网段不匹配")
    return CheckResult("dual_subnet_arp_source", "L2", "跨网段 ARP 请求的源地址与 VLAN 标签",
                       True,
                       f"ARP 请求以 {secondary} 为源地址，却发在 VLAN{host.vlan} 广播域内",
                       {"arp_source": senders[0], "target": peer.address, "vlan_ids": vids})


@registry.check("L2", "dual_subnet_broadcast_boundary", "跨网段广播不进入目标 VLAN 广播域")
def dual_subnet_broadcast_boundary(ctx: Context) -> CheckResult:
    """为另一个网段发起的广播，不应出现在该网段所属 VLAN 的接入端口上。"""
    host, addrs, iface = _dualsub(ctx)
    skip = _require_two(addrs)
    if skip:
        return skip
    secondary = addrs[1][0]
    peer = ctx.topo.host(PEER_V30)
    ctx.run(["ip", "neigh", "flush", "all"], ns=ctx.ns(DUALSUB))

    def action() -> None:
        ctx.ping(DUALSUB, peer.address, count=1, timeout=1)

    packets = ctx.capture_while(SW, "p-h3", action, expr="arp", count=20, timeout=8)
    leaked = [p for p in packets if p.arp
              and (p.arp["target_ip"] == peer.address or p.arp["sender_ip"] == secondary)]
    expect(not leaked,
           f"VLAN30 接入口 p-h3 出现了本不属于该广播域的 ARP（{len(leaked)} 帧）: {leaked}")
    return CheckResult("dual_subnet_broadcast_boundary", "L2",
                       "跨网段广播不进入目标 VLAN 广播域", True,
                       f"VLAN30 端口未收到相关 ARP（抓包 {len(packets)} 帧）",
                       {"captured": len(packets), "leaked": len(leaked)})


# --------------------------------------------------------------------- #
# 三层：路由与源地址选择
# --------------------------------------------------------------------- #
@registry.check("L3", "dual_subnet_connected_routes", "同一子接口上的两条直连路由")
def dual_subnet_connected_routes(ctx: Context) -> CheckResult:
    """两个网段的直连路由挂在同一个子接口上，各自带自己的 preferred source。"""
    host, addrs, iface = _dualsub(ctx)
    skip = _require_two(addrs)
    if skip:
        return skip
    (p_ip, p_cidr), (s_ip, s_cidr) = addrs[0], addrs[1]
    route = ctx.route(DUALSUB)
    p_net, s_net = _net_of(p_cidr), _net_of(s_cidr)
    expect(re.search(rf"{re.escape(p_net)} dev {re.escape(iface)}.*src {re.escape(p_ip)}",
                     route) is not None,
           f"路由表中缺少 {p_net} 的直连路由（期望 src {p_ip}）:\n{route}")
    expect(re.search(rf"{re.escape(s_net)} dev {re.escape(iface)}.*src {re.escape(s_ip)}",
                     route) is not None,
           f"路由表中缺少 {s_net} 的直连路由（期望 src {s_ip}）:\n{route}")
    # 两个不同网段的地址都不标记 secondary（只有同网段的后加地址才是 secondary）
    addr_out = ctx.run(["ip", "addr", "show", "dev", iface], ns=ctx.ns(DUALSUB)).stdout
    lines = [ln.strip() for ln in addr_out.splitlines() if f"inet {s_ip}/" in ln]
    expect(bool(lines), f"{iface} 上找不到第二个地址 {s_ip}:\n{addr_out}")
    expect("secondary" not in lines[0],
           f"{s_ip} 属于不同网段，不应被标记为 secondary: {lines[0]}")
    return CheckResult("dual_subnet_connected_routes", "L3", "同一子接口上的两条直连路由",
                       True,
                       f"{p_net} 与 {s_net} 的直连路由均挂在 {iface} 上，"
                       f"preferred source 分别为 {p_ip} / {s_ip}",
                       {"route_table": route.strip(), "secondary_line": lines[0]})


@registry.check("L3", "dual_subnet_source_selection", "源地址按目的网段选择")
def dual_subnet_source_selection(ctx: Context) -> CheckResult:
    """目的在哪个网段就用那个网段的地址作为源——第二个地址同样会被选中。"""
    host, addrs, iface = _dualsub(ctx)
    skip = _require_two(addrs)
    if skip:
        return skip
    (p_ip, _), (s_ip, _) = addrs[0], addrs[1]
    peer30 = ctx.topo.host(PEER_V30)
    gw = ctx.topo.vlan(host.vlan).gateway
    ext = ctx.topo.external_host.address

    route_v30 = _route_get(ctx, peer30.address)
    src_v30 = _src_of(route_v30)
    expect(src_v30 == s_ip,
           f"到 {peer30.address} 的源地址为 {src_v30 or '未指定'}，期望 {s_ip}")

    route_gw = _route_get(ctx, gw)
    src_gw = _src_of(route_gw)
    expect(src_gw == p_ip, f"到网关 {gw} 的源地址为 {src_gw or '未指定'}，期望 {p_ip}")

    route_ext = _route_get(ctx, ext)
    src_ext = _src_of(route_ext)
    expect(src_ext == p_ip, f"到外部 {ext} 的源地址为 {src_ext or '未指定'}，期望 {p_ip}")

    # 抓包佐证：出站 ICMP 的真实源地址
    def action() -> None:
        ctx.ping(DUALSUB, gw, count=3, timeout=2)

    packets = ctx.capture_while(DUALSUB, iface, action, expr="icmp", count=10, timeout=8)
    sources = sorted({p.ip.src for p in packets if p.ip and p.icmp and not p.icmp.is_reply})
    expect(sources == [p_ip],
           f"抓包看到的出站 ICMP 源地址为 {sources}，期望 {p_ip}")
    return CheckResult("dual_subnet_source_selection", "L3", "源地址按目的网段选择", True,
                       f"目的在 {s_ip} 所在网段时用 {s_ip}，其余目的用 {p_ip}",
                       {"to_v30": route_v30, "to_gateway": route_gw, "to_external": route_ext,
                        "captured_sources": sources})


@registry.check("L3", "dual_subnet_unreachable", "二层域不匹配导致的跨网段不可达")
def dual_subnet_unreachable(ctx: Context) -> CheckResult:
    """第二个 IP 虽在路由表里，但二层广播域不匹配，双向都不可达。"""
    host, addrs, iface = _dualsub(ctx)
    skip = _require_two(addrs)
    if skip:
        return skip
    (p_ip, _), (s_ip, _) = addrs[0], addrs[1]
    peer10 = ctx.topo.host(PEER_V10)
    peer30 = ctx.topo.host(PEER_V30)
    ext = ctx.topo.external_host.address

    cases = [
        (DUALSUB, peer30.address, "双 IP 主机 → 同网段但异 VLAN 的主机"),
        (PEER_V30, s_ip, "VLAN30 主机 → 第二个 IP"),
        (PEER_V10, s_ip, "VLAN10 主机 → 第二个 IP"),
        (PEER_V30, p_ip, "VLAN30 主机 → 第一个 IP（回包需 ARP 同网段对端）"),
    ]
    results: dict = {}
    for src, dst, desc in cases:
        res = ctx.ping(src, dst, count=2, timeout=1)
        results[f"{src}->{dst}"] = {"desc": desc, "ok": res["ok"], "loss": res["loss"]}
        expect(not res["ok"],
               f"{desc}：{src} -> {dst} 竟然可达（期望不可达）: {res['raw'][-200:]}")
    # 对照组：接口本身与默认路由完全正常
    res_ok = ctx.ping(DUALSUB, peer10.address, count=3, timeout=2)
    expect(res_ok["ok"], f"对照组失败：{DUALSUB} -> {peer10.address} 不通: {res_ok['raw']}")
    res_ext = ctx.ping(DUALSUB, ext, count=3, timeout=2)
    expect(res_ext["ok"], f"对照组失败：{DUALSUB} -> {ext} 不通: {res_ext['raw']}")
    neigh = ctx.neighbours(DUALSUB)
    return CheckResult("dual_subnet_unreachable", "L3", "二层域不匹配导致的跨网段不可达",
                       True,
                       f"4 个跨网段方向全部不可达；同 VLAN 与默认路由正常",
                       {"cases": results, "neighbours": neigh,
                        "control": {"same_vlan": res_ok["ok"], "external": res_ext["ok"]}})


@registry.check("L3", "dual_subnet_mask_trap", "第二个 IP 掩码写错的陷阱")
def dual_subnet_mask_trap(ctx: Context) -> CheckResult:
    """/32 会让该网段直连路由消失，源地址"漂移"到第一个地址；重复添加会产生两条记录。"""
    host, addrs, iface = _dualsub(ctx)
    skip = _require_two(addrs)
    if skip:
        return skip
    (p_ip, p_cidr), (s_ip, s_cidr) = addrs[0], addrs[1]
    peer30 = ctx.topo.host(PEER_V30)
    s_net = _net_of(s_cidr)
    addr_out = lambda: ctx.run(["ip", "addr", "show", "dev", iface],
                                ns=ctx.ns(DUALSUB)).stdout

    # 现象一：同一 IP 用不同掩码重复添加 → 两条地址记录并存
    ctx.run(["ip", "addr", "add", f"{s_ip}/32", "dev", iface], ns=ctx.ns(DUALSUB),
            check=False)
    try:
        lines = [ln.strip() for ln in addr_out().splitlines() if f"inet {s_ip}/" in ln]
        expect(len(lines) == 2,
               f"期望出现 2 条 {s_ip} 的地址记录（/24 与 /32 并存），实际 {len(lines)} 条: {lines}")
    finally:
        ctx.run(["ip", "addr", "del", f"{s_ip}/32", "dev", iface],
                ns=ctx.ns(DUALSUB), check=False)

    # 现象二：把第二个地址改成 /32 → 该网段直连路由消失，源地址漂移
    ctx.run(["ip", "addr", "del", s_cidr, "dev", iface], ns=ctx.ns(DUALSUB))
    ctx.run(["ip", "addr", "add", f"{s_ip}/32", "dev", iface], ns=ctx.ns(DUALSUB))
    try:
        route = ctx.route(DUALSUB)
        expect(s_net not in route,
               f"/32 地址不应生成 {s_net} 的直连路由:\n{route}")
        route_get = _route_get(ctx, peer30.address)
        src = _src_of(route_get)
        expect(src == p_ip,
               f"掩码写错后到 {peer30.address} 的源地址漂移为 {src or '未指定'}，"
               f"期望 {p_ip}（流量改走默认路由）")
        expect("via" in route_get,
               f"掩码写错后到 {peer30.address} 应改走默认路由: {route_get}")
    finally:
        ctx.run(["ip", "addr", "del", f"{s_ip}/32", "dev", iface],
                ns=ctx.ns(DUALSUB), check=False)
        ctx.run(["ip", "addr", "add", s_cidr, "dev", iface], ns=ctx.ns(DUALSUB))
    route = ctx.route(DUALSUB)
    expect(s_net in route, f"复原失败：{s_net} 的直连路由未恢复:\n{route}")
    return CheckResult("dual_subnet_mask_trap", "L3", "第二个 IP 掩码写错的陷阱", True,
                       f"/32 使 {s_net} 直连路由消失、源地址漂移到 {p_ip}；"
                       f"同 IP 不同掩码并存会产生两条地址记录；已复原",
                       {"route_after_restore": route.strip(), "drifted_source": p_ip})


# --------------------------------------------------------------------- #
# 四层：服务绑定语义
# --------------------------------------------------------------------- #
@registry.check("L4", "dual_subnet_bind_semantics", "跨网段 IP 上的服务绑定语义")
def dual_subnet_bind_semantics(ctx: Context) -> CheckResult:
    """绑定在第二个 IP 上的服务，网络上任何主机都连不上——问题不在绑定而在路由。"""
    import ethlab

    host, addrs, iface = _dualsub(ctx)
    skip = _require_two(addrs)
    if skip:
        return skip
    (p_ip, _), (s_ip, _) = addrs[0], addrs[1]
    pkg_root = os.path.dirname(os.path.dirname(os.path.abspath(ethlab.__file__)))
    state = tempfile.mkdtemp(prefix="ethlab-dualsub-")
    port = 8082
    stages: dict = {}

    def listening(addr: str, attempts: int = 30) -> bool:
        """等待服务在指定地址上就绪。"""
        for _ in range(attempts):
            out = ctx.run(["ss", "-ltn"], ns=ctx.ns(DUALSUB)).stdout
            if f"{addr}:{port}" in out:
                return True
            time.sleep(0.2)
        return False

    try:
        # 阶段一：绑定在第二个（跨网段）IP 上
        svc.start_services(state, ctx.ns(DUALSUB), pkg_root,
                           (svc.Service("tcp", port, "http", "bind-second", s_ip),))
        expect(listening(s_ip), f"绑定 {s_ip} 的服务未就绪")
        r10 = ctx.tcp_connect(PEER_V10, s_ip, port, timeout=2)
        r30 = ctx.tcp_connect(PEER_V30, s_ip, port, timeout=2)
        expect(not r10.get("ok"),
               f"VLAN10 主机竟然连上了绑定在 {s_ip} 的服务: {r10}")
        expect(not r30.get("ok"),
               f"VLAN30 主机竟然连上了绑定在 {s_ip} 的服务: {r30}")
        stages["bound_second"] = {"vlan10": r10.get("error"), "vlan30": r30.get("error")}
        svc.stop_services(state)
        time.sleep(0.8)

        # 阶段二：绑定 0.0.0.0 —— 第一个 IP 可用，第二个 IP 依旧不通
        svc.start_services(state, ctx.ns(DUALSUB), pkg_root,
                           (svc.Service("tcp", port, "http", "bind-any"),))
        expect(listening("0.0.0.0"), "绑定 0.0.0.0 的服务未就绪")
        r_first = ctx.http_get(PEER_V10, p_ip, port)
        expect(r_first.get("ok"),
               f"绑定 0.0.0.0 后访问 {p_ip}:{port} 失败: {r_first.get('error')}")
        expect(f"local={p_ip}" in r_first.get("body", ""),
               f"服务端看到的本地地址不是 {p_ip}:\n{r_first.get('body')}")
        r_second = ctx.tcp_connect(PEER_V10, s_ip, port, timeout=2)
        expect(not r_second.get("ok"),
               f"绑定 0.0.0.0 后 {s_ip} 竟可连接: {r_second}")
        stages["bound_any"] = {"first": "ok", "second": r_second.get("error")}
    finally:
        svc.stop_services(state)
        shutil.rmtree(state, ignore_errors=True)

    return CheckResult("dual_subnet_bind_semantics", "L4", "跨网段 IP 上的服务绑定语义",
                       True,
                       f"绑定 {s_ip} 的服务网络侧完全不可达；绑定 0.0.0.0 时仅 {p_ip} 可用",
                       stages)
