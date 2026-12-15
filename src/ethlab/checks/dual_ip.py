"""单网卡 + 单 VLAN 子接口配置多个 IP 的行为验证。

实验主机 ``etl-dual``：``eth0``（网卡）→ ``eth0.10``（VLAN 子接口）
→ 同时配置 ``10.10.10.21/24``（首选地址 primary）与 ``10.10.10.22/24``（次要地址 secondary）。

这组用例回答"一个 VLAN 子接口配两个 IP 会有什么问题"：

==========================  =====================================================
现象                          结论 / 风险
==========================  =====================================================
主动 ARP 请求的源地址         永远是**首选地址**，与业务实际想用哪个 IP 无关
主动出站新建连接的源地址       永远是**首选地址**（除非路由/策略路由显式指定 ``src``）
被动访问的回包源地址           = 连接的目的地址（两个 IP 都能正常应答，无问题）
服务绑定语义                  绑具体 IP 只有该 IP 可达；绑 0.0.0.0 两个 IP 都可达
第二个 IP 换网段              掩码必须写对（/32 不生成子网路由），且该网段必须有网关
==========================  =====================================================
"""

from __future__ import annotations

import os
import re
import shutil
import tempfile
import time

from .. import services as svc
from .base import CheckResult, Context, expect, registry

DUAL = "dual"
PEER_SAME_VLAN = "h1"      # 同 VLAN 对照主机
PEER_ROUTED = "h2"         # 跨 VLAN 对照主机


def _dual(ctx: Context) -> tuple:
    """返回 (主机, 同一子接口上的地址列表[首选在前])。"""
    host = ctx.topo.host(DUAL)
    addrs = [a.split("/")[0] for vid, a in host.trunk_ips if vid == host.vlan]
    iface = f"eth0.{host.vlan}"
    return host, addrs, iface


def _primary(addrs: list[str]) -> str:
    return addrs[0]


def _secondary(addrs: list[str]) -> str:
    return addrs[1]


def _require_two(addrs: list[str]) -> CheckResult | None:
    if len(addrs) < 2:
        return CheckResult("dual_ip", "L3", "单子接口双 IP", True,
                           "拓扑未配置双 IP 主机，跳过", {"skipped": True}, skipped=True)
    return None


# --------------------------------------------------------------------- #
# 二层：ARP 行为
# --------------------------------------------------------------------- #
@registry.check("L2", "dual_ip_arp_reply", "双 IP 的 ARP 应答与 MAC 一致性")
def dual_ip_arp_reply(ctx: Context) -> CheckResult:
    """对端应能解析两个 IP，且 ARP 应答的源地址与被请求地址一一对应、MAC 相同。"""
    host, addrs, iface = _dual(ctx)
    skip = _require_two(addrs)
    if skip:
        return skip
    peer = ctx.topo.host(PEER_SAME_VLAN)
    mac = ctx.mac(DUAL)

    def action() -> None:
        ctx.run(["ip", "neigh", "flush", "all"], ns=ctx.ns(peer.suffix))
        for addr in addrs:
            ctx.ping(peer.suffix, addr, count=2, timeout=2)

    packets = ctx.capture_while(DUAL, "eth0", action, expr="arp", count=40, timeout=10)
    replies = {p.arp["sender_ip"]: p.arp["sender_mac"]
               for p in packets if p.arp and p.arp["op"] == 2}
    missing = [a for a in addrs if a not in replies]
    expect(not missing, f"ARP 应答缺少 {missing}，实际应答的地址: {sorted(replies)}")
    macs = {replies[a] for a in addrs if a in replies}
    expect(macs == {mac},
           f"两个 IP 的 MAC 应答不一致: {macs}（期望 {mac}）")
    neigh = ctx.neighbours(peer.suffix)
    resolved = [ln.strip() for ln in neigh if any(a in ln for a in addrs)]
    expect(len(resolved) >= len(addrs),
           f"对端邻居表缺少双 IP 表项:\n" + "\n".join(neigh))
    return CheckResult("dual_ip_arp_reply", "L2", "双 IP 的 ARP 应答与 MAC 一致性", True,
                       f"{len(addrs)} 个地址均可解析，MAC 一致（{mac}）",
                       {"arp_replies": replies, "neighbours": resolved})


@registry.check("L2", "dual_ip_arp_request_source", "主动 ARP 请求的源地址选择")
def dual_ip_arp_request_source(ctx: Context) -> CheckResult:
    """主机主动发 ARP 时，请求里的源协议地址固定为首选地址（与业务意图无关）。"""
    host, addrs, iface = _dual(ctx)
    skip = _require_two(addrs)
    if skip:
        return skip
    gw = host.gateway
    expect(bool(gw), "双 IP 主机未配置网关")
    primary = _primary(addrs)
    ctx.run(["ip", "neigh", "flush", "all"], ns=ctx.ns(DUAL))

    def action() -> None:
        ctx.ping(DUAL, gw, count=2, timeout=2)

    packets = ctx.capture_while(DUAL, "eth0", action, expr="arp", count=30, timeout=8)
    reqs = [p for p in packets if p.arp and p.arp["op"] == 1 and p.arp["target_ip"] == gw]
    expect(bool(reqs), "未抓到去往网关的 ARP 请求")
    senders = {p.arp["sender_ip"] for p in reqs}
    expect(senders == {primary},
           f"主动 ARP 的源协议地址为 {sorted(senders)}，期望固定为首选地址 {primary}")
    return CheckResult("dual_ip_arp_request_source", "L2", "主动 ARP 请求的源地址选择", True,
                       f"主动 ARP 源地址固定为首选地址 {primary}（风险点：与业务意图无关）",
                       {"arp_request_sources": sorted(senders), "target": gw})


# --------------------------------------------------------------------- #
# 三层：源地址选择与路由
# --------------------------------------------------------------------- #
@registry.check("L3", "dual_ip_primary_secondary", "首选/次要地址关系")
def dual_ip_primary_secondary(ctx: Context) -> CheckResult:
    """确认内核把第一个地址标记为首选、后续地址标记为 secondary。"""
    host, addrs, iface = _dual(ctx)
    skip = _require_two(addrs)
    if skip:
        return skip
    primary, secondary = _primary(addrs), _secondary(addrs)
    out = ctx.run(["ip", "addr", "show", "dev", iface], ns=ctx.ns(DUAL)).stdout
    primary_line = [ln.strip() for ln in out.splitlines() if f"inet {primary}/" in ln]
    secondary_line = [ln.strip() for ln in out.splitlines() if f"inet {secondary}/" in ln]
    expect(bool(primary_line), f"{iface} 上找不到首选地址 {primary}:\n{out}")
    expect(bool(secondary_line), f"{iface} 上找不到次要地址 {secondary}:\n{out}")
    expect("secondary" in secondary_line[0],
           f"{secondary} 未被内核标记为 secondary: {secondary_line[0]}")
    expect("secondary" not in primary_line[0],
           f"{primary} 不应被标记为 secondary: {primary_line[0]}")
    return CheckResult("dual_ip_primary_secondary", "L3", "首选/次要地址关系", True,
                       f"{primary} 为首选地址，{secondary} 为 secondary",
                       {"primary": primary_line[0], "secondary": secondary_line[0]})


@registry.check("L3", "dual_ip_outbound_source", "主动出站连接的源地址选择")
def dual_ip_outbound_source(ctx: Context) -> CheckResult:
    """新建出站会话的源地址固定为首选地址——这是多 IP 场景最常见的坑。"""
    host, addrs, iface = _dual(ctx)
    skip = _require_two(addrs)
    if skip:
        return skip
    primary = _primary(addrs)
    peer = ctx.topo.host(PEER_ROUTED)

    def action() -> None:
        ctx.ping(DUAL, peer.address, count=3, timeout=2)

    packets = ctx.capture_while(DUAL, iface, action, expr="icmp", count=20, timeout=8)
    sources = {p.ip.src for p in packets if p.ip and p.icmp and not p.icmp.is_reply}
    expect(bool(sources), "未抓到主动出站的 ICMP 报文")
    expect(sources == {primary},
           f"主动出站源地址为 {sorted(sources)}，期望首选地址 {primary}"
           "（新建会话永远选首选地址，除非路由/策略路由显式指定 src）")
    return CheckResult("dual_ip_outbound_source", "L3", "主动出站连接的源地址选择", True,
                       f"主动出站源地址固定为首选地址 {primary}（风险点）",
                       {"outbound_sources": sorted(sources), "target": peer.address})


@registry.check("L3", "dual_ip_inbound_reply_source", "被动访问的回包源地址")
def dual_ip_inbound_reply_source(ctx: Context) -> CheckResult:
    """访问哪个 IP，回包源地址就是哪个 IP——被动应答没有源地址错乱问题。"""
    host, addrs, iface = _dual(ctx)
    skip = _require_two(addrs)
    if skip:
        return skip
    peer = ctx.topo.host(PEER_SAME_VLAN)

    def action() -> None:
        for addr in addrs:
            ctx.ping(peer.suffix, addr, count=2, timeout=2)

    packets = ctx.capture_while(DUAL, iface, action, expr="icmp", count=30, timeout=10)
    replies = {p.ip.src for p in packets if p.ip and p.icmp and p.icmp.is_reply}
    missing = [a for a in addrs if a not in replies]
    expect(not missing, f"回包源地址缺少 {missing}，实际: {sorted(replies)}"
           "（期望访问哪个 IP 就从哪个 IP 应答）")
    return CheckResult("dual_ip_inbound_reply_source", "L3", "被动访问的回包源地址", True,
                       f"回包源地址与被访问地址一一对应: {sorted(replies)}",
                       {"reply_sources": sorted(replies)})


@registry.check("L3", "dual_ip_cross_vlan_route", "双 IP 的跨 VLAN 路由可达性")
def dual_ip_cross_vlan_route(ctx: Context) -> CheckResult:
    """跨 VLAN 访问两个 IP 均可达，路由器邻居表中两个 IP 对应同一 MAC。"""
    host, addrs, iface = _dual(ctx)
    skip = _require_two(addrs)
    if skip:
        return skip
    peer = ctx.topo.host(PEER_ROUTED)
    results = {}
    for addr in addrs:
        res = ctx.ping(peer.suffix, addr, count=3, timeout=2)
        results[addr] = res["ok"]
        expect(res["ok"], f"跨 VLAN 访问 {addr} 失败: {res['raw']}")
    table = ctx.run(["ip", "neigh", "show"], ns=ctx.ns("rt")).stdout
    macs = set()
    for addr in addrs:
        for ln in table.splitlines():
            if addr in ln:
                found = re.findall(r"([0-9a-f:]{17})", ln)
                macs.update(found)
    expect(len(macs) == 1, f"路由器上两个 IP 解析到的 MAC 不一致: {macs}")
    return CheckResult("dual_ip_cross_vlan_route", "L3", "双 IP 的跨 VLAN 路由可达性", True,
                       f"跨 VLAN 访问 {len(addrs)} 个地址均可达，路由器侧 MAC 一致",
                       {"results": results, "router_macs": sorted(macs)})


@registry.check("L3", "dual_ip_src_select_fix", "让出站使用指定源地址的修正方法")
def dual_ip_src_select_fix(ctx: Context) -> CheckResult:
    """默认路由显式指定 ``src`` 后，主动出站源地址随之改变——验证修正手段有效。"""
    host, addrs, iface = _dual(ctx)
    skip = _require_two(addrs)
    if skip:
        return skip
    primary, secondary = _primary(addrs), _secondary(addrs)
    gw = host.gateway
    expect(bool(gw), "双 IP 主机未配置网关")
    peer = ctx.topo.host(PEER_ROUTED)

    ctx.run(["ip", "route", "replace", "default", "via", gw, "dev", iface,
             "src", secondary], ns=ctx.ns(DUAL))
    try:
        def action() -> None:
            ctx.ping(DUAL, peer.address, count=3, timeout=2)

        packets = ctx.capture_while(DUAL, iface, action, expr="icmp", count=20, timeout=8)
        sources = {p.ip.src for p in packets if p.ip and p.icmp and not p.icmp.is_reply}
        expect(sources == {secondary},
               f"显式指定 src 后出站源地址仍为 {sorted(sources)}，期望 {secondary}")
    finally:
        ctx.run(["ip", "route", "del", "default"], ns=ctx.ns(DUAL), check=False)
        ctx.run(["ip", "route", "add", "default", "via", gw, "dev", iface],
                ns=ctx.ns(DUAL), check=False)
    route = ctx.route(DUAL)
    expect("default" in route, f"恢复默认路由失败:\n{route}")
    return CheckResult("dual_ip_src_select_fix", "L3", "让出站使用指定源地址的修正方法", True,
                       f"默认路由加 src 后出站源地址变为 {secondary}，已恢复默认配置",
                       {"fixed_source": secondary, "route": route.strip()})


@registry.check("L3", "dual_ip_mask_trap", "第二个 IP 换网段的掩码/网关陷阱")
def dual_ip_mask_trap(ctx: Context) -> CheckResult:
    """复现两种典型误配：/32 不生成子网路由；网段里没有网关则是黑洞。"""
    host, addrs, iface = _dual(ctx)
    skip = _require_two(addrs)
    if skip:
        return skip
    probe_subnet = "10.10.199.21"     # 实验中无人使用的网段，仅作演示
    probe_gw = "10.10.199.1"
    ctx.run(["ip", "addr", "add", probe_subnet, "dev", iface], ns=ctx.ns(DUAL))
    try:
        # 阶段一：无掩码 → /32，不生成子网路由
        res = ctx.ping(DUAL, probe_gw, count=1, timeout=1)
        expect(not res["ok"], f"/32 地址竟能访问 {probe_gw}，与预期不符")
        route = ctx.route(DUAL)
        expect("10.10.199.0/24" not in route,
               f"/32 地址不应生成子网路由:\n{route}")
        # 阶段二：补上掩码 → 有子网路由，但该网段没有网关，仍是黑洞
        ctx.run(["ip", "addr", "replace", f"{probe_subnet}/24", "dev", iface],
                ns=ctx.ns(DUAL))
        res = ctx.ping(DUAL, probe_gw, count=2, timeout=2)
        expect(not res["ok"],
               f"掩码修正后 {probe_gw} 仍应不可达（该网段在 VLAN 内没有网关）: {res['raw']}")
    finally:
        ctx.run(["ip", "addr", "del", f"{probe_subnet}/24", "dev", iface],
                ns=ctx.ns(DUAL), check=False)
        ctx.run(["ip", "addr", "del", probe_subnet, "dev", iface],
                ns=ctx.ns(DUAL), check=False)
    return CheckResult("dual_ip_mask_trap", "L3", "第二个 IP 换网段的掩码/网关陷阱", True,
                       "复现两种典型误配：/32 不生成子网路由；有掩码但网段无网关仍是黑洞",
                       {"probe": probe_subnet, "probe_gateway": probe_gw})


# --------------------------------------------------------------------- #
# 四层：服务绑定语义
# --------------------------------------------------------------------- #
@registry.check("L4", "dual_ip_bind_semantics", "服务绑定语义（具体 IP vs 0.0.0.0）")
def dual_ip_bind_semantics(ctx: Context) -> CheckResult:
    """绑具体 IP 只有该 IP 可达；绑 0.0.0.0 两个 IP 都可达且服务端看到的目的地址正确。"""
    import ethlab

    host, addrs, iface = _dual(ctx)
    skip = _require_two(addrs)
    if skip:
        return skip
    primary, secondary = _primary(addrs), _secondary(addrs)
    peer = ctx.topo.host(PEER_SAME_VLAN)
    pkg_root = os.path.dirname(os.path.dirname(os.path.abspath(ethlab.__file__)))
    state = tempfile.mkdtemp(prefix="ethlab-dualip-")
    port = 8081
    stages = {}

    def probe(addr: str) -> dict:
        return ctx.http_get(peer.suffix, addr, port)

    def wait_ready(addr: str, attempts: int = 20) -> bool:
        """等待服务在 addr:port 就绪（避免启动竞态）。"""
        for _ in range(attempts):
            if ctx.tcp_connect(peer.suffix, addr, port, timeout=1).get("ok"):
                return True
            time.sleep(0.25)
        return False

    try:
        # 阶段一：绑定到次要地址
        svc.start_services(state, ctx.ns(DUAL), pkg_root,
                           (svc.Service("tcp", port, "http", "bind-test", secondary),))
        expect(wait_ready(secondary), f"绑定 {secondary} 的服务未就绪")
        r_sec = probe(secondary)
        r_pri = probe(primary)
        expect(r_sec.get("ok"),
               f"绑定 {secondary} 后访问 {secondary}:{port} 失败: {r_sec.get('error')}")
        expect(not r_pri.get("ok") and r_pri.get("error") == "connection refused",
               f"绑定 {secondary} 后访问 {primary}:{port} 应被拒绝，实际: {r_pri}")
        stages["bound"] = {"secondary_ok": True, "primary": r_pri.get("error")}
        svc.stop_services(state)
        time.sleep(0.8)   # 等待端口释放

        # 阶段二：绑定 0.0.0.0
        svc.start_services(state, ctx.ns(DUAL), pkg_root,
                           (svc.Service("tcp", port, "http", "bind-any"),))
        expect(wait_ready(primary), "绑定 0.0.0.0 的服务未就绪")
        r_any = {a: probe(a) for a in addrs}
        for addr, res in r_any.items():
            expect(res.get("ok"), f"0.0.0.0 绑定下访问 {addr}:{port} 失败: {res.get('error')}")
            expect(f"local={addr}" in res.get("body", ""),
                   f"访问 {addr} 时服务端看到的本地地址不是 {addr}:\n{res.get('body')}")
        stages["any"] = {a: "ok" for a in addrs}
    finally:
        svc.stop_services(state)
        shutil.rmtree(state, ignore_errors=True)

    return CheckResult("dual_ip_bind_semantics", "L4", "服务绑定语义（具体 IP vs 0.0.0.0）", True,
                       f"绑定 {secondary} 仅该地址可达；绑定 0.0.0.0 时 {len(addrs)} 个地址都可达"
                       "且服务端本地地址=连接目的地址",
                       stages)
