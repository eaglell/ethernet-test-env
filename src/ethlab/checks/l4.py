"""四层（TCP / UDP / 防火墙 / NAT）检查项。

覆盖：
  * TCP 连接建立与三次握手（抓包验证）
  * UDP 请求/应答
  * 防火墙策略（阻断与放行）
  * SNAT 源地址转换、DNAT 端口映射
  * 连接跟踪（conntrack）状态
"""

from __future__ import annotations

from ..firewall import DMZ_SERVER_IP, EXTERNAL_IP, PORT_FORWARD
from .base import CheckResult, Context, expect, registry

SRV = "srv"
EXT = "ext"
FW = "fw"

#: conntrack 可能出现的 TCP 状态
TCP_STATES = {"ESTABLISHED", "SYN_SENT", "SYN_RECV", "FIN_WAIT", "CLOSE_WAIT",
              "LAST_ACK", "TIME_WAIT", "CLOSE", "NONE"}


def _srv_ip(ctx: Context) -> str:
    return ctx.topo.dmz_server.address


def _ext_ip(ctx: Context) -> str:
    return ctx.topo.external_host.address


@registry.check("L4", "tcp_connect", "TCP 连接建立")
def tcp_connect(ctx: Context) -> CheckResult:
    """内网主机应能建立到 DMZ 服务的 TCP 连接。"""
    srv = _srv_ip(ctx)
    res = ctx.tcp_connect("h1", srv, 8080, timeout=4)
    expect(res.get("ok"), f"TCP 连接失败：{srv}:8080 -> {res.get('error')}")
    return CheckResult("tcp_connect", "L4", "TCP 连接建立", True,
                       f"{srv}:8080 连接建立成功（耗时 {res.get('elapsed')}s）",
                       {"target": f"{srv}:8080", "banner": res.get("banner", "")[:120]})


@registry.check("L4", "tcp_handshake", "TCP 三次握手（抓包验证）")
def tcp_handshake(ctx: Context) -> CheckResult:
    """在客户端抓包，确认 SYN → SYN/ACK → ACK 的握手过程。"""
    srv = _srv_ip(ctx)

    def action() -> None:
        ctx.tcp_connect("h1", srv, 8080, timeout=4)

    packets = ctx.capture_while("h1", "eth0", action, expr="tcp port 8080",
                                count=20, timeout=10)
    handshakes = [p.tcp for p in packets if p.tcp]
    expect(bool(handshakes), "未抓到 TCP 报文")
    syn = [t for t in handshakes if "SYN" in t.flag_names and "ACK" not in t.flag_names]
    synack = [t for t in handshakes if "SYN" in t.flag_names and "ACK" in t.flag_names]
    ack = [t for t in handshakes if "ACK" in t.flag_names and "SYN" not in t.flag_names]
    expect(bool(syn), "未观察到 SYN")
    expect(bool(synack), "未观察到 SYN/ACK")
    expect(bool(ack), "未观察到 ACK")
    client_syn = next(t for t in syn if t.dport == 8080)
    server_synack = next(t for t in synack if t.sport == 8080)
    client_ack = next(t for t in ack if t.sport == client_syn.sport)
    expect(server_synack.ack == client_syn.seq + 1,
           f"SYN/ACK 的确认号应为 {client_syn.seq + 1}，实际 {server_synack.ack}")
    expect(client_ack.seq == client_syn.seq + 1,
           f"第三个报文的序号应为 {client_syn.seq + 1}，实际 {client_ack.seq}")
    expect(client_ack.ack == server_synack.seq + 1,
           f"第三个报文的确认号应为 {server_synack.seq + 1}，实际 {client_ack.ack}")
    return CheckResult("tcp_handshake", "L4", "TCP 三次握手（抓包验证）", True,
                       f"握手完整：SYN → SYN/ACK → ACK（共 {len(handshakes)} 个报文）",
                       {"segments": [f"{t.sport}->{t.dport} {','.join(t.flag_names)}"
                                     for t in handshakes[:8]]})


@registry.check("L4", "udp_echo", "UDP 请求/应答")
def udp_echo(ctx: Context) -> CheckResult:
    """内网主机应能完成一次 UDP 请求/应答。"""
    srv = _srv_ip(ctx)
    res = ctx.udp_echo("h1", srv, 9000, "ethlab-udp", timeout=4)
    expect(res.get("ok"), f"UDP 请求/应答失败: {res.get('error')}")
    expect("ethlab-udp" in res.get("response", ""),
           f"UDP 回显内容异常: {res.get('response')!r}")
    return CheckResult("udp_echo", "L4", "UDP 请求/应答", True,
                       f"{srv}:9000 UDP 回显正常", {"response": res.get("response", "")[:120]})


@registry.check("L4", "policy_block", "防火墙策略阻断（telnet/23）")
def policy_block(ctx: Context) -> CheckResult:
    """工程网段访问 DMZ 的 telnet(23) 应被防火墙丢弃。"""
    srv = _srv_ip(ctx)
    res = ctx.tcp_connect("h1", srv, 23, timeout=4)
    expect(not res.get("ok"),
           f"策略未生效：h1 仍能连通 {srv}:23（error={res.get('error')}）")
    expect(res.get("error") == "timeout",
           f"期望被静默丢弃（超时），实际错误为 {res.get('error')}")
    return CheckResult("policy_block", "L4", "防火墙策略阻断（telnet/23）", True,
                       f"{srv}:23 被防火墙策略丢弃（连接超时）",
                       {"error": res.get("error")})


@registry.check("L4", "policy_allow", "防火墙策略放行（允许的业务端口）")
def policy_allow(ctx: Context) -> CheckResult:
    """未被策略限制的端口应正常放行。"""
    srv = _srv_ip(ctx)
    res = ctx.tcp_connect("h1", srv, 9001, timeout=4)
    expect(res.get("ok"), f"允许的端口被误拦截：{srv}:9001 -> {res.get('error')}")
    return CheckResult("policy_allow", "L4", "防火墙策略放行（允许的业务端口）", True,
                       f"{srv}:9001 正常放行", {})


@registry.check("L4", "nat_snat", "SNAT 源地址转换")
def nat_snat(ctx: Context) -> CheckResult:
    """DMZ 服务器看到的对端地址应为防火墙地址，而非内网主机地址。"""
    srv = _srv_ip(ctx)
    res = ctx.http_get("h1", srv, 8080)
    expect(res.get("ok"), f"访问 DMZ HTTP 服务失败: {res.get('error')}")
    body = res.get("body", "")
    expect(f"peer={DMZ_SERVER_IP.split('.')[0]}.{DMZ_SERVER_IP.split('.')[1]}" in body
           or "peer=10.10.50.1" in body,
           f"服务端看到的对端地址不是 NAT 后的地址:\n{body}")
    expect("peer=10.10.10.11" not in body,
           f"源地址未被转换（内网源地址泄漏到 DMZ）:\n{body}")
    return CheckResult("nat_snat", "L4", "SNAT 源地址转换", True,
                       "DMZ 侧观察到 NAT 后的源地址",
                       {"body": body.strip()[:200]})


@registry.check("L4", "nat_dnat_portforward", "DNAT 端口映射")
def nat_dnat_portforward(ctx: Context) -> CheckResult:
    """外部网段访问映射端口应被转发到 DMZ 服务。"""
    ext_port, dmz_port = PORT_FORWARD
    fw_ip = ctx.topo.firewall.external.split("/")[0]
    res = ctx.http_get(EXT, fw_ip, ext_port)
    expect(res.get("ok"),
           f"端口映射失败：{fw_ip}:{ext_port} -> {DMZ_SERVER_IP}:{dmz_port} ({res.get('error')})")
    expect("ethlab-http-ok" in res.get("body", ""),
           f"端口映射到达了非预期的服务:\n{res.get('body', '')[:200]}")
    counters = ctx.run(["nft", "list", "table", "ip", "ethlab_nat"], ns=ctx.ns(FW)).stdout
    expect("dport" in counters, "防火墙未配置 DNAT 规则")
    return CheckResult("nat_dnat_portforward", "L4", "DNAT 端口映射", True,
                       f"{fw_ip}:{ext_port} 已映射到 {DMZ_SERVER_IP}:{dmz_port}",
                       {"status": res.get("status", "")})


@registry.check("L4", "conntrack_state", "连接跟踪状态")
def conntrack_state(ctx: Context) -> CheckResult:
    """防火墙应记录到连接跟踪表项，且表项中体现 NAT 的地址转换。"""
    srv = _srv_ip(ctx)
    if not ctx.run(["which", "conntrack"], check=False).ok:
        return CheckResult("conntrack_state", "L4", "连接跟踪状态", True,
                           "未安装 conntrack 工具，跳过", {}, skipped=True)
    res = ctx.tcp_connect("h1", srv, 8080, timeout=4)
    expect(res.get("ok"), f"建立连接失败: {res.get('error')}")
    table = ctx.run(["conntrack", "-L"], ns=ctx.ns(FW), timeout=20).stdout
    entries = [ln.strip() for ln in table.splitlines() if ln.strip()]
    expect(bool(entries), "防火墙连接跟踪表为空")
    matched = [ln for ln in entries if f"dst={srv}" in ln and "dport=8080" in ln]
    expect(bool(matched),
           f"连接跟踪表中没有到 {srv}:8080 的表项:\n" + "\n".join(entries[:10]))
    states = sorted({tok.upper() for ln in matched for tok in ln.split()
                     if tok.upper() in TCP_STATES})
    # 表项中应体现回程方向的地址转换（NAT 后的源地址）
    expect(any("src=10.10.50.1" in ln for ln in matched),
           "连接跟踪表项中未体现 NAT 转换:\n" + "\n".join(matched))
    return CheckResult("conntrack_state", "L4", "连接跟踪状态", True,
                       f"连接跟踪表项 {len(matched)} 条，状态 {states}",
                       {"entries": matched[:6]})


@registry.check("L4", "closed_port_refused", "关闭端口应返回连接拒绝")
def closed_port_refused(ctx: Context) -> CheckResult:
    """未监听端口应立即返回 RST，而不是静默超时。"""
    srv = _srv_ip(ctx)
    res = ctx.tcp_connect("h1", srv, 9999, timeout=4)
    expect(not res.get("ok"), "未监听端口居然连接成功")
    expect(res.get("error") == "connection refused",
           f"期望 connection refused，实际为 {res.get('error')}")
    return CheckResult("closed_port_refused", "L4", "关闭端口应返回连接拒绝", True,
                       f"{srv}:9999 正确返回连接拒绝", {"error": res.get("error")})
