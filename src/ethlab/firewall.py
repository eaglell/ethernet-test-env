"""防火墙（边界网关）规则集。

规则以 nftables 语法描述，部署时通过 ``ip netns exec etl-fw nft -f`` 灌入。
把规则集中放在这里有两个好处：
  * 测试用例可以直接断言"某条策略是否存在"；
  * 规则变更后可用 ``ethlab firewall show`` 立即查看差异。
"""

from __future__ import annotations

#: 内部（受控）网段
INTERNAL_NETS = ("10.10.10.0/24", "10.10.20.0/24", "10.10.30.0/24")
#: DMZ 网段
DMZ_NET = "10.10.50.0/24"
#: 外部网段
EXTERNAL_NET = "10.10.40.0/24"
#: 路由器 <-> 防火墙 互联网段
TRANSIT_NET = "10.10.99.0/30"

#: DMZ 服务器地址
DMZ_SERVER_IP = "10.10.50.10"
#: 外部对端地址
EXTERNAL_IP = "10.10.40.10"

#: 被防火墙拦截的服务（工程网段禁止访问 DMZ 的 telnet）
BLOCKED_PORTS = (23,)
#: 对外开放的端口（DNAT 映射：外部 8443 -> DMZ 8080）
PORT_FORWARD = (8443, 8080)


def ruleset(
    fw_uplink: str = "fw0",
    fw_dmz: str = "fw1",
    fw_external: str = "fw2",
    dmz_server: str = DMZ_SERVER_IP,
    dmz_port: int = 8080,
    ext_port: int = 8443,
) -> str:
    """生成 nftables 规则文本。"""
    blocked = " ".join(f"tcp dport {p}" for p in BLOCKED_PORTS)
    sources = "{ " + ", ".join(INTERNAL_NETS) + " }"
    return f"""
# 由 ethlab 部署生成，请勿手工修改（改 ethlab/firewall.py）
table inet ethlab {{
    chain input {{
        type filter hook input priority filter; policy drop;
        ct state established,related accept
        ct state invalid drop
        iif lo accept
        ip protocol icmp accept
        ip6 nexthdr ipv6-icmp accept
        tcp dport 22 accept
    }}

    chain forward {{
        type filter hook forward priority filter; policy drop;
        ct state established,related accept
        ct state invalid drop

        # 安全策略：工程网段禁止访问 DMZ 的明文服务
        ip saddr {sources} ip daddr {DMZ_NET} {blocked} counter drop

        # 内网 <-> DMZ
        iifname "{fw_uplink}" oifname "{fw_dmz}" accept
        iifname "{fw_dmz}" oifname "{fw_uplink}" accept
        # 外部 <-> DMZ
        iifname "{fw_external}" oifname "{fw_dmz}" accept
        iifname "{fw_dmz}" oifname "{fw_external}" accept
        # 内网 <-> 外部（经 NAT）
        iifname "{fw_uplink}" oifname "{fw_external}" accept
        iifname "{fw_external}" oifname "{fw_uplink}" accept

        ip protocol icmp accept
    }}

    chain output {{
        type filter hook output priority filter; policy accept;
    }}
}}

table ip ethlab_nat {{
    chain prerouting {{
        type nat hook prerouting priority dstnat; policy accept;
        # 端口映射：外部 {ext_port} -> DMZ {dmz_server}:{dmz_port}
        iifname "{fw_external}" tcp dport {ext_port} counter dnat to {dmz_server}:{dmz_port}
    }}

    chain postrouting {{
        type nat hook postrouting priority srcnat; policy accept;
        # 进入 DMZ 的流量统一 SNAT，保证回程路径对称
        oifname "{fw_dmz}" counter masquerade
        # 出外部网络的流量
        oifname "{fw_external}" counter masquerade
        # DMZ 回内网
        oifname "{fw_uplink}" counter masquerade
    }}
}}
"""
