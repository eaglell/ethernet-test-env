"""拓扑配置的静态一致性检查（无需 root，可在任意机器运行）。"""

from __future__ import annotations

import ipaddress

from ethlab.config import DEFAULT_TOPOLOGY


def _nets() -> list:
    return [ipaddress.ip_network(v.subnet) for v in DEFAULT_TOPOLOGY.vlans]


def test_vlan_ids_unique():
    vids = [v.vid for v in DEFAULT_TOPOLOGY.vlans]
    assert len(vids) == len(set(vids)), "VLAN ID 重复"


def test_vlan_names_unique():
    names = [v.name for v in DEFAULT_TOPOLOGY.vlans]
    assert len(names) == len(set(names)), "VLAN 名称重复"


def test_gateway_in_subnet():
    for vlan in DEFAULT_TOPOLOGY.vlans:
        net = ipaddress.ip_network(vlan.subnet)
        assert ipaddress.ip_address(vlan.gateway) in net, \
            f"VLAN {vlan.vid} 网关 {vlan.gateway} 不在 {vlan.subnet} 内"


def test_subnets_unique():
    nets = _nets()
    for i, a in enumerate(nets):
        for b in nets[i + 1:]:
            assert not a.overlaps(b), f"网段重叠: {a} 与 {b}"


def test_host_ips_unique():
    ips = [h.address for h in DEFAULT_TOPOLOGY.hosts]
    ips += [DEFAULT_TOPOLOGY.dmz_server.address, DEFAULT_TOPOLOGY.external_host.address]
    assert len(ips) == len(set(ips)), f"主机地址重复: {ips}"


def test_all_host_ips_have_prefix():
    """地址必须带掩码，否则 ip addr add 会退化成 /32（导致默认路由不可用）。"""
    hosts = list(DEFAULT_TOPOLOGY.hosts) + [DEFAULT_TOPOLOGY.dmz_server,
                                            DEFAULT_TOPOLOGY.external_host]
    for host in hosts:
        assert "/" in host.ip, f"{host.suffix} 的地址缺少掩码: {host.ip}"
        net = ipaddress.ip_network(host.ip, strict=False)
        assert net.prefixlen == 24, f"{host.suffix} 的掩码应为 /24: {host.ip}"


def test_host_address_in_own_vlan():
    for host in DEFAULT_TOPOLOGY.hosts:
        if host.isolation:
            # 隔离对照组刻意使用与 VLAN 网段不同的共享网段
            continue
        vlan = DEFAULT_TOPOLOGY.vlan(host.vlan)
        net = ipaddress.ip_network(vlan.subnet)
        addr = ipaddress.ip_address(host.address)
        assert addr in net, f"{host.suffix} 地址 {addr} 不属于 VLAN{vlan.vid} {net}"


def test_isolation_hosts_share_subnet():
    iso = [h for h in DEFAULT_TOPOLOGY.hosts if h.isolation]
    assert len(iso) == 2, "应存在两个跨 VLAN 同网段的隔离对照主机"
    nets = {ipaddress.ip_network(h.ip, strict=False).network_address for h in iso}
    assert len(nets) == 1, "隔离对照组必须位于同一网段"
    assert iso[0].vlan != iso[1].vlan, "隔离对照组必须位于不同 VLAN"


def test_host_gateway_reachable():
    for host in DEFAULT_TOPOLOGY.hosts:
        if not host.gateway:
            continue
        vlan = DEFAULT_TOPOLOGY.vlan(host.vlan)
        net = ipaddress.ip_network(vlan.subnet)
        gw = ipaddress.ip_address(host.gateway)
        assert gw in net, f"{host.suffix} 的网关 {gw} 不在 VLAN{vlan.vid} 网段内"


def test_trunk_host_has_all_vlan_addresses():
    for host in DEFAULT_TOPOLOGY.hosts:
        if not host.trunk:
            continue
        vids = {vid for vid, _ in host.trunk_ips}
        assert set(host.trunk_vlans) == vids, \
            f"{host.suffix} 的 trunk_vlans 与 trunk_ips 不匹配"


def test_access_hosts_are_referenced():
    for vlan in DEFAULT_TOPOLOGY.vlans:
        for suffix in vlan.access_hosts:
            host = DEFAULT_TOPOLOGY.host(suffix)
            assert host.vlan == vlan.vid, f"{suffix} 的 VLAN 与 access 口声明不一致"


def test_dual_ip_hosts_share_one_sub_interface():
    """dual / dualsub 都应在**同一个** VLAN 子接口上配置两个 IP。"""
    for suffix in ("dual", "dualsub"):
        host = DEFAULT_TOPOLOGY.host(suffix)
        assert host.trunk, f"{suffix} 必须是 trunk 口（才有 VLAN 子接口）"
        vids = {vid for vid, _ in host.trunk_ips}
        assert len(host.trunk_ips) == 2, f"{suffix} 应配置两个 IP: {host.trunk_ips}"
        assert len(vids) == 1, f"{suffix} 的两个 IP 应落在同一个 VLAN 子接口上: {host.trunk_ips}"


def test_dualsub_second_address_in_another_vlan_subnet():
    """dualsub 的第二个 IP 故意取自另一个 VLAN 的网段 —— 二层域与 IP 网段不匹配。"""
    host = DEFAULT_TOPOLOGY.host("dualsub")
    own_vlan = DEFAULT_TOPOLOGY.vlan(host.vlan)
    own_net = ipaddress.ip_network(own_vlan.subnet)
    first, second = (ipaddress.ip_interface(c).ip for _, c in host.trunk_ips)
    assert first in own_net, f"第一个地址 {first} 应属于 VLAN{host.vlan} {own_net}"
    others = [ipaddress.ip_network(v.subnet) for v in DEFAULT_TOPOLOGY.vlans
              if v.vid != host.vlan]
    assert any(second in net for net in others), \
        f"第二个地址 {second} 应属于其它 VLAN 的网段（用于验证二层域不匹配）"
