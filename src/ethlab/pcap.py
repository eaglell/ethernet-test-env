"""极简 pcap 解析器（纯 Python，无第三方依赖）。

测试用例需要在**真实抓到的报文**上做断言，而不是只看命令返回值：
  * L2：确认 802.1Q 标签的 VID / PCP 是否正确；
  * L3：确认 ICMP Echo 的 TTL 是否逐跳递减；
  * L4：确认 TCP 三次握手确实发生（SYN → SYN/ACK → ACK）。

因此这里实现一个够用的 pcap + Ethernet + IPv4/ICMP/TCP 解析器。
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

ETH_P_IP = 0x0800
ETH_P_ARP = 0x0806
ETH_P_IPV6 = 0x86DD
VLAN_TPIDS = (0x8100, 0x88A8, 0x9100)

IP_PROTO_ICMP = 1
IP_PROTO_TCP = 6
IP_PROTO_UDP = 17


@dataclass
class VlanTag:
    """802.1Q 标签。"""

    pcp: int          # 优先级 (3 bit)
    dei: int          # 丢弃标志 (1 bit)
    vid: int          # VLAN ID (12 bit)

    @property
    def tci(self) -> int:
        return (self.pcp << 13) | (self.dei << 12) | self.vid


@dataclass
class EthFrame:
    """以太网帧头。"""

    dst: str
    src: str
    ethertype: int
    vlan: VlanTag | None = None
    payload: bytes = b""

    @property
    def tagged(self) -> bool:
        return self.vlan is not None


@dataclass
class IPv4Header:
    """IPv4 头部（只解析用得到的字段）。"""

    ihl: int
    ttl: int
    proto: int
    src: str
    dst: str
    payload: bytes = b""


@dataclass
class IcmpEcho:
    """ICMP Echo 请求/应答。"""

    is_reply: bool
    ident: int
    seq: int
    data: bytes = b""


@dataclass
class TcpHeader:
    """TCP 头部（只解析用得到的字段）。"""

    sport: int
    dport: int
    seq: int
    ack: int
    flags: int
    payload: bytes = b""

    @property
    def flag_names(self) -> tuple[str, ...]:
        names = []
        for bit, name in ((0x02, "SYN"), (0x10, "ACK"), (0x08, "PSH"),
                          (0x01, "FIN"), (0x04, "RST")):
            if self.flags & bit:
                names.append(name)
        return tuple(names)


@dataclass
class Packet:
    """一个抓包记录。"""

    ts: float
    raw: bytes
    eth: EthFrame | None = None
    ip: IPv4Header | None = None
    icmp: IcmpEcho | None = None
    tcp: TcpHeader | None = None
    udp: tuple[int, int] | None = None
    arp: dict | None = None


def _mac(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw)


def _ip(raw: bytes) -> str:
    return ".".join(str(b) for b in raw)


def _parse_eth(data: bytes) -> EthFrame | None:
    if len(data) < 14:
        return None
    dst = _mac(data[0:6])
    src = _mac(data[6:12])
    ethertype = struct.unpack("!H", data[12:14])[0]
    offset = 14
    vlan: VlanTag | None = None
    while ethertype in VLAN_TPIDS and len(data) >= offset + 4:
        tci, ethertype = struct.unpack("!HH", data[offset:offset + 4])
        vlan = VlanTag(pcp=(tci >> 13) & 0x7, dei=(tci >> 12) & 0x1, vid=tci & 0x0FFF)
        offset += 4
    return EthFrame(dst=dst, src=src, ethertype=ethertype, vlan=vlan, payload=data[offset:])


def _parse_ipv4(data: bytes) -> IPv4Header | None:
    if len(data) < 20:
        return None
    vhl = data[0]
    ihl = (vhl & 0x0F) * 4
    if len(data) < ihl:
        return None
    ttl = data[8]
    proto = data[9]
    src = _ip(data[12:16])
    dst = _ip(data[16:20])
    return IPv4Header(ihl=ihl, ttl=ttl, proto=proto, src=src, dst=dst, payload=data[ihl:])


def _parse_icmp(payload: bytes) -> IcmpEcho | None:
    if len(payload) < 8:
        return None
    itype = payload[0]
    if itype not in (0, 8):
        return None
    ident, seq = struct.unpack("!HH", payload[4:8])
    return IcmpEcho(is_reply=(itype == 0), ident=ident, seq=seq, data=payload[8:])


def _parse_tcp(payload: bytes) -> TcpHeader | None:
    if len(payload) < 20:
        return None
    sport, dport = struct.unpack("!HH", payload[0:4])
    seq, ack = struct.unpack("!II", payload[4:12])
    offset_flags = struct.unpack("!H", payload[12:14])[0]
    doff = (offset_flags >> 12) * 4
    flags = offset_flags & 0x01FF
    return TcpHeader(sport=sport, dport=dport, seq=seq, ack=ack, flags=flags,
                     payload=payload[doff:])


def _parse_udp(payload: bytes) -> tuple[int, int] | None:
    if len(payload) < 8:
        return None
    sport, dport = struct.unpack("!HH", payload[0:4])
    return sport, dport


def _parse_arp(data: bytes) -> dict | None:
    if len(data) < 28:
        return None
    htype, ptype, hlen, plen = struct.unpack("!HHBB", data[0:6])
    if htype != 1 or ptype != 0x0800:
        return None
    sender_mac = _mac(data[8:14])
    sender_ip = _ip(data[14:18])
    target_mac = _mac(data[18:24])
    target_ip = _ip(data[24:28])
    return {
        "sender_mac": sender_mac, "sender_ip": sender_ip,
        "target_mac": target_mac, "target_ip": target_ip,
        "op": struct.unpack("!H", data[6:8])[0],
    }


def parse_packet(ts: float, raw: bytes) -> Packet:
    """解析单个抓包记录。"""
    pkt = Packet(ts=ts, raw=raw)
    eth = _parse_eth(raw)
    pkt.eth = eth
    if not eth:
        return pkt
    if eth.ethertype == ETH_P_ARP:
        pkt.arp = _parse_arp(eth.payload)
        return pkt
    if eth.ethertype == ETH_P_IP:
        ip = _parse_ipv4(eth.payload)
        pkt.ip = ip
        if not ip:
            return pkt
        if ip.proto == IP_PROTO_ICMP:
            pkt.icmp = _parse_icmp(ip.payload)
        elif ip.proto == IP_PROTO_TCP:
            pkt.tcp = _parse_tcp(ip.payload)
        elif ip.proto == IP_PROTO_UDP:
            pkt.udp = _parse_udp(ip.payload)
    return pkt


def read_pcap(path: str) -> list[Packet]:
    """读取 pcap 文件并返回解析后的报文列表。"""
    with open(path, "rb") as fp:
        data = fp.read()
    if len(data) < 24:
        return []
    magic = data[0:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        endian, nano = "<", False
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian, nano = ">", False
    elif magic == b"\x4d\x3c\xb2\xa1":
        endian, nano = "<", True
    elif magic == b"\xa1\xb2\x3c\x4d":
        endian, nano = ">", True
    else:
        raise ValueError(f"不是合法的 pcap 文件: {path} (magic={magic.hex()})")

    offset = 24
    packets: list[Packet] = []
    ts_divisor = 1_000_000_000 if nano else 1_000_000
    while offset + 16 <= len(data):
        ts_sec, ts_frac, incl_len, _orig_len = struct.unpack(f"{endian}IIII", data[offset:offset + 16])
        offset += 16
        if offset + incl_len > len(data):
            break
        raw = data[offset:offset + incl_len]
        offset += incl_len
        packets.append(parse_packet(ts_sec + ts_frac / ts_divisor, raw))
    return packets


def summarize(pkt: Packet) -> str:
    """生成一行可读的报文摘要（用于测试报告与调试输出）。"""
    parts: list[str] = []
    if pkt.eth:
        if pkt.eth.vlan:
            parts.append(f"vlan={pkt.eth.vlan.vid} pcp={pkt.eth.vlan.pcp}")
        parts.append(f"{pkt.eth.src}>{pkt.eth.dst}")
    if pkt.ip:
        parts.append(f"{pkt.ip.src}>{pkt.ip.dst} proto={pkt.ip.proto} ttl={pkt.ip.ttl}")
    if pkt.icmp:
        parts.append("icmp-echo-reply" if pkt.icmp.is_reply else "icmp-echo-request")
    if pkt.tcp:
        parts.append(f"tcp/{pkt.tcp.sport}->{pkt.tcp.dport} [{','.join(pkt.tcp.flag_names)}]")
    if pkt.udp:
        parts.append(f"udp/{pkt.udp[0]}->{pkt.udp[1]}")
    if pkt.arp:
        parts.append(f"arp op={pkt.arp['op']} {pkt.arp['sender_ip']}->{pkt.arp['target_ip']}")
    return " | ".join(parts)
