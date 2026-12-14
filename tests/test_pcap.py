"""pcap 解析器的单元测试（构造合成报文，不依赖抓包环境）。"""

from __future__ import annotations

import struct

from ethlab import pcap


def _eth(dst: str, src: str, ethertype: int, payload: bytes) -> bytes:
    def mac(a: str) -> bytes:
        return bytes(int(x, 16) for x in a.split(":"))

    return mac(dst) + mac(src) + struct.pack("!H", ethertype) + payload


def _vlan(vid: int, pcp: int = 0, inner_type: int = 0x0800) -> bytes:
    tci = (pcp << 13) | vid
    return struct.pack("!HH", tci, inner_type)


def _ipv4(src: str, dst: str, proto: int, ttl: int = 64, payload: bytes = b"") -> bytes:
    def ip(a: str) -> bytes:
        return bytes(int(x) for x in a.split("."))

    total = 20 + len(payload)
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0x00, total, 0x1234, 0x4000, ttl, proto, 0, ip(src), ip(dst),
    )
    return header + payload


def _icmp_echo(is_reply: bool, ident: int = 7, seq: int = 1, data: bytes = b"ping") -> bytes:
    itype = 0 if is_reply else 8
    return struct.pack("!BBHHH", itype, 0, 0, ident, seq) + data


def _tcp(sport: int, dport: int, flags: int, seq: int = 1000, ack: int = 2000) -> bytes:
    offset_flags = (5 << 12) | flags
    return struct.pack("!HHIIHHHH", sport, dport, seq, ack, offset_flags, 8192, 0, 0)


def _write_pcap(path, frames: list[bytes]) -> None:
    header = struct.pack("!IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    with open(path, "wb") as fp:
        fp.write(header)
        for i, frame in enumerate(frames):
            fp.write(struct.pack("!IIII", 1700000000 + i, 0, len(frame), len(frame)))
            fp.write(frame)


def test_parse_untagged_ipv4_icmp(tmp_path):
    frame = _eth("00:11:22:33:44:55", "66:77:88:99:aa:bb", 0x0800,
                 _ipv4("10.10.10.11", "10.10.10.1", 1, ttl=64, payload=_icmp_echo(False)))
    path = tmp_path / "a.pcap"
    _write_pcap(path, [frame])

    packets = pcap.read_pcap(str(path))
    assert len(packets) == 1
    pkt = packets[0]
    assert pkt.eth.src == "66:77:88:99:aa:bb"
    assert pkt.eth.ethertype == 0x0800
    assert pkt.eth.vlan is None
    assert pkt.ip.src == "10.10.10.11"
    assert pkt.ip.ttl == 64
    assert pkt.icmp is not None and not pkt.icmp.is_reply
    assert pkt.icmp.ident == 7


def test_parse_vlan_tag_and_pcp(tmp_path):
    payload = _vlan(20, pcp=5) + _ipv4("10.10.20.12", "10.10.20.1", 1, ttl=63,
                                        payload=_icmp_echo(True))
    frame = _eth("00:11:22:33:44:55", "66:77:88:99:aa:bb", 0x8100, payload)
    path = tmp_path / "b.pcap"
    _write_pcap(path, [frame])

    pkt = pcap.read_pcap(str(path))[0]
    assert pkt.eth.tagged
    assert pkt.eth.vlan.vid == 20
    assert pkt.eth.vlan.pcp == 5
    assert pkt.eth.vlan.dei == 0
    assert pkt.ip.ttl == 63
    assert pkt.icmp.is_reply


def test_parse_tcp_flags(tmp_path):
    payload = _vlan(10) + _ipv4("10.10.10.11", "10.10.50.10", 6,
                                 payload=_tcp(45678, 8080, 0x02))
    frame = _eth("00:11:22:33:44:55", "66:77:88:99:aa:bb", 0x8100, payload)
    path = tmp_path / "c.pcap"
    _write_pcap(path, [frame])

    pkt = pcap.read_pcap(str(path))[0]
    assert pkt.tcp is not None
    assert pkt.tcp.sport == 45678 and pkt.tcp.dport == 8080
    assert "SYN" in pkt.tcp.flag_names
    assert "ACK" not in pkt.tcp.flag_names


def test_parse_arp(tmp_path):
    payload = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1)
    payload += bytes.fromhex("66778899aabb")
    payload += bytes([10, 10, 10, 11])
    payload += bytes.fromhex("001122334455")
    payload += bytes([10, 10, 10, 1])
    frame = _eth("ff:ff:ff:ff:ff:ff", "66:77:88:99:aa:bb", 0x0806, payload)
    path = tmp_path / "d.pcap"
    _write_pcap(path, [frame])

    pkt = pcap.read_pcap(str(path))[0]
    assert pkt.arp is not None
    assert pkt.arp["sender_ip"] == "10.10.10.11"
    assert pkt.arp["target_ip"] == "10.10.10.1"
    assert pkt.arp["op"] == 1


def test_summarize_contains_key_info(tmp_path):
    frame = _eth("00:11:22:33:44:55", "66:77:88:99:aa:bb", 0x8100,
                 _vlan(30, pcp=2) + _ipv4("10.10.30.13", "10.10.30.1", 1,
                                          payload=_icmp_echo(False)))
    path = tmp_path / "e.pcap"
    _write_pcap(path, [frame])
    text = pcap.summarize(pcap.read_pcap(str(path))[0])
    assert "vlan=30" in text
    assert "pcp=2" in text
    assert "10.10.30.13" in text
