"""拓扑 JSON 覆盖文件的单元测试。"""

from __future__ import annotations

import json

from ethlab.config import DEFAULT_TOPOLOGY, Topology, load_topology


def _write(tmp_path, data: dict) -> str:
    path = tmp_path / "lab.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return str(path)


def test_default_when_file_missing(tmp_path):
    topo = load_topology(str(tmp_path / "nope.json"))
    assert topo.vlans == DEFAULT_TOPOLOGY.vlans
    assert topo.hosts == DEFAULT_TOPOLOGY.hosts


def test_override_vlans(tmp_path):
    path = _write(tmp_path, {
        "vlans": [
            {"vid": 100, "name": "lab", "subnet": "172.16.0.0/24", "gateway": "172.16.0.1"},
        ],
        "hosts": [
            {"suffix": "h1", "role": "station", "vlan": 100,
             "ip": "172.16.0.10/24", "gateway": "172.16.0.1"},
        ],
    })
    topo = load_topology(path)
    assert len(topo.vlans) == 1
    assert topo.vlans[0].vid == 100
    assert topo.vlans[0].subnet == "172.16.0.0/24"
    assert topo.hosts[0].address == "172.16.0.10"
    assert topo.host("h1").gateway == "172.16.0.1"


def test_override_trunk_hosts(tmp_path):
    path = _write(tmp_path, {
        "hosts": [
            {"suffix": "h4", "role": "trunk", "vlan": 100, "ip": "172.16.0.14/24",
             "trunk": True, "trunk_vlans": [100, 200],
             "trunk_ips": [[100, "172.16.0.14/24"], [200, "172.16.20.14/24"]]},
        ],
    })
    topo = load_topology(path)
    host = topo.host("h4")
    assert host.trunk is True
    assert host.trunk_vlans == (100, 200)
    assert host.trunk_ips == ((100, "172.16.0.14/24"), (200, "172.16.20.14/24"))


def test_partial_override_keeps_other_sections(tmp_path):
    path = _write(tmp_path, {"firewall": {"dmz": "10.10.50.9/24"}})
    topo = load_topology(path)
    assert topo.firewall.dmz == "10.10.50.9/24"
    assert topo.firewall.external == DEFAULT_TOPOLOGY.firewall.external
    assert topo.vlans == DEFAULT_TOPOLOGY.vlans


def test_topology_from_dict_empty_is_default():
    topo = Topology.from_dict({})
    assert topo.vlans == DEFAULT_TOPOLOGY.vlans
    assert topo.hosts == DEFAULT_TOPOLOGY.hosts
