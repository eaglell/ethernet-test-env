# 测试用例清单

共 **27 条**：L2 9 条、L3 9 条、L4 9 条。
执行方式：`ethlab test`（全部）、`ethlab test --layers L2`（分层）、
`ethlab test --names vlan_isolation,inter_vlan_route`（指定用例）。

> 每条用例都返回 `PASS / FAIL / SKIP` 三态，FAIL 时附带**实际观察值**与诊断信息。

---

## 二层（L2）

| 用例 | 验证方法 | 断言 |
|---|---|---|
| `link_status` | `ip -br addr` | 每个接入主机接口状态为 UP 且地址与规划一致 |
| `mac_learning` | `bridge fdb show br etl-br0` | 交换机已学习到全部接入主机的源 MAC |
| `arp_resolution` | 清邻居表 → ping 网关 → `ip neigh` | 网关表项存在且非 `FAILED` |
| `vlan_isolation` | iso1 ping iso2（同网段、跨 VLAN） | **必须失败**（二层被 VLAN 隔离） |
| `broadcast_domain` | VLAN20 端口抓包 + VLAN10 主机发广播 | VLAN20 端口不得出现 VLAN10 的帧 |
| `vlan_tag_vid` | trunk 口抓包解析 802.1Q | VLAN 10/20/30 的标签帧均可见，VID 正确 |
| `vlan_priority_pcp` | `tc ... action vlan modify id 10 priority 5` + 抓包 | 出方向报文的 PCP 被重写为 5 |
| `port_state` | `bridge link show` | 所有接入口处于转发状态，无阻塞 |
| `stp_state` | `ip -d link show etl-br0` | STP 状态符合预期（默认关闭；开启时无端口阻塞） |

## 三层（L3）

| 用例 | 验证方法 | 断言 |
|---|---|---|
| `gateway_reach` | 各主机 ping 本 VLAN 网关 | 全部可达，记录 RTT |
| `inter_vlan_route` | h1 → h2 跨 VLAN | 可达且零丢包 |
| `default_route` | h1 → 外部网段 + 检查路由表 | 可达且存在 default 路由 |
| `ttl_decrement` | 抓包 ICMP Echo | 请求 TTL=64，应答 TTL=63（经 1 跳） |
| `path_hop_count` | TTL 受限 ping 逐级递增 | 首跳为网关，至少 2 跳可达外部网段 |
| `router_arp_table` | `ip neigh show` in `etl-rt` | ARP 表非空且含 VLAN10 网关表项 |
| `forwarding_enabled` | `sysctl net.ipv4.ip_forward` | 路由器与防火墙均为 1 |
| `static_route` | 下发静态路由后 ping DMZ，再删除 | 路由生效且目标可达（最后自动清理） |
| `mtu_consistency` | 逐接口 `ip link show` | 全部接口 MTU=1500 |

## 四层（L4）

| 用例 | 验证方法 | 断言 |
|---|---|---|
| `tcp_connect` | TCP 连接探针 | 连接建立成功 |
| `tcp_handshake` | 抓包 TCP 段 | 出现 SYN → SYN/ACK → ACK，且序号/确认号连续 |
| `udp_echo` | UDP 请求/应答 | 回显内容包含原载荷 |
| `policy_block` | 连接 DMZ tcp/23 | **必须超时**（被防火墙静默丢弃） |
| `policy_allow` | 连接 DMZ tcp/9001 | 连接成功（未被误拦截） |
| `nat_snat` | HTTP 响应体中的对端地址 | 服务端看到的是 NAT 后地址，且**不泄漏内网源地址** |
| `nat_dnat_portforward` | 外部网段访问 `10.10.40.1:8443` | 成功到达 DMZ 的 8080 服务 |
| `conntrack_state` | `conntrack -L` in `etl-fw` | 存在对应 5 元组表项，且体现 NAT 转换 |
| `closed_port_refused` | 连接未监听端口 | 返回 `connection refused`（而非超时） |

---

## 新增用例

在对应分层文件中注册即可，无需改动其它代码：

```python
from .base import CheckResult, Context, expect, registry


@registry.check("L4", "my_new_check", "用例标题")
def my_new_check(ctx: Context) -> CheckResult:
    res = ctx.tcp_connect("h1", "10.10.50.10", 8080, timeout=3)
    expect(res.get("ok"), f"连接失败: {res.get('error')}")
    return CheckResult("my_new_check", "L4", "用例标题", True, "连接正常", {"rtt": res.get("elapsed")})
```

约定：

- 失败必须给出**实际观察值**（如 `期望 PCP=5，实际观察到 [0]`），便于直接定位；
- 优先基于抓包/查表的真实数据断言，而不是命令返回码；
- 任何用例对拓扑做的临时改动，必须在 `finally` 中复原（例如静态路由用例会先删后建）。
