# 测试用例清单

共 **43 条**：L2 13 条、L3 19 条、L4 11 条。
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
| `dual_ip_arp_reply` | 对端清 ARP 后分别解析两个 IP + 抓包 | 两个地址都能应答，应答源地址与被请求地址对应，MAC 一致 |
| `dual_ip_arp_request_source` | 抓本机发出的 ARP 请求 | 主动 ARP 的源协议地址**固定为首选地址**（风险点） |
| `dual_subnet_arp_source` | 交换机 trunk 端口抓 ARP（看内容与 802.1Q 标签） | ARP 源地址=目标网段的地址，但帧仍在原 VLAN 域内 |
| `dual_subnet_broadcast_boundary` | 目标 VLAN 接入口抓 ARP | 该广播**不得**出现在目标 VLAN 的端口上 |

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
| `dual_ip_primary_secondary` | `ip addr show dev eth0.10` | 第一个地址为首选，第二个被内核标记 secondary |
| `dual_ip_outbound_source` | 抓主动出站 ICMP 的源地址 | 新建会话源地址**固定为首选地址**（风险点） |
| `dual_ip_inbound_reply_source` | 分别访问两个 IP 并抓回包 | 回包源地址与被访问地址一一对应 |
| `dual_ip_cross_vlan_route` | 跨 VLAN 访问两个 IP + 路由器邻居表 | 均可达且路由器侧 MAC 一致 |
| `dual_ip_src_select_fix` | 默认路由显式 `src` 后抓包验证，再恢复 | 修正手段有效（出站源地址随之改变） |
| `dual_ip_mask_trap` | 同一子接口加 /32 地址与换网段地址 | 复现 /32 不生成子网路由、网段无网关即黑洞 |
| `dual_subnet_connected_routes` | `ip route show` + `ip addr show` | 两个网段的直连路由挂在同一接口，各带自己的 preferred source |
| `dual_subnet_source_selection` | `ip route get` + 抓包核对源地址 | 目的在哪个网段就用那个网段的地址（第二个地址也会被选中） |
| `dual_subnet_unreachable` | 四个跨网段方向 ping + 同 VLAN/默认路由对照 | 跨网段方向**全部不可达**，对照组必须正常 |
| `dual_subnet_mask_trap` | 改 /32 后看路由与 `ip route get`，再复原 | 直连路由消失、源地址漂移到第一个地址；复原后路由恢复 |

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
| `dual_ip_bind_semantics` | 在双 IP 主机上按两种绑定方式起服务并访问 | 绑具体 IP 仅该地址可达；绑 0.0.0.0 两个地址都可达且服务端本地地址=连接目的地址 |
| `dual_subnet_bind_semantics` | 在跨网段双 IP 主机上按绑定方式起服务并访问 | 绑在跨网段 IP 上的服务**网络侧完全不可达**；绑 0.0.0.0 时仅第一个 IP 可用 |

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

---

## 单子接口双 IP 场景（`etl-dual`）

拓扑：`eth0`（网卡）→ `eth0.10`（VLAN 子接口）→ 同时配置
`10.10.10.21/24`（首选 primary）与 `10.10.10.22/24`（次要 secondary）。

实测结论（9 条用例覆盖）：

| 行为 | 实测结果 | 风险/建议 |
|---|---|---|
| 对端解析两个 IP | 都能应答，应答源地址=被请求地址，MAC 相同 | 无问题 |
| 本机主动发 ARP 请求 | 源协议地址**固定为首选地址 .21** | 业务若以为在用 .22 发起，对端看到的其实是 .21 |
| 新建出站会话（主动访问） | 源地址**固定为首选地址 .21** | 最常见的坑；需要指定源时用 `ip route ... src <ip>` 或策略路由 |
| 被动访问的应答 | 回包源地址=被访问地址（.21→.21，.22→.22） | 无问题 |
| 跨 VLAN 访问两个 IP | 均可达（经路由器），路由器侧两个 IP 同 MAC | 无问题 |
| 服务绑定具体 IP | 仅该 IP 可达，另一 IP 连接被拒绝 | 绑定语义清晰，可用于业务隔离 |
| 服务绑定 0.0.0.0 | 两个 IP 都可达，服务端看到的本地地址=连接目的地址 | 多业务共用端口时注意区分 |
| 第二个 IP 换网段 | `/32` 不生成子网路由；掩码写对但网段内无网关仍是黑洞 | 换网段时掩码必须写对，并确保该网段有网关/回程路由 |

---

## 同一子接口、两个**不同网段**的 IP（`etl-dualsub`）

拓扑：`eth0`（网卡）→ `eth0.10`（VLAN 10 子接口）→ 同时配置
`10.10.10.31/24`（VLAN10 网段）与 `10.10.30.31/24`（VLAN30 网段）。
第二个 IP 的 IP 网段与它所在子接口的二层广播域**故意不匹配**，用来暴露真实运维中的跨网段误配。

实测结论（7 条用例覆盖）：

| 行为 | 实测结果 | 风险/建议 |
|---|---|---|
| 直连路由 | 同一接口上并存 `10.10.10.0/24` 与 `10.10.30.0/24` 两条直连路由，各带 preferred source | 内核接受这种配置，看起来"正常" |
| 地址属性 | 两个地址分属不同网段，**都不会**被标记 `secondary` | 与同网段双 IP 的表现不同，别用 `secondary` 判断优先级 |
| 源地址选择 | 目的在哪个网段就用**那个网段**的地址（第二个地址照样被选中） | 与"永远用首选地址"不同：跨网段时源地址会"跟着网段走" |
| 主动 ARP 请求 | 源协议地址 = 目标网段的地址（`tell 10.10.30.31`），但请求仍发在 VLAN10 域内 | 对端看到的源地址与二层域对不上，排障时极易误判 |
| 广播域边界 | 该 ARP 广播不会进入 VLAN30 的接入口 | 目标网段内的真实主机永远收不到请求 |
| 跨网段可达性 | 4 个方向**全部不可达**（本机→异 VLAN 同网段、异 VLAN→第二个 IP、同 VLAN→第二个 IP、异 VLAN→第一个 IP） | 路由表里有条目也不代表可达：**IP 网段必须与二层域一致** |
| 回包路径 | 连"第一个 IP"也会失败：ICMP 请求能到达，但应答要 ARP 同网段对端（失败） | 只看请求方向会误判为"通" |
| 第二个 IP 掩码写成 /32 | 该网段直连路由消失，源地址**漂移**到第一个地址，流量改走默认路由 | 掩码写错会让源地址"变成另一个 IP"，比不通更隐蔽 |
| 同 IP 不同掩码并存 | `ip addr add <ip>/32` 会与已有 `/24` **并存两条地址记录** | 清理时容易漏掉其中一条 |
| 服务绑定跨网段 IP | 绑定后网络上**任何主机都连不上**（问题在路由而非绑定） | 不要把"连不上"误判为应用没起来 |
