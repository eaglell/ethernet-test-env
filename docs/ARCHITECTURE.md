# 架构设计

## 一、设计目标与约束

| 目标 | 落地方式 |
|---|---|
| 独立部署，不依赖 Docker | 只用 `network namespace` + `veth` + `bridge` + `nftables` |
| 不影响宿主机既有网络 | 所有资源在独立 netns 内，统一 `etl-` 前缀，`down` 后零残留 |
| 可重复、可回归 | 拓扑构建幂等；用例只读断言，必要时改配置后自动复原 |
| 断言基于真实数据 | 自研纯 Python pcap 解析器 + `bridge fdb` / `ip neigh` / `conntrack` |
| 配置与代码分离 | 拓扑声明集中在 `config.py`，可被 `configs/lab.json` 覆盖 |

宿主机的真实业务网络（如云主机的 `eth0`）**完全不参与**实验：交换机、路由器、防火墙都在各自的
netns 中，veth 对的两端分别落在两个 netns，不存在任何一端留在宿主命名空间的链路。

---

## 二、资源模型

```text
宿主机命名空间
 └── netns etl-sw   : bridge etl-br0 + p-h1..p-h4/p-iso1/p-iso2/p-dual/p-dualsub/p-rt
 └── netns etl-rt   : rt0(trunk) + rt-v10/rt-v20/rt-v30(SVI) + rt1(互联)
 └── netns etl-fw   : fw0(互联) + fw1(DMZ) + fw2(外部) + nftables 规则
 └── netns etl-h1..h4, etl-iso1/2 : eth0（h4 另有 eth0.10/.20/.30）
 └── netns etl-dual, etl-dualsub : eth0 + eth0.10（单子接口双 IP / 跨网段双 IP）
 └── netns etl-srv  : eth0 + 测试服务进程
 └── netns etl-ext  : eth0
```

**veth 创建要点**：veth 对必须先在宿主命名空间创建，再分别移入目标 netns；peer 端使用临时名
（`etl-tN`）再在目标 netns 内重命名，避免与宿主机 `eth0` 等同名接口冲突。

---

## 三、地址规划

| 网段 | 用途 | 网关 | 成员 |
|---|---|---|---|
| 10.10.10.0/24 | VLAN10 工程网 | `etl-rt` 10.10.10.1 | h1(.11)、h4(.14)、iso1 |
| 10.10.20.0/24 | VLAN20 测试网 | `etl-rt` 10.10.20.1 | h2(.12)、h4(.14)、iso2 |
| 10.10.30.0/24 | VLAN30 访客网 | `etl-rt` 10.10.30.1 | h3(.13)、h4(.14) |
| 10.10.60.0/24 | 跨 VLAN 同网段对照组 | 无 | iso1(.11)、iso2(.12) |
| 10.10.10.0/24（双 IP 主机） | 单子接口双 IP 验证 | `etl-rt` 10.10.10.1 | dual：eth0.10 上 .21/.22 |
| 10.10.10.0/24 + 10.10.30.0/24（跨网段双 IP 主机） | 单子接口跨网段双 IP 验证 | `etl-rt` 10.10.10.1 | dualsub：eth0.10 上 .31（V10 网段）+ .31（V30 网段） |
| 10.10.99.0/30 | 路由 ↔ 防火墙互联 | — | rt1 10.10.99.1 / fw0 10.10.99.2 |
| 10.10.50.0/24 | DMZ | `etl-fw` 10.10.50.1 | srv 10.10.50.10 |
| 10.10.40.0/24 | 外部网段 | `etl-fw` 10.10.40.1 | ext 10.10.40.10 |

`10.10.60.0/24` 是**故意**设计成"同网段、不同 VLAN"：iso1/iso2 地址同段但分属 VLAN10/20，
二层 ARP 必然失败，从而可以纯净地验证 VLAN 隔离（若使用不同网段，则会经由路由器绕行，测不到隔离）。

`dualsub` 同样采用"故意不匹配"的设计：它的第二个地址 `10.10.30.31/24` 属于 **VLAN30** 的网段，
却挂在 **VLAN10** 的子接口 `eth0.10` 上。这样内核会照常生成 `10.10.30.0/24` 的直连路由、
也会用该地址做源地址发 ARP，但二层广播域对不上，从而复现"路由表看着正常、实际不可达"
这类最常见的跨网段误配。两个地址分属不同网段时，内核**不会**把第二个标记为 `secondary`
（同网段时才会），因此不能用 `secondary` 判断地址优先级。

---

## 四、二层设计

- **bridge**：`etl-br0`，开启 `vlan_filtering 1`（必须，否则 access/trunk 口的标签处理不正确）。
- **access 口**（`p-h1/p-h2/p-h3/p-iso1/p-iso2`）：`vid=N pvid untagged`，并 `bridge vlan del vid 1`
  移除内核默认加入的 VLAN 1 成员，避免跨 VLAN 泄漏。
- **trunk 口**（`p-h4` 接主机、`p-dual`/`p-dualsub` 接双 IP 主机、`p-rt` 接路由器）：按 VLAN 逐个 `bridge vlan add`（tagged）。
- **STP**：默认关闭（`stp_state 0`），保证端口立即进入转发状态、测试可重复；
  `--stp` 可开启（`forward_delay 4`），此时端口需等待收敛。

---

## 五、三层设计

- **SVI**：路由器在 trunk 口 `rt0` 上创建 VLAN 子接口 `rt-v10/rt-v20/rt-v30`，
  每个子接口即对应 VLAN 的网关地址（交换机本身不做三层，强制流量经路由）。
- **默认路由**：路由器默认路由指向防火墙 `10.10.99.2`；防火墙默认路由指回路由器 `10.10.99.1`。
  **双向默认路由是必需的**——否则 NAT 回程报文在防火墙处无路由可达，会被内核丢弃并回送
  "net unreachable"。
- **rp_filter**：路由器与防火墙的所有接口显式置 0。实验中存在 NAT 造成的非对称路径，
  保留严格反向路径校验会直接丢包。

---

## 六、四层设计（nftables）

| 表 | 链 | 作用 |
|---|---|---|
| `inet ethlab` | input / forward / output | filter：默认 drop，按方向放行；工程网段访问 DMZ 的 tcp/23 被显式 drop |
| `ip ethlab_nat` | prerouting | DNAT：外部 `10.10.40.1:8443` → `10.10.50.10:8080` |
| `ip ethlab_nat` | postrouting | SNAT：出 `fw1`(DMZ)/`fw2`(外部)/`fw0`(回内网) 的流量 masquerade |

**为什么进入 DMZ 的流量也要 masquerade**：内网主机访问 DMZ 时若保留原始源地址，
回程报文会被路由器的默认路由送到防火墙，防火墙再 NAT 出去，导致服务端看到的源地址与
客户端看到的源地址不一致（TCP 序号/确认号不连续）。统一 masquerade 到 `fw1` 地址
（10.10.50.1）保证双向路径对称。

---

## 七、断言机制

- `src/ethlab/pcap.py`：纯标准库实现 pcap 文件解析 → Ethernet → 802.1Q(VLAN/PCP) →
  IPv4(TTL) → ICMP Echo / TCP 段解析。用于：
  - `vlan_tag_vid`：trunk 上每个 VLAN 的 VID；
  - `vlan_priority_pcp`：PCP 重写后的取值；
  - `ttl_decrement`：ICMP 请求/应答的 TTL 差值；
  - `tcp_handshake`：SYN/SYN-ACK/ACK 的序号与确认号连续性。
- `bridge fdb show`：交换机 MAC 学习。
- `ip neigh show`：ARP 表项与解析状态。
- `conntrack -L`：连接跟踪表项与 NAT 转换。

---

## 八、扩展点

| 需求 | 做法 |
|---|---|
| 增加一个接入主机 | 在 `config.py` 的 `hosts` 中追加一条，`topology.py` 会自动建 access 口、地址与网关 |
| 增加一个 VLAN | 在 `vlans` 中追加，路由器 SVI 与交换机 trunk 成员自动扩展 |
| 换网段/端口 | 写 `configs/lab.json` 覆盖（无需改代码） |
| 增加测试用例 | 在 `src/ethlab/checks/l2.py`（或 l3/l4）加函数并 `@registry.check(...)` 注册 |
| 增加新的防火墙策略 | 在 `src/ethlab/firewall.py` 的 `ruleset()` 中追加规则 |
