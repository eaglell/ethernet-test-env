# 以太网测试验证环境（Ethernet Test & Verification Environment）

> 面向 **二层 Ethernet/802.1Q、三层 IP/路由、四层 TCP/UDP/NAT** 的可重复自动化验证环境。
>
> 全部实验资源（交换机、路由器、防火墙、接入主机、DMZ 服务器、外部对端）都运行在独立的
> `network namespace` 中，**不触碰宿主机既有网络**，一条命令即可部署 / 拆除 / 复测。

---

## 一、能力全景

| 层次 | 验证对象 | 典型用例 |
|---|---|---|
| **二层** | 链路状态、MAC 学习、ARP 解析、VLAN 隔离与广播域边界、802.1Q VID、802.1p PCP、端口状态、生成树、双 IP 的 ARP 行为、跨网段 ARP 与广播域边界 | 13 条 |
| **三层** | 网关可达、跨 VLAN 路由、默认路由、TTL 逐跳递减、路径跳数、ARP 表、转发开关、静态路由、MTU、单子接口双 IP 源地址选择、跨网段双 IP 的路由与可达性 | 19 条 |
| **四层** | TCP 连接与三次握手、UDP 收发、防火墙策略（阻断/放行）、SNAT、DNAT 端口映射、连接跟踪、关闭端口、多 IP 服务绑定语义 | 11 条 |

**核心特性**

- **零容器依赖**：只依赖 `iproute2 / nftables / tcpdump / python3`，不需要 Docker；
- **完全隔离**：所有命名空间以 `etl-` 前缀命名，`ethlab down` 后宿主机无任何残留；
- **幂等**：`ethlab up` 可重复执行；`down` → `up` 循环稳定；
- **真实报文断言**：802.1Q 标签、TCP 三次握手、TTL 递减等均基于 **抓包解析**（自带纯 Python pcap 解析器），而非只看命令返回值；
- **配置外置**：网段 / VLAN / 端口 / 角色全部集中在 `configs/lab.json`，改环境不改代码；
- **报告可归档**：每次执行产出 JSON + 自包含 HTML 报告。

---

## 二、拓扑结构

```text
            ┌──────────── etl-sw（二层交换机 bridge etl-br0，VLAN 10/20/30）────────────┐
            │  p-h1(V10)   p-h2(V20)   p-h3(V30)   p-h4(trunk)   p-iso1(V10) p-iso2(V20)│
            │  p-dual(V10，单子接口双 IP 10.10.10.21/.22)                                │
            │  p-dualsub(V10，子接口上双网段 10.10.10.31 + 10.10.30.31)                │
            │                              p-rt（802.1Q trunk）                          │
            └───────────────────────────────┬────────────────────────────────────────────┘
                                            │  trunk
                            ┌───────────────▼───────────────┐
                            │  etl-rt（三层路由 / SVI 网关）  │  rt-v10 10.10.10.1/24
                            │  跨 VLAN 路由 + 静态路由        │  rt-v20 10.10.20.1/24
                            │  rt1 10.10.99.1/30 ────────────┼──► 互联段
                            └───────────────────────────────┼──┐
                                                            │  │
                            ┌───────────────────────────────▼──▼─────────────────────┐
                            │  etl-fw（防火墙 / 边界网关，nftables）                  │
                            │  fw0 互联 10.10.99.2/30 │ fw1 DMZ │ fw2 外部           │
                            │  filter(策略) + SNAT(masquerade) + DNAT(端口映射)        │
                            └───┬──────────────────────────────────────┬──────────────┘
                                │ 10.10.50.0/24                     │ 10.10.40.0/24
                    ┌───────────▼────────────┐        ┌────────────▼─────────────┐
                    │ etl-srv（DMZ 服务器）   │        │ etl-ext（外部网段对端）   │
                    │ 10.10.50.10            │        │ 10.10.40.10              │
                    │ TCP 8080/23/9001 UDP 9000│       └──────────────────────────┘
                    └────────────────────────┘
```

| 角色 | 命名空间 | 地址 | 说明 |
|---|---|---|---|
| 二层交换机 | `etl-sw` | — | bridge + VLAN 过滤，access/trunk 口 |
| 三层路由 | `etl-rt` | VLAN 网关 `10.10.1x.1` | SVI 子接口、跨 VLAN 路由 |
| 防火墙 | `etl-fw` | `10.10.99.2/30` `10.10.50.1` `10.10.40.1` | nftables filter/NAT/DNAT |
| 接入主机 | `etl-h1..h4` `etl-iso1/2` | `10.10.10.11` … | h4 为 trunk 口，iso1/iso2 为同网段跨 VLAN 对照组 |
| 双 IP 主机 | `etl-dual` | `eth0.10` 上 `10.10.10.21/24` + `10.10.10.22/24` | 单网卡单 VLAN 子接口双 IP 行为验证 |
| 跨网段双 IP 主机 | `etl-dualsub` | `eth0.10` 上 `10.10.10.31/24` + `10.10.30.31/24` | 第二个 IP 属另一网段：二层域与 IP 网段不匹配的验证 |
| DMZ 服务器 | `etl-srv` | `10.10.50.10` | HTTP/TCP/UDP 测试服务 |
| 外部对端 | `etl-ext` | `10.10.40.10` | 模拟外部网络 |

> 详细的地址规划、VLAN 过滤规则与 nftables 策略见 [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)。

---

## 三、快速开始

### 3.1 一键部署（推荐）

在一台干净的 Ubuntu（20.04 / 22.04 / 24.04）服务器上：

```bash
git clone <repo-url> ethernet-test-env && cd ethernet-test-env
sudo ./deploy.sh
```

`deploy.sh` 会完成：安装系统依赖 → 安装到 `/opt/ethlab` → 注册 systemd 开机自启动 →
部署拓扑 → 启动 DMZ 服务 → 冒烟测试。

常用参数：

```bash
./deploy.sh --no-start    # 只安装，不部署拓扑
./deploy.sh --stp         # 部署时开启生成树 STP
./deploy.sh --uninstall   # 彻底卸载（拆环境 + 删安装目录）
```

### 3.2 日常使用（服务器上执行）

```bash
ethlab up                 # 部署实验拓扑（幂等）
ethlab services start     # 启动 DMZ 测试服务
ethlab status             # 查看环境状态
ethlab test               # 执行全部 43 条用例，输出 JSON + HTML 报告
ethlab test --layers L2   # 只跑二层
ethlab test --names vlan_isolation,inter_vlan_route
ethlab test --html report.html --json report.json
ethlab exec --ns etl-h1 -- ip addr show    # 进入命名空间排查
ethlab firewall           # 查看防火墙规则
ethlab down               # 拆除环境（宿主机无残留）
```

### 3.3 用 systemd 管理

```bash
sudo systemctl start ethlab     # 部署拓扑 + 启动服务
sudo systemctl stop ethlab      # 拆除环境
sudo systemctl status ethlab
```

---

## 四、测试用例清单

完整说明（含断言细节）见 [`docs/CHECKS.md`](docs/CHECKS.md)。

| 层次 | 用例 | 验证内容 |
|---|---|---|
| L2 | `link_status` | 接入链路 UP 与地址配置 |
| L2 | `mac_learning` | 交换机 MAC 表学习 |
| L2 | `arp_resolution` | VLAN 内 ARP 请求/应答 |
| L2 | `vlan_isolation` | 同网段跨 VLAN 二层不可达 |
| L2 | `broadcast_domain` | 广播不跨 VLAN（抓包验证） |
| L2 | `vlan_tag_vid` | trunk 上 802.1Q VID 正确性 |
| L2 | `vlan_priority_pcp` | 802.1p PCP 重写（remarking） |
| L2 | `port_state` | 交换机端口转发状态 |
| L2 | `stp_state` | 生成树协议状态 |
| L2 | `dual_ip_arp_reply` | 双 IP 的 ARP 应答与 MAC 一致性 |
| L2 | `dual_ip_arp_request_source` | 主动 ARP 请求的源地址选择（固定为首选地址） |
| L2 | `dual_subnet_arp_source` | 跨网段 ARP 请求的源地址与 VLAN 标签 |
| L2 | `dual_subnet_broadcast_boundary` | 跨网段广播不进入目标 VLAN 广播域 |
| L3 | `gateway_reach` | 各 VLAN 网关可达性 |
| L3 | `inter_vlan_route` | 跨 VLAN 三层路由 |
| L3 | `default_route` | 默认路由与跨边界访问 |
| L3 | `ttl_decrement` | TTL 逐跳递减（抓包验证） |
| L3 | `path_hop_count` | TTL 受限 ping 逐跳探测 |
| L3 | `router_arp_table` | 路由器 ARP 表项 |
| L3 | `forwarding_enabled` | IP 转发开关 |
| L3 | `static_route` | 静态路由下发与生效 |
| L3 | `mtu_consistency` | 链路 MTU 一致性 |
| L3 | `dual_ip_primary_secondary` | 单子接口双 IP 的首选/次要地址关系 |
| L3 | `dual_ip_outbound_source` | 主动出站会话的源地址选择（固定为首选地址） |
| L3 | `dual_ip_inbound_reply_source` | 被动访问的回包源地址（与被访问地址一致） |
| L3 | `dual_ip_cross_vlan_route` | 双 IP 的跨 VLAN 路由可达性 |
| L3 | `dual_ip_src_select_fix` | 让出站使用指定源地址的修正方法（route src） |
| L3 | `dual_ip_mask_trap` | 第二个 IP 换网段的掩码/网关陷阱 |
| L3 | `dual_subnet_connected_routes` | 同一子接口上并存两条直连路由 |
| L3 | `dual_subnet_source_selection` | 源地址按目的网段选择 |
| L3 | `dual_subnet_unreachable` | 二层域不匹配导致的跨网段不可达（双向） |
| L3 | `dual_subnet_mask_trap` | 第二个 IP 掩码写错的陷阱（源地址漂移） |
| L4 | `tcp_connect` | TCP 连接建立 |
| L4 | `tcp_handshake` | 三次握手（SYN→SYN/ACK→ACK 序号连续性） |
| L4 | `udp_echo` | UDP 请求/应答 |
| L4 | `policy_block` | 防火墙策略阻断（telnet/23 被静默丢弃） |
| L4 | `policy_allow` | 防火墙策略放行 |
| L4 | `nat_snat` | SNAT 源地址转换 |
| L4 | `nat_dnat_portforward` | DNAT 端口映射（8443 → 8080） |
| L4 | `conntrack_state` | 连接跟踪表项与 NAT 转换 |
| L4 | `closed_port_refused` | 关闭端口返回 RST |
| L4 | `dual_ip_bind_semantics` | 多 IP 主机的服务绑定语义（具体 IP vs 0.0.0.0） |
| L4 | `dual_subnet_bind_semantics` | 跨网段 IP 上的服务绑定语义 |

---

## 五、报告

每次 `ethlab test` 会在 `${TMPDIR:-/tmp}/ethlab/` 下生成：

- `report-<时间戳>.json`：机器可读，逐用例含断言明细；
- `report-<时间戳>.html`：自包含单文件（无外部依赖），含统计卡片、分层用例表与明细。

示例报告：[`docs/sample-report.html`](docs/sample-report.html)（在浏览器中打开）。

---

## 六、目录结构

```text
.
├── deploy.sh                  # 一键部署脚本（依赖安装 + 安装 + 部署 + 自启动）
├── Makefile                   # 常用操作封装（本机侧只做同步/静态检查）
├── pyproject.toml             # Python 包定义（ethlab 命令行入口）
├── configs/
│   ├── lab.json.example       # 拓扑覆盖模板（网段/VLAN/主机，含双 IP 主机）
│   └── lab.env.example        # 部署目标模板（SSH 主机/用户/路径）
├── docs/
│   ├── ARCHITECTURE.md        # 拓扑与协议设计细节
│   ├── CHECKS.md              # 用例清单与断言说明
│   ├── USAGE.md               # 使用手册与排障
│   └── sample-report.html     # 示例报告
├── scripts/
│   ├── sync.sh                # 本地 → 服务器 一键同步（读 configs/lab.env）
│   └── verify.sh              # 服务器端全量验证（语法→单测→集成→功能用例）
├── src/ethlab/
│   ├── cli.py                 # 命令行入口
│   ├── config.py              # 拓扑声明 + JSON 覆盖
│   ├── topology.py            # netns/veth/bridge/VLAN 构建器
│   ├── firewall.py            # nftables 规则集
│   ├── checks/                # L2 / L3 / L4 用例
│   ├── probe.py               # 命名空间内的协议探针
│   ├── pcap.py                # 纯 Python pcap / 802.1Q / ICMP / TCP 解析
│   ├── runner.py              # 用例执行器
│   └── report.py              # JSON / HTML 报告
└── tests/                     # pytest 单元测试 + 集成测试（均在服务器执行）
```

---

## 七、本地（Mac）使用边界：只做工程文件备份

> **约定：Mac 侧不安装任何依赖、不运行任何测试、不生成任何运行产物。**
> 依赖安装、拓扑部署、配置验证、功能测试全部在**实验服务器**上完成
> （服务器坏了重装系统即可，本机环境零污染）。

本机只做两件事：

```bash
# 1) 同步工程文件到服务器（目标信息取自不入库的 configs/lab.env）
bash scripts/sync.sh

# 2) 纯文件级检查（不写字节码、不产生缓存）
make lint
```

服务器侧的完整验证链路（**所有验证都在这里跑**）：

```bash
# 在服务器上，一条命令跑完：语法检查 → 离线单测 → 集成测试 → 43 条功能用例
bash scripts/verify.sh

# 或分步执行
sudo $PREFIX/venv/bin/python -m pytest tests -m "not integration" -q   # 离线单测
sudo $PREFIX/venv/bin/python -m pytest tests -m "integration" -q       # 集成测试
sudo ethlab test                                                      # 功能用例
```

说明：

- `tests/` 中的**离线单元测试**（拓扑配置一致性、pcap/802.1Q/ICMP/TCP 解析、报告生成、
  执行器容错）同样在服务器上执行，只是它们不依赖 root、不依赖已部署环境；
- `tests/test_integration.py` 需要已部署的实验环境，由 `scripts/verify.sh` 自动准备；
- 抓包文件、报告、服务日志统一落在服务器 `${TMPDIR:-/tmp}/ethlab/`，不进入版本库。

---

## 八、安全与脱敏

- 本仓库**不包含任何真实服务器地址、账号、密码、SSH 私钥或个人绝对路径**；
- 部署目标写在 `.gitignore` 的 `configs/lab.env` 中，仓库仅保留 `configs/lab.env.example` 模板；
- 抓包文件、报告、临时状态统一落在 `${TMPDIR:-/tmp}/ethlab/`，不进入版本库。

---

## 九、许可

MIT，见 [`LICENSE`](LICENSE)。
