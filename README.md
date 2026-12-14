# 以太网测试验证环境（Ethernet Test & Verification Environment）

> 面向 **二层 Ethernet/802.1Q、三层 IP/路由、四层 TCP/UDP/NAT** 的可重复自动化验证环境。
>
> 全部实验资源（交换机、路由器、防火墙、接入主机、DMZ 服务器、外部对端）都运行在独立的
> `network namespace` 中，**不触碰宿主机既有网络**，一条命令即可部署 / 拆除 / 复测。

---

## 一、能力全景

| 层次 | 验证对象 | 典型用例 |
|---|---|---|
| **二层** | 链路状态、MAC 学习、ARP 解析、VLAN 隔离与广播域边界、802.1Q VID、802.1p PCP、端口状态、生成树 | 8 条 |
| **三层** | 网关可达、跨 VLAN 路由、默认路由、TTL 逐跳递减、路径跳数、ARP 表、转发开关、静态路由、MTU | 9 条 |
| **四层** | TCP 连接与三次握手、UDP 收发、防火墙策略（阻断/放行）、SNAT、DNAT 端口映射、连接跟踪、关闭端口 | 9 条 |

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
            │  p-h1(V10)   p-h2(V20)   p-h3(V30)   p-h4(trunk)   p-iso1(V10) p-iso2(V20) │
            │                              p-rt（802.1Q trunk）                           │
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

### 3.2 日常使用

```bash
ethlab up                 # 部署实验拓扑（幂等）
ethlab services start     # 启动 DMZ 测试服务
ethlab status             # 查看环境状态
ethlab test               # 执行全部 27 条用例，输出 JSON + HTML 报告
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
| L3 | `gateway_reach` | 各 VLAN 网关可达性 |
| L3 | `inter_vlan_route` | 跨 VLAN 三层路由 |
| L3 | `default_route` | 默认路由与跨边界访问 |
| L3 | `ttl_decrement` | TTL 逐跳递减（抓包验证） |
| L3 | `path_hop_count` | TTL 受限 ping 逐跳探测 |
| L3 | `router_arp_table` | 路由器 ARP 表项 |
| L3 | `forwarding_enabled` | IP 转发开关 |
| L3 | `static_route` | 静态路由下发与生效 |
| L3 | `mtu_consistency` | 链路 MTU 一致性 |
| L4 | `tcp_connect` | TCP 连接建立 |
| L4 | `tcp_handshake` | 三次握手（SYN→SYN/ACK→ACK 序号连续性） |
| L4 | `udp_echo` | UDP 请求/应答 |
| L4 | `policy_block` | 防火墙策略阻断（telnet/23 被静默丢弃） |
| L4 | `policy_allow` | 防火墙策略放行 |
| L4 | `nat_snat` | SNAT 源地址转换 |
| L4 | `nat_dnat_portforward` | DNAT 端口映射（8443 → 8080） |
| L4 | `conntrack_state` | 连接跟踪表项与 NAT 转换 |
| L4 | `closed_port_refused` | 关闭端口返回 RST |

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
├── Makefile                   # 常用操作封装
├── pyproject.toml             # Python 包定义（ethlab 命令行入口）
├── configs/
│   ├── lab.json.example       # 拓扑覆盖模板（网段/VLAN/主机）
│   └── lab.env.example        # 部署目标模板（SSH 主机/用户/路径）
├── docs/
│   ├── ARCHITECTURE.md        # 拓扑与协议设计细节
│   ├── CHECKS.md              # 用例清单与断言说明
│   ├── USAGE.md               # 使用手册与排障
│   └── sample-report.html     # 示例报告
├── scripts/sync.sh            # 本地 → 服务器 一键同步（读 configs/lab.env）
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
└── tests/                     # pytest 单元测试 + 集成测试
```

---

## 七、本地（Mac）备份用法

Mac 侧不跑 netns（macOS 不支持），但可以：

```bash
python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"
.venv/bin/python -m pytest tests -m "not integration" -q   # 22 条离线单元测试
```

离线单元测试覆盖：拓扑配置一致性、pcap/802.1Q/ICMP/TCP 解析、报告生成、用例执行器异常处理。
集成用例（`-m integration`）需要在 Linux 上部署好实验环境后运行。

---

## 八、安全与脱敏

- 本仓库**不包含任何真实服务器地址、账号、密码、SSH 私钥或个人绝对路径**；
- 部署目标写在 `.gitignore` 的 `configs/lab.env` 中，仓库仅保留 `configs/lab.env.example` 模板；
- 抓包文件、报告、临时状态统一落在 `${TMPDIR:-/tmp}/ethlab/`，不进入版本库。

---

## 九、许可

MIT，见 [`LICENSE`](LICENSE)。
