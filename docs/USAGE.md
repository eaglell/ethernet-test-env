# 使用手册

## 一、安装与部署

### 1.1 前置条件

- Ubuntu 20.04 / 22.04 / 24.04（Debian 系同理），`root` 或免密 `sudo`；
- 内核需支持 `network namespace`、`veth`、`bridge VLAN 过滤`、`nftables`；
- Python ≥ 3.9（仅标准库）。

### 1.2 一键部署

```bash
sudo ./deploy.sh              # 安装依赖 + 安装 + 部署 + 自启动 + 冒烟测试
sudo ./deploy.sh --no-start   # 只安装
sudo ./deploy.sh --stp        # 开启生成树
sudo ./deploy.sh --uninstall  # 彻底卸载
```

部署完成后：

```text
/opt/ethlab/venv/bin/ethlab   # 安装位置
/usr/local/bin/ethlab         # 全局命令
/etc/systemd/system/ethlab.service   # 开机自启动
```

### 1.3 手动部署（不使用脚本）

```bash
sudo apt-get install -y iproute2 nftables tcpdump iputils-ping netcat-openbsd \
    socat bridge-utils ethtool iperf3 conntrack jq python3 python3-venv python3-pip
sudo mkdir -p /opt/ethlab && sudo cp -r src /opt/ethlab/src
sudo python3 -m venv /opt/ethlab/venv
sudo /opt/ethlab/venv/bin/pip install /opt/ethlab
sudo ln -sf /opt/ethlab/venv/bin/ethlab /usr/local/bin/ethlab
sudo ethlab up && sudo ethlab services start
```

---

## 二、命令手册

| 命令 | 说明 |
|---|---|
| `ethlab up [--stp]` | 部署实验拓扑（幂等；先自动清理旧环境） |
| `ethlab down` | 拆除全部实验资源（宿主机无残留） |
| `ethlab status` | 查看命名空间、bridge、服务进程与状态文件 |
| `ethlab describe` | 打印拓扑规划（VLAN、地址、角色） |
| `ethlab test` | 执行用例，产出 JSON + HTML 报告 |
| `ethlab test --layers L2,L3` | 只执行指定层次 |
| `ethlab test --names a,b` | 只执行指定用例 |
| `ethlab test --stop-on-fail` | 首个失败即停止 |
| `ethlab test --html r.html --json r.json` | 指定报告路径 |
| `ethlab exec --ns etl-h1 -- <cmd>` | 在命名空间内执行任意命令 |
| `ethlab firewall [--ns etl-fw]` | 查看防火墙 nftables 规则 |
| `ethlab services start\|stop\|status` | 管理 DMZ 测试服务 |

全局 `-v/--verbose` 打开调试日志（打印每条实际执行的命令）。

---

## 三、报告

- 默认输出：`${TMPDIR:-/tmp}/ethlab/report-<时间戳>.{json,html}`；
- JSON 结构：`meta`（生成时间、主机）、`summary`（统计）、`results[]`（逐用例断言明细）；
- HTML 为自包含单文件，可直接下载或归档；
- `ethlab test` 退出码：全部通过 `0`，存在失败 `1`，环境未部署 `2`（便于 CI 集成）。

CI 用法示例：

```bash
sudo ethlab up && sudo ethlab services start
sudo ethlab test --html artifacts/ethlab-report.html --json artifacts/ethlab-report.json
```

---

## 四、服务器端全量验证

所有验证、配置检查与测试**都在实验服务器上执行**（本机只做工程文件备份与同步）。

```bash
# 一条命令跑完整链路：语法检查 → 离线单测 → 部署拓扑 → 集成测试 → 36 条功能用例
bash scripts/verify.sh

# 分步执行
sudo /opt/ethlab/venv/bin/python -m compileall -q src tests          # 语法
sudo /opt/ethlab/venv/bin/python -m pytest tests -m "not integration" -q  # 离线单测
sudo /opt/ethlab/venv/bin/python -m pytest tests -m "integration" -q      # 集成测试
sudo ethlab test                                                      # 功能用例
```

`scripts/verify.sh` 会自动完成拓扑部署与服务启动，并在任一环节失败时以非零码退出，便于接入 CI。

---

## 五、常见问题

| 现象 | 原因与处理 |
|---|---|
| `ethlab: command not found` | 未安装或未建软链：`sudo ln -sf /opt/ethlab/venv/bin/ethlab /usr/local/bin/ethlab` |
| `Permission denied (publickey,password)` | `ip netns exec` 需要 root，请用 `sudo ethlab ...` |
| `Nexthop has invalid gateway` | 主机地址未带掩码被装成 /32，检查 `configs/lab.json` 中的 `ip` 是否带 `/24` |
| 跨 VLAN/跨边界不通 | 防火墙缺少默认路由（回程报文无路可走）；检查 `ip route` in `etl-fw` |
| 抓到报文但 PCP 为 0 | `vlan modify` 动作需作用在 **trunk 父接口**（`eth0`）而非 VLAN 子接口 |
| `nft` 规则集为空 | 规则灌入失败，看 `ethlab up` 的错误输出（nft 语法错误会直接报行号） |
| 端口 UP 但不转发 | bridge 未开 `vlan_filtering`；或 trunk 口未加入对应 VLAN |
| 抓包看不到报文 | 抓包接口选错（应在交换机 netns 内抓 `p-*`，或在主机 ns 内抓 `eth0`） |
| 服务起不来 | 查看 `cat ${TMPDIR:-/tmp}/ethlab/services.log` |

### 常用排查命令

```bash
sudo ip netns list
sudo ip netns exec etl-sw bridge vlan show
sudo ip netns exec etl-sw bridge fdb show br etl-br0
sudo ip netns exec etl-rt ip route; sudo ip netns exec etl-rt ip neigh
sudo ip netns exec etl-fw nft list ruleset
sudo ip netns exec etl-fw conntrack -L
sudo ip netns exec etl-h1 tcpdump -i eth0 -nn -e icmp
```

---

## 六、定制与二次开发

| 需求 | 操作 |
|---|---|
| 改网段/VLAN/主机 | 复制 `configs/lab.json.example` → `configs/lab.json` 后编辑（或用 `ETHLAB_CONFIG` 指定路径） |
| 加用例 | 在 `src/ethlab/checks/l2.py`/`l3.py`/`l4.py` 中 `@registry.check(...)` 注册 |
| 改防火墙策略 | 编辑 `src/ethlab/firewall.py` 的 `ruleset()` |
| 加测试服务/端口 | 编辑 `src/ethlab/services.py` 的 `SERVICES` 表 |
| 同步到服务器 | 本机 `bash scripts/sync.sh`（读 `configs/lab.env`） |
| 全量验证 | 服务器 `bash scripts/verify.sh` |
| 离线单测 | 服务器 `sudo /opt/ethlab/venv/bin/python -m pytest tests -m "not integration" -q` |
| 集成测试 | 服务器 `sudo /opt/ethlab/venv/bin/python -m pytest tests -m "integration" -q`（需已部署环境） |

> 本机（Mac）不安装依赖、不运行测试，仅执行 `scripts/sync.sh`（文件同步）与 `make lint`
> （只读语法检查，不写字节码），确保本地环境零污染。
