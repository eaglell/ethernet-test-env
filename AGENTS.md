# AGENTS.md — 以太网测试验证环境 协作与开发约定

## 项目定位

本项目是面向 **二层 802.1Q / 三层路由 / 四层 TCP·UDP·NAT** 的可重复自动化验证环境，
核心目标是：**一条命令独立部署、跑完整分层用例、产出可归档报告、随环境变化只改配置不改代码**。

## 强制安全与脱敏红线（每次提交前必检）

1. **严禁**将任何真实服务器公网/内网 IP、服务器用户名、密码、个人邮箱、SSH 私钥或本机绝对个人路径提交到 Git 仓库、示例配置或截图里。
2. 部署目标信息只允许出现在 `.gitignore` 的 `configs/lab.env`；仓库仅保留 `configs/lab.env.example` 模板。
3. 拓扑参数可入库（`configs/lab.json.example`），但示例值不得取自生产网段。
4. 抓包文件、报告、服务日志统一落在 `${TMPDIR:-/tmp}/ethlab/`，不得进入版本库。
5. Git 推送使用账号 `eaglell`（SSH 通道 `git@github.com:eaglell/<repo>.git`），提交邮箱使用 GitHub noreply 邮箱。

## 目录与架构速览

- `src/ethlab/config.py`：拓扑声明（VLAN/主机/路由器/防火墙）+ JSON 覆盖加载。**新增网段、VLAN、端口、角色一律改这里或 `configs/lab.json`，禁止在其它模块硬编码。**
- `src/ethlab/topology.py`：netns / veth / bridge / VLAN 子接口 / sysctl / 默认路由的构建器。**必须保持幂等**：`up` 可重复执行，`down` 后宿主机无残留。
- `src/ethlab/firewall.py`：nftables 规则集（filter + SNAT + DNAT）。策略变更集中在此，测试用例只做断言不做策略配置。
- `src/ethlab/checks/`：分层用例（`l2.py` / `l3.py` / `l4.py`），用 `@registry.check("L2", name, title)` 注册。
- `src/ethlab/pcap.py`：纯标准库 pcap / Ethernet / 802.1Q / IPv4 / ICMP / TCP 解析器，**禁止引入第三方抓包依赖**。
- `src/ethlab/probe.py`：在被测命名空间内执行的协议探针（TCP/UDP/HTTP），输出统一为 JSON。
- `src/ethlab/runner.py` + `report.py`：执行器与 JSON/HTML 报告。
- `tests/`：离线单元测试（无需 root）与需部署环境的集成测试（`-m integration`）。

## 编码约定

- 仅使用 Python 标准库；不引入运行时第三方依赖。
- 所有命令通过 `src/ethlab/exec.py` 执行，顺序固定为 `[sudo -n] [ip netns exec NS] <cmd>`
  （**非 root 无法直接进入 netns**，顺序不可调整）。
- 新增用例必须给出明确的失败诊断信息（包含实际观察值），不得只写 "assert" 失败。
- 断言优先使用**抓包/查表得到的真实数据**，不要只依赖命令返回码。

## 构建与验证命令（**一律在实验服务器上执行**）

> 本机（Mac）只做工程文件备份/编辑/同步：**不安装依赖、不运行测试、不产生运行产物**。
> 服务器坏了重装系统即可，本地环境必须零污染。

- 服务器全量验证（语法 → 离线单测 → 集成测试 → 功能用例）：`bash scripts/verify.sh`
- 服务器功能用例：`sudo ethlab test`
- 服务器离线单测：`sudo /opt/ethlab/venv/bin/python -m pytest tests -m "not integration" -q`
- 服务器集成测试：`sudo /opt/ethlab/venv/bin/python -m pytest tests -m "integration" -q`
- 服务器一键部署：`bash deploy.sh`
- 本机仅允许：`bash scripts/sync.sh`（同步）与 `make lint`（只读语法检查，不写字节码）

## 变更纪律

- 改动拓扑、端口或网段时，**必须同步更新** `README.md`、`docs/CHECKS.md`、`docs/ARCHITECTURE.md` 与 `configs/lab.json.example`。
- 提交信息使用中文/英文均可，但需写清"改了什么 / 为什么"；破坏性变更需在正文标注迁移方式。
