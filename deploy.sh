#!/usr/bin/env bash
# 以太网测试验证环境 —— 一键部署脚本
#
# 用法：
#   ./deploy.sh                # 安装依赖 + 安装到 /opt/ethlab + 部署拓扑
#   ./deploy.sh --no-start     # 只安装，不部署拓扑
#   ./deploy.sh --stp          # 部署时启用生成树
#   ./deploy.sh --uninstall    # 彻底卸载
#
# 适用于 Ubuntu 20.04 / 22.04 / 24.04（其他 Debian 系同样适用）。
set -euo pipefail

PREFIX="${ETHLAB_PREFIX:-/opt/ethlab}"
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
START=1
STP=0
UNINSTALL=0

log()  { printf '\033[1;36m[ethlab]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[ethlab]\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31m[ethlab]\033[0m %s\n' "$*" >&2; exit 1; }

for arg in "$@"; do
  case "$arg" in
    --no-start) START=0 ;;
    --stp) STP=1 ;;
    --uninstall) UNINSTALL=1 ;;
    --prefix=*) PREFIX="${arg#*=}" ;;
    -h|--help)
      sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'
      exit 0 ;;
    *) die "未知参数: $arg" ;;
  esac
done

SUDO=""
[[ $EUID -eq 0 ]] || SUDO="sudo"
$SUDO true 2>/dev/null || die "需要 root 权限（或可用的 sudo）"

# ---------------------------------------------------------------- 卸载 ---- #
if [[ $UNINSTALL -eq 1 ]]; then
  log "拆除实验拓扑 ..."
  [[ -x "$PREFIX/venv/bin/ethlab" ]] && $SUDO "$PREFIX/venv/bin/ethlab" down || true
  log "删除 systemd 服务与安装目录 ..."
  $SUDO rm -f /etc/systemd/system/ethlab.service
  $SUDO systemctl daemon-reload 2>/dev/null || true
  $SUDO rm -rf "$PREFIX" /usr/local/bin/ethlab
  log "卸载完成"
  exit 0
fi

# ------------------------------------------------------------ 依赖安装 ---- #
log "安装系统依赖 ..."
export DEBIAN_FRONTEND=noninteractive
$SUDO apt-get update -qq
$SUDO apt-get install -y --no-install-recommends \
  iproute2 nftables tcpdump iputils-ping netcat-openbsd socat \
  bridge-utils ethtool iperf3 conntrack jq \
  python3 python3-venv python3-pip ca-certificates \
  >/dev/null
log "依赖就绪"

# -------------------------------------------------------------- 安装 ---- #
log "安装到 $PREFIX ..."
$SUDO rm -rf "$PREFIX"
$SUDO mkdir -p "$PREFIX"
$SUDO cp -r "$REPO_DIR/src" "$PREFIX/src"
$SUDO cp -r "$REPO_DIR/tests" "$PREFIX/tests"
$SUDO cp "$REPO_DIR/pyproject.toml" "$REPO_DIR/README.md" "$PREFIX/" 2>/dev/null || true
$SUDO python3 -m venv "$PREFIX/venv"
$SUDO "$PREFIX/venv/bin/pip" install --quiet --upgrade pip setuptools wheel
$SUDO "$PREFIX/venv/bin/pip" install --quiet "$PREFIX"
# 服务器侧验证所需（单元测试 / 集成测试）
$SUDO "$PREFIX/venv/bin/pip" install --quiet pytest
$SUDO ln -sf "$PREFIX/venv/bin/ethlab" /usr/local/bin/ethlab
log "安装完成：$(command -v ethlab)"

# ------------------------------------------------------- systemd 自启动 -- #
if [[ $START -eq 1 ]]; then
  log "注册 systemd 开机自启动（ethlab.service）..."
  $SUDO tee /etc/systemd/system/ethlab.service >/dev/null <<EOF
[Unit]
Description=ethlab 以太网测试验证环境
After=network.target
Wants=network.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$PREFIX/venv/bin/ethlab up
ExecStartPost=$PREFIX/venv/bin/ethlab services start
ExecStop=$PREFIX/venv/bin/ethlab down
TimeoutStartSec=300

[Install]
WantedBy=multi-user.target
EOF
  $SUDO systemctl daemon-reload
  $SUDO systemctl enable ethlab.service >/dev/null 2>&1 || true
fi

# ------------------------------------------------------------ 部署拓扑 ---- #
if [[ $START -eq 1 ]]; then
  log "部署实验拓扑 ..."
  STP_FLAG=""
  [[ $STP -eq 1 ]] && STP_FLAG="--stp"
  $SUDO "$PREFIX/venv/bin/ethlab" up $STP_FLAG
  $SUDO "$PREFIX/venv/bin/ethlab" services start
  log "执行冒烟测试 ..."
  $SUDO "$PREFIX/venv/bin/ethlab" test --layers L2,L3 --names vlan_isolation,inter_vlan_route \
    || warn "冒烟测试存在失败项，可用 'ethlab test' 查看完整报告"
fi

cat <<EOF

$(log "部署完成")

  常用命令：
    ethlab status              查看实验环境状态
    ethlab test                执行全部 L2/L3/L4 用例并生成报告
    ethlab test --layers L2    只跑二层用例
    ethlab test --html r.html  指定 HTML 报告路径
    ethlab exec --ns etl-h1 -- ip addr   进入命名空间排查
    ethlab down                拆除实验环境

  服务器端全量验证（语法检查 + 离线单测 + 集成测试 + 功能用例）：
    bash scripts/verify.sh            # 在源码目录下执行
    sudo $PREFIX/venv/bin/python -m pytest $PREFIX/tests -m "not integration" -q

  报告默认输出目录: ${TMPDIR:-/tmp}/ethlab/
EOF
