#!/usr/bin/env bash
# 本地 → 实验服务器：一键同步 + 重装 + 部署 + 测试
#
# 目标服务器信息从 configs/lab.env 读取（该文件不入库）。
#   cp configs/lab.env.example configs/lab.env && vi configs/lab.env
#
# 用法:
#   ./scripts/sync.sh            # 同步 + 重装 + 部署 + 全量用例
#   ./scripts/sync.sh --no-test  # 只同步 + 重装 + 部署
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="$REPO_DIR/configs/lab.env"
DO_TEST=1

for arg in "$@"; do
  case "$arg" in
    --no-test) DO_TEST=0 ;;
    -h|--help) sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "未知参数: $arg" >&2; exit 1 ;;
  esac
done

[[ -f "$ENV_FILE" ]] || { echo "缺少 $ENV_FILE，请先从 configs/lab.env.example 复制并填写" >&2; exit 1; }
# shellcheck disable=SC1090
set -a; source "$ENV_FILE"; set +a

HOST="${ETHLAB_SSH_HOST:?ETHLAB_SSH_HOST 未设置}"
USER_="${ETHLAB_SSH_USER:?ETHLAB_SSH_USER 未设置，请先在 configs/lab.env 中填写}"
REMOTE_SRC="${ETHLAB_REMOTE_SRC:-/tmp/ethlab-src}"
PREFIX="${ETHLAB_PREFIX:-/opt/ethlab}"

log() { printf '\033[1;36m[sync]\033[0m %s\n' "$*"; }

log "同步源码到 $USER_@$HOST:$REMOTE_SRC"
rsync -az --delete \
  --exclude '.git' --exclude '.venv' --exclude '__pycache__' \
  --exclude '.pytest_cache' --exclude 'configs/lab.env' \
  "$REPO_DIR/" "$USER_@$HOST:$REMOTE_SRC/"

log "重装到 $PREFIX 并部署拓扑"
ssh "$USER_@$HOST" "sudo rm -rf $PREFIX/src && sudo cp -r $REMOTE_SRC/src $PREFIX/src && \
  sudo $PREFIX/venv/bin/pip install --quiet --force-reinstall --no-deps $PREFIX && \
  sudo $PREFIX/venv/bin/ethlab up && \
  sudo $PREFIX/venv/bin/ethlab services start"

if [[ $DO_TEST -eq 1 ]]; then
  log "执行全部用例"
  ssh "$USER_@$HOST" "sudo $PREFIX/venv/bin/ethlab test"
fi
