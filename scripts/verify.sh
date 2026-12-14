#!/usr/bin/env bash
# 服务器端全量验证（**只在实验服务器上执行**，本地 Mac 不做任何安装与测试）
#
# 依次执行：
#   1. 语法检查（compileall）
#   2. 离线单元测试（不需要 root 的纯逻辑用例）
#   3. 部署/刷新实验拓扑 + 启动 DMZ 服务
#   4. 集成测试（pytest -m integration，针对已部署环境）
#   5. 功能用例全量执行（ethlab test，L2/L3/L4 共 27 条）
#
# 用法（服务器上）：
#   bash scripts/verify.sh                # 使用 /opt/ethlab 下的安装副本
#   bash scripts/verify.sh /path/to/repo   # 使用指定源码目录
set -euo pipefail

REPO_DIR="${1:-/opt/ethlab}"
PREFIX="${ETHLAB_PREFIX:-/opt/ethlab}"
VENV="$PREFIX/venv"
PY="$VENV/bin/python"
ETHLAB="$VENV/bin/ethlab"

log()  { printf '\033[1;36m[verify]\033[0m %s\n' "$*"; }
step() { printf '\n\033[1;32m=== %s ===\033[0m\n' "$*"; }
fail() { printf '\033[1;31m[verify] 失败: %s\033[0m\n' "$*" >&2; exit 1; }

[[ -x "$PY" ]] || fail "未找到 $PY，请先在服务器上执行 deploy.sh 完成安装"
[[ -d "$REPO_DIR/tests" ]] || fail "源码目录缺少 tests/：$REPO_DIR"

export PYTHONDONTWRITEBYTECODE=1
export PYTHONPATH="$REPO_DIR/src${PYTHONPATH:+:$PYTHONPATH}"

step "1/5 静态检查（语法 / 模板 / 脱敏）"
"$PY" "$REPO_DIR/scripts/lint.py" || fail "静态检查未通过"
"$PY" -m compileall -q "$REPO_DIR/src" "$REPO_DIR/tests" || fail "语法检查未通过"

step "2/5 离线单元测试"
"$PY" -m pytest "$REPO_DIR/tests" -m "not integration" -q || fail "离线单元测试未通过"

step "3/5 部署拓扑并启动服务"
sudo "$ETHLAB" up >/dev/null || fail "拓扑部署失败"
sudo "$ETHLAB" services start || fail "服务启动失败"

step "4/5 集成测试（针对已部署环境）"
# sudo 默认会重置环境变量，这里显式透传 PYTHONPATH
sudo env PYTHONPATH="$PYTHONPATH" PYTHONDONTWRITEBYTECODE=1 \
  "$PY" -m pytest "$REPO_DIR/tests" -m "integration" -q || fail "集成测试未通过"

step "5/5 功能用例全量执行"
sudo env PYTHONPATH="$PYTHONPATH" "$ETHLAB" test || fail "功能用例存在失败项（详见上方报告）"

log "全部验证通过 ✅"
