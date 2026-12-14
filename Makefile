# 以太网测试验证环境 —— 操作入口
#
# 重要分工：
#   * 本机（Mac）只做"工程文件备份/编辑/同步"，**不安装依赖、不运行测试**；
#   * 所有安装、配置、验证、测试都在**实验服务器**上执行。
#
# 本机可用目标（只读写文件 / 走 SSH）：
#   make sync      同步工程文件到服务器并部署
#   make verify    在服务器上执行全量验证（语法→单测→集成→功能用例）
#   make lint      仅做本地语法检查（不写任何字节码文件）
#
# 以下目标需在服务器上执行（或先 SSH 登录服务器再 make）：
#   make deploy / up / down / status / test / test-l2 / test-l3 / test-l4 / report

SHELL  := /bin/bash
PY     ?= python3
PREFIX ?= /opt/ethlab
ETHLAB ?= $(PREFIX)/venv/bin/ethlab
SUDO   ?= sudo
HOST   ?= $(shell sed -n 's/^ETHLAB_SSH_HOST=//p' configs/lab.env 2>/dev/null)

.PHONY: help sync verify lint deploy uninstall up down status test test-l2 test-l3 test-l4 report unit

help:
	@echo "本机（Mac）仅做工程文件备份与同步："
	@grep -E '^(sync|verify|lint):.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-12s\033[0m %s\n", $$1, $$2}'
	@echo ""
	@echo "服务器侧命令（SSH 登录服务器后执行）："
	@grep -E '^(deploy|uninstall|up|down|status|test|test-l2|test-l3|test-l4|report|unit):.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-12s\033[0m %s\n", $$1, $$2}'

# ---------------- 本机（Mac）侧：只做文件同步与静态检查 ---------------- #
sync:              ## 同步工程文件到实验服务器（读 configs/lab.env）
	bash scripts/sync.sh

verify:            ## 在服务器上执行全量验证（语法→单测→集成→功能用例）
	@test -n "$(HOST)" || { echo "未找到目标主机，请先配置 configs/lab.env"; exit 1; }
	ssh $(HOST) 'bash /tmp/ethlab-src/scripts/verify.sh /tmp/ethlab-src'

lint:              ## 本地静态检查（只读：语法/模板/脱敏，不写任何文件）
	@PYTHONDONTWRITEBYTECODE=1 $(PY) scripts/lint.py

# ---------------- 服务器侧命令 ---------------- #
deploy:            ## 一键部署（依赖安装 + 安装 + 部署拓扑 + 自启动）
	bash deploy.sh

uninstall:         ## 卸载并清除全部资源
	bash deploy.sh --uninstall

up:                ## 部署实验拓扑
	$(SUDO) $(ETHLAB) up

down:              ## 拆除实验拓扑
	$(SUDO) $(ETHLAB) down

status:            ## 查看实验环境状态
	$(SUDO) $(ETHLAB) status

test:              ## 执行全部 L2/L3/L4 用例
	$(SUDO) $(ETHLAB) test

test-l2:           ## 只执行二层用例
	$(SUDO) $(ETHLAB) test --layers L2

test-l3:           ## 只执行三层用例
	$(SUDO) $(ETHLAB) test --layers L3

test-l4:           ## 只执行四层用例
	$(SUDO) $(ETHLAB) test --layers L4

report:            ## 生成 HTML 报告到 ./report.html
	$(SUDO) $(ETHLAB) test --html report.html --json report.json

unit:              ## 服务器上跑离线单元测试（不需要 root）
	$(PREFIX)/venv/bin/python -m pytest tests -m "not integration" -q
