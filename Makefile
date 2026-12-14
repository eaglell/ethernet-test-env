# 以太网测试验证环境 —— 常用操作
#
#   make deploy      在目标服务器上一键部署
#   make up/down     本地（已安装 ethlab 时）部署/拆除拓扑
#   make test        执行全部用例并生成报告
#   make unit        只跑不依赖 root 的单元测试

PY      ?= python3
PREFIX  ?= /opt/ethlab
ETHLAB  ?= $(PREFIX)/venv/bin/ethlab
SUDO    ?= sudo

.PHONY: help deploy up down status test test-l2 test-l3 test-l4 report unit lint clean uninstall

help:
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-12s\033[0m %s\n", $$1, $$2}'

deploy:            ## 在服务器上一键部署（依赖安装 + 安装 + 部署拓扑）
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

unit:              ## 运行不依赖 root 的单元测试
	$(PY) -m pytest tests -m "not integration" -q

lint:              ## 语法检查与静态检查
	$(PY) -m compileall -q src tests
	@command -v ruff >/dev/null && ruff check src tests || echo "(未安装 ruff，跳过)"

clean:             ## 清理本地构建产物
	rm -rf build dist src/*.egg-info .pytest_cache report.html report.json
	find . -name '__pycache__' -type d -prune -exec rm -rf {} +
