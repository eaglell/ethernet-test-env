"""报告生成与执行器框架的单元测试。"""

from __future__ import annotations

import json

from ethlab.checks import CheckResult, Context, registry
from ethlab.config import DEFAULT_TOPOLOGY
from ethlab.report import build_payload, render_html, write_html, write_json
from ethlab.runner import run_checks, summarize


def _results() -> list[CheckResult]:
    return [
        CheckResult("link_status", "L2", "接入链路 UP 状态与地址配置", True,
                    "2 个主机链路正常", {"h1": "eth0 UP"}, 0.12),
        CheckResult("vlan_isolation", "L2", "跨 VLAN 二层隔离", False,
                    "隔离失效", {"target": "10.10.60.12"}, 0.4),
        CheckResult("tcp_connect", "L4", "TCP 连接建立", True, "连接成功", {}, 0.05),
        CheckResult("conntrack_state", "L4", "连接跟踪状态", True, "跳过", {}, 0.0,
                    skipped=True),
    ]


def test_summarize_counts():
    summary = summarize(_results())
    assert summary["total"] == 4
    assert summary["passed"] == 2
    assert summary["failed"] == 1
    assert summary["skipped"] == 1
    assert summary["by_layer"]["L2"]["fail"] == 1


def test_build_payload_serialisable():
    payload = build_payload(_results(), summarize(_results()))
    text = json.dumps(payload, ensure_ascii=False)
    assert "接入链路" in text
    assert payload["meta"]["host"]


def test_render_html_contains_markers():
    html = render_html(_results(), summarize(_results()))
    assert "以太网测试验证报告" in html
    assert "PASS" in html and "FAIL" in html and "SKIP" in html
    assert "vlan_isolation" in html


def test_write_reports(tmp_path):
    results = _results()
    summary = summarize(results)
    jpath = write_json(results, summary, str(tmp_path / "r.json"))
    hpath = write_html(results, summary, str(tmp_path / "r.html"))
    with open(jpath, encoding="utf-8") as fp:
        data = json.load(fp)
    assert len(data["results"]) == 4
    assert open(hpath, encoding="utf-8").read().startswith("<!DOCTYPE html>")


def test_registry_selection():
    items = registry.select(layers=["L4"])
    assert items
    assert all(i["layer"] == "L4" for i in items)
    assert all(i["name"] for i in items)


def test_runner_handles_assertion_failure(monkeypatch):
    from ethlab.checks.base import CheckFailure

    @registry.check("L2", "_dummy_failure", "用于单元测试的失败用例")
    def _dummy(ctx):
        raise CheckFailure("断言失败样例")

    ctx = Context(DEFAULT_TOPOLOGY)
    results = run_checks(ctx, names=["_dummy_failure"])
    assert len(results) == 1
    assert results[0].passed is False
    assert "断言失败样例" in results[0].message
    # 清理注册表，避免影响其它测试
    registry._items.pop(("L2", "_dummy_failure"), None)


def test_runner_handles_unexpected_exception(monkeypatch):
    @registry.check("L3", "_dummy_error", "用于单元测试的异常用例")
    def _dummy(ctx):
        raise ValueError("boom")

    ctx = Context(DEFAULT_TOPOLOGY)
    results = run_checks(ctx, names=["_dummy_error"])
    assert results[0].passed is False
    assert "ValueError" in results[0].message
    registry._items.pop(("L3", "_dummy_error"), None)
