"""集成测试：针对**已部署**的实验环境执行全部用例。

需要 root 权限与 network namespace 支持（Linux）。未部署时自动跳过。

    sudo ethlab up && sudo ethlab services start
    pytest tests/test_integration.py -m integration -v
"""

from __future__ import annotations

import shutil

import pytest

from ethlab import exec as ex
from ethlab.checks import Context
from ethlab.config import load_topology
from ethlab.runner import run_checks, summarize


def _deployed() -> bool:
    if shutil.which("ip") is None:
        return False
    namespaces = ex.out_lines(["ip", "netns", "list"])
    # `ip netns list` 输出形如 "etl-sw (id: 10)"，需要前缀匹配
    return any(line.split()[0] == "etl-sw" for line in namespaces if line.strip())


pytestmark = pytest.mark.integration


@pytest.fixture(scope="module")
def ctx() -> Context:
    if not _deployed():
        pytest.skip("实验环境未部署，请先执行: ethlab up")
    return Context(load_topology())


def test_all_checks_pass(ctx):
    results = run_checks(ctx)
    summary = summarize(results)
    failures = [f"{r.layer}/{r.name}: {r.message}" for r in results
                if not r.passed and not r.skipped]
    assert not failures, "以下用例未通过:\n" + "\n".join(failures)
    assert summary["total"] >= 20


def test_layer_l2(ctx):
    results = run_checks(ctx, layers=["L2"])
    assert all(r.passed or r.skipped for r in results)


def test_layer_l3(ctx):
    results = run_checks(ctx, layers=["L3"])
    assert all(r.passed or r.skipped for r in results)


def test_layer_l4(ctx):
    results = run_checks(ctx, layers=["L4"])
    assert all(r.passed or r.skipped for r in results)
