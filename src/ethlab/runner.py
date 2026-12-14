"""检查项执行器。"""

from __future__ import annotations

import logging
import time
import traceback

from .checks import CheckFailure, CheckResult, Context, registry

LOG = logging.getLogger("ethlab.runner")


def run_checks(
    ctx: Context,
    layers: list[str] | None = None,
    names: list[str] | None = None,
    stop_on_fail: bool = False,
) -> list[CheckResult]:
    """执行选中的检查项，返回结果列表。"""
    items = registry.select(layers=layers, names=names)
    results: list[CheckResult] = []
    for item in items:
        started = time.time()
        LOG.info("▶ %s/%s %s", item["layer"], item["name"], item["title"])
        try:
            result = item["fn"](ctx)
            result.duration = time.time() - started
            if not result.skipped:
                LOG.info("%s %s/%s — %s", "✔" if result.passed else "✘",
                         result.layer, result.name, result.message)
            else:
                LOG.info("⊘ %s/%s — %s", result.layer, result.name, result.message)
        except CheckFailure as exc:
            result = CheckResult(item["name"], item["layer"], item["title"], False,
                                 str(exc), {"error": "assertion"}, time.time() - started)
            LOG.warning("✘ %s/%s — %s", result.layer, result.name, result.message)
        except Exception as exc:  # pragma: no cover - 兜底
            detail = traceback.format_exc(limit=6)
            result = CheckResult(item["name"], item["layer"], item["title"], False,
                                 f"{type(exc).__name__}: {exc}", {"traceback": detail},
                                 time.time() - started)
            LOG.error("✘ %s/%s — 异常: %s", result.layer, result.name, exc)
        results.append(result)
        if stop_on_fail and not result.passed and not result.skipped:
            break
    return results


def summarize(results: list[CheckResult]) -> dict:
    """汇总统计。"""
    total = len(results)
    passed = sum(1 for r in results if r.passed and not r.skipped)
    failed = sum(1 for r in results if not r.passed and not r.skipped)
    skipped = sum(1 for r in results if r.skipped)
    by_layer: dict[str, dict] = {}
    for r in results:
        bucket = by_layer.setdefault(r.layer, {"pass": 0, "fail": 0, "skip": 0})
        if r.skipped:
            bucket["skip"] += 1
        elif r.passed:
            bucket["pass"] += 1
        else:
            bucket["fail"] += 1
    return {
        "total": total,
        "passed": passed,
        "failed": failed,
        "skipped": skipped,
        "by_layer": by_layer,
        "duration": round(sum(r.duration for r in results), 2),
    }
