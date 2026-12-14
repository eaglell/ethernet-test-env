"""报告生成：JSON（机器可读）+ HTML（人可读）。

HTML 报告是自包含的单文件（无外部依赖），可直接下载、归档或邮件发送。
"""

from __future__ import annotations

import html
import json
import os
import platform
import socket
import time
from datetime import datetime, timezone

from .checks import CheckResult

LAYER_NAMES = {"L2": "二层 Ethernet / 802.1Q", "L3": "三层 IP / 路由", "L4": "四层 TCP / UDP / NAT"}

CSS = """
:root {
  --bg: #0f172a; --card: #1e293b; --line: #334155; --text: #e2e8f0; --muted: #94a3b8;
  --pass: #22c55e; --fail: #ef4444; --skip: #f59e0b; --accent: #38bdf8;
}
* { box-sizing: border-box; }
body { margin: 0; padding: 32px; background: var(--bg); color: var(--text);
  font-family: -apple-system, "PingFang SC", "Microsoft YaHei", Segoe UI, Roboto, sans-serif; }
.wrap { max-width: 1180px; margin: 0 auto; }
h1 { font-size: 24px; margin: 0 0 4px; }
.sub { color: var(--muted); font-size: 13px; margin-bottom: 24px; }
.cards { display: flex; gap: 14px; flex-wrap: wrap; margin-bottom: 26px; }
.card { background: var(--card); border: 1px solid var(--line); border-radius: 10px;
  padding: 14px 20px; min-width: 130px; }
.card .n { font-size: 26px; font-weight: 600; }
.card .t { color: var(--muted); font-size: 12px; }
.card.pass .n { color: var(--pass); } .card.fail .n { color: var(--fail); }
.card.skip .n { color: var(--skip); }
h2 { font-size: 16px; margin: 26px 0 10px; padding-left: 9px; border-left: 3px solid var(--accent); }
table { width: 100%; border-collapse: collapse; background: var(--card);
  border: 1px solid var(--line); border-radius: 10px; overflow: hidden; }
th, td { text-align: left; padding: 9px 12px; font-size: 13px; vertical-align: top;
  border-bottom: 1px solid var(--line); }
th { background: #263449; color: #cbd5e1; font-weight: 600; font-size: 12px; }
tr:last-child td { border-bottom: none; }
.tag { display: inline-block; padding: 2px 9px; border-radius: 999px; font-size: 11px; font-weight: 600; }
.PASS { background: rgba(34,197,94,.16); color: var(--pass); }
.FAIL { background: rgba(239,68,68,.16); color: var(--fail); }
.SKIP { background: rgba(245,158,11,.16); color: var(--skip); }
.msg { color: var(--muted); }
details { margin-top: 6px; }
summary { cursor: pointer; color: var(--accent); font-size: 12px; }
pre { background: #0b1220; border: 1px solid var(--line); border-radius: 8px; padding: 10px;
  overflow-x: auto; font-size: 11.5px; color: #cbd5e1; }
footer { color: var(--muted); font-size: 12px; margin-top: 28px; border-top: 1px solid var(--line);
  padding-top: 12px; }
"""


def _meta(extra: dict | None = None) -> dict:
    meta = {
        "generated_at": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
        "host": socket.gethostname(),
        "platform": f"{platform.system()} {platform.release()} / Python {platform.python_version()}",
    }
    if extra:
        meta.update(extra)
    return meta


def build_payload(results: list[CheckResult], summary: dict, extra: dict | None = None) -> dict:
    """构造 JSON 报告内容。"""
    return {
        "meta": _meta(extra),
        "summary": summary,
        "results": [r.to_dict() for r in results],
    }


def write_json(results: list[CheckResult], summary: dict, path: str,
               extra: dict | None = None) -> str:
    payload = build_payload(results, summary, extra)
    os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as fp:
        json.dump(payload, fp, ensure_ascii=False, indent=2)
    return path


def _esc(value) -> str:
    return html.escape(str(value))


def render_html(results: list[CheckResult], summary: dict, extra: dict | None = None) -> str:
    """生成自包含的 HTML 报告。"""
    meta = _meta(extra)
    rows_by_layer: dict[str, list[CheckResult]] = {}
    for r in results:
        rows_by_layer.setdefault(r.layer, []).append(r)

    cards = [
        ("pass", summary["passed"], "通过"),
        ("fail", summary["failed"], "失败"),
        ("skip", summary["skipped"], "跳过"),
        ("", summary["total"], "用例总数"),
        ("", f"{summary['duration']}s", "总耗时"),
    ]
    card_html = "".join(
        f'<div class="card {cls}"><div class="n">{_esc(num)}</div>'
        f'<div class="t">{_esc(label)}</div></div>'
        for cls, num, label in cards
    )

    sections = []
    for layer in ("L2", "L3", "L4"):
        items = rows_by_layer.get(layer, [])
        if not items:
            continue
        body = []
        for r in items:
            detail = ""
            if r.details:
                detail = (
                    "<details><summary>详细数据</summary><pre>"
                    f"{_esc(json.dumps(r.details, ensure_ascii=False, indent=2))}</pre></details>"
                )
            body.append(
                "<tr>"
                f"<td><span class=\"tag {r.status}\">{r.status}</span></td>"
                f"<td><b>{_esc(r.name)}</b></td>"
                f"<td>{_esc(r.title)}</td>"
                f"<td class=\"msg\">{_esc(r.message)}{detail}</td>"
                f"<td>{r.duration:.2f}s</td>"
                "</tr>"
            )
        sections.append(
            f"<h2>{_esc(layer)} · {_esc(LAYER_NAMES.get(layer, layer))}</h2>"
            "<table><thead><tr><th>结果</th><th>检查项</th><th>说明</th><th>结论</th>"
            "<th>耗时</th></tr></thead><tbody>" + "".join(body) + "</tbody></table>"
        )

    overall = "通过" if summary["failed"] == 0 else "存在失败项"
    return f"""<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>以太网测试验证报告 - {_esc(meta['generated_at'])}</title>
<style>{CSS}</style></head><body><div class="wrap">
<h1>以太网测试验证报告</h1>
<div class="sub">生成时间 {_esc(meta['generated_at'])} · 执行主机 {_esc(meta['host'])} ·
 {_esc(meta['platform'])} · 总体结论：<b>{overall}</b></div>
<div class="cards">{card_html}</div>
{''.join(sections)}
<footer>由 ethlab（以太网测试验证环境）生成 · 报告仅包含本机实验数据</footer>
</div></body></html>"""


def write_html(results: list[CheckResult], summary: dict, path: str,
               extra: dict | None = None) -> str:
    content = render_html(results, summary, extra)
    os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as fp:
        fp.write(content)
    return path
