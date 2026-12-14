"""ethlab 命令行入口。

常用命令::

    ethlab up                # 部署实验拓扑
    ethlab status            # 查看拓扑状态
    ethlab test              # 执行全部 L2/L3/L4 用例并生成报告
    ethlab test --layers L2  # 只跑二层用例
    ethlab down              # 拆除实验拓扑
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from datetime import datetime

from . import exec as ex
from .checks import Context
from .config import load_topology
from .report import write_html, write_json
from .runner import run_checks, summarize
from .topology import Lab, state_dir

LOG = logging.getLogger("ethlab.cli")

BANNER = r"""
  ______ _   _   _     _      _
 |  ____| | | | | |   | |    | |
 | |__  | |_| | | | | | | ___| |__
 |  __| |  _  | |_| | | | |/ _ \  __|
 | |    | | | |  _  | | | |  __/ |
 |_|    |_| |_| |_| |_|_|  |_|   \__|
        以太网测试验证环境 · L2/L3/L4
"""


def _setup_logging(verbose: bool) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s %(levelname)-5s %(message)s",
        datefmt="%H:%M:%S",
    )


def cmd_up(args: argparse.Namespace) -> int:
    lab = Lab(load_topology(), stp=args.stp)
    print(BANNER)
    print(lab.describe())
    print("-" * 60)
    info = lab.up()
    print(f"\n✅ 拓扑部署完成（用时 {info['elapsed']}s），命名空间: {', '.join(info['namespaces'])}")
    return 0


def cmd_down(args: argparse.Namespace) -> int:
    lab = Lab(load_topology())
    lab.down()
    print("✅ 实验环境已拆除")
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    lab = Lab(load_topology())
    status = lab.status()
    print(f"命名空间 ({len(status['namespaces'])}): {', '.join(status['namespaces']) or '无'}")
    print(f"交换机 bridge: {status['bridge'] or '未部署'}")
    for svc in status.get("services", []):
        state = "运行中" if svc.get("alive") else "已停止"
        ports = ",".join(f"{s['proto']}/{s['port']}" for s in svc.get("services", []))
        print(f"服务进程: pid={svc.get('pid')} ns={svc.get('ns')} [{ports}] -> {state}")
    if status.get("state_file"):
        print(f"状态文件: {json.dumps(status['state_file'], ensure_ascii=False)[:200]}")
    return 0


def cmd_describe(args: argparse.Namespace) -> int:
    lab = Lab(load_topology())
    print(lab.describe())
    return 0


def cmd_test(args: argparse.Namespace) -> int:
    lab = Lab(load_topology())
    namespaces = ex.out_lines(["ip", "netns", "list"])
    if not namespaces:
        print("❌ 实验环境未部署，请先执行: ethlab up", file=sys.stderr)
        return 2

    ctx = Context(load_topology(), state_dir=lab.dir)
    layers = [l.strip().upper() for l in args.layers.split(",")] if args.layers else None
    names = [n.strip() for n in args.names.split(",")] if args.names else None
    if layers and any(l not in ("L2", "L3", "L4") for l in layers):
        print(f"❌ 非法层次: {layers}（可选 L2/L3/L4）", file=sys.stderr)
        return 2

    results = run_checks(ctx, layers=layers, names=names, stop_on_fail=args.stop_on_fail)
    summary = summarize(results)

    print("\n" + "=" * 72)
    for r in results:
        mark = {"PASS": "✔", "FAIL": "✘", "SKIP": "⊘"}[r.status]
        print(f"{mark} {r.layer:<2} {r.name:<24} {r.message}")
    print("=" * 72)
    print(f"合计 {summary['total']} | 通过 {summary['passed']} | 失败 {summary['failed']} | "
          f"跳过 {summary['skipped']} | 耗时 {summary['duration']}s")

    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    out_json = args.json or os.path.join(lab.dir, f"report-{stamp}.json")
    out_html = args.html or os.path.join(lab.dir, f"report-{stamp}.html")
    write_json(results, summary, out_json)
    write_html(results, summary, out_html)
    print(f"报告: {out_json}\n      {out_html}")
    return 0 if summary["failed"] == 0 else 1


def cmd_exec(args: argparse.Namespace) -> int:
    ns = args.ns
    cmd = args.command
    res = ex.run(cmd, ns=ns, check=False, need_root=True, timeout=args.timeout)
    if res.stdout:
        sys.stdout.write(res.stdout)
    if res.stderr:
        sys.stderr.write(res.stderr)
    return res.returncode


def cmd_firewall(args: argparse.Namespace) -> int:
    ns = f"etl-{args.ns}" if not args.ns.startswith("etl-") else args.ns
    res = ex.run(["nft", "list", "ruleset"], ns=ns, check=False, need_root=True)
    print(res.stdout or res.stderr)
    return res.returncode


def cmd_services(args: argparse.Namespace) -> int:
    from .services import service_status, start_services, stop_services

    directory = state_dir()
    if args.action == "start":
        ns = args.ns or "etl-srv"
        src = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        pid = start_services(directory, ns, src)
        print(f"✅ 服务已启动 pid={pid} ns={ns}")
        return 0
    if args.action == "stop":
        stop_services(directory)
        print("✅ 服务已停止")
        return 0
    for svc in service_status(directory):
        print(json.dumps(svc, ensure_ascii=False))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ethlab", description="以太网测试验证环境（L2/L3/L4）")
    parser.add_argument("-v", "--verbose", action="store_true", help="输出调试日志")
    sub = parser.add_subparsers(dest="command", required=True)

    p_up = sub.add_parser("up", help="部署实验拓扑")
    p_up.add_argument("--stp", action="store_true", help="启用生成树 STP（默认关闭）")
    p_up.set_defaults(func=cmd_up)

    p_down = sub.add_parser("down", help="拆除实验拓扑")
    p_down.set_defaults(func=cmd_down)

    p_status = sub.add_parser("status", help="查看实验环境状态")
    p_status.set_defaults(func=cmd_status)

    p_desc = sub.add_parser("describe", help="打印拓扑规划")
    p_desc.set_defaults(func=cmd_describe)

    p_test = sub.add_parser("test", help="执行测试用例")
    p_test.add_argument("--layers", help="只执行指定层次，如 L2,L3")
    p_test.add_argument("--names", help="只执行指定检查项，逗号分隔")
    p_test.add_argument("--json", help="JSON 报告输出路径")
    p_test.add_argument("--html", help="HTML 报告输出路径")
    p_test.add_argument("--stop-on-fail", action="store_true", help="首个失败即停止")
    p_test.set_defaults(func=cmd_test)

    p_exec = sub.add_parser("exec", help="在命名空间内执行命令")
    p_exec.add_argument("--ns", required=True, help="命名空间名，如 etl-h1")
    p_exec.add_argument("--timeout", type=int, default=30)
    p_exec.add_argument("command", nargs=argparse.REMAINDER)
    p_exec.set_defaults(func=cmd_exec)

    p_fw = sub.add_parser("firewall", help="查看防火墙规则")
    p_fw.add_argument("--ns", default="etl-fw")
    p_fw.set_defaults(func=cmd_firewall)

    p_svc = sub.add_parser("services", help="管理 DMZ 服务")
    p_svc.add_argument("action", choices=["start", "stop", "status"])
    p_svc.add_argument("--ns", help="服务所在命名空间，默认 etl-srv")
    p_svc.set_defaults(func=cmd_services)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    _setup_logging(args.verbose)
    try:
        return args.func(args)
    except KeyboardInterrupt:
        print("\n已中断", file=sys.stderr)
        return 130
    except Exception as exc:  # pragma: no cover
        if args.verbose:
            raise
        print(f"❌ 执行失败: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
