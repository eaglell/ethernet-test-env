#!/usr/bin/env python3
"""只读静态检查：语法 + 配置模板 + 脱敏。

**零写入**：不生成 __pycache__、不写任何文件，可在开发机本地安全执行。
"""

from __future__ import annotations

import ast
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

#: 禁止出现在仓库中的敏感信息形态（真实 IP / 密码赋值 / 私钥）
FORBIDDEN = [
    (re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b(?!\.)"), "疑似真实 IP 地址"),
    (re.compile(r"(?i)\b(password|passwd|secret|token)\s*[=:]\s*[\"'][^\"'$][^\"']{3,}[\"']"),
     "疑似硬编码密码"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "疑似 SSH 私钥"),
]

#: 允许出现的示例性网段（RFC1918 实验网段与文档占位）
ALLOW_IP_PREFIXES = ("10.10.", "10.0.", "192.168.", "172.16.", "172.17.", "172.18.")
#: 允许出现的通配/回环地址
ALLOW_IP_EXACT = ("0.0.0.0", "127.0.0.1", "255.255.255.255", "0.0.0.0/0")


def check_syntax() -> list[str]:
    problems: list[str] = []
    targets = sorted(ROOT.glob("src/**/*.py")) + sorted(ROOT.glob("tests/**/*.py")) \
        + sorted(ROOT.glob("scripts/*.py"))
    for path in targets:
        try:
            ast.parse(path.read_text(encoding="utf-8"), str(path))
        except SyntaxError as exc:
            problems.append(f"{path.relative_to(ROOT)}:{exc.lineno}: {exc.msg}")
    return problems


def check_templates() -> list[str]:
    problems: list[str] = []
    example = ROOT / "configs" / "lab.json.example"
    if not example.exists():
        return ["缺少 configs/lab.json.example"]
    try:
        data = json.loads(example.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return [f"configs/lab.json.example 不是合法 JSON: {exc}"]
    if not data.get("vlans") or not data.get("hosts"):
        problems.append("configs/lab.json.example 缺少 vlans/hosts")
    env_example = ROOT / "configs" / "lab.env.example"
    if not env_example.exists():
        problems.append("缺少 configs/lab.env.example")
    return problems


def check_secrets() -> list[str]:
    problems: list[str] = []
    skip_dirs = {".git", ".venv", "venv", "__pycache__", "build", "dist"}
    for path in ROOT.rglob("*"):
        if not path.is_file() or path.suffix in {".pyc", ".pcap"}:
            continue
        if any(part in skip_dirs for part in path.relative_to(ROOT).parts):
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        for pattern, label in FORBIDDEN:
            for match in pattern.finditer(text):
                value = match.group(0)
                if label == "疑似真实 IP 地址" and (
                    value.startswith(ALLOW_IP_PREFIXES) or value in ALLOW_IP_EXACT
                ):
                    continue
                line = text[:match.start()].count("\n") + 1
                problems.append(f"{path.relative_to(ROOT)}:{line}: {label} -> {value!r}")
    return problems


def main() -> int:
    failures = {
        "语法检查": check_syntax(),
        "配置模板": check_templates(),
        "脱敏检查": check_secrets(),
    }
    total = 0
    for name, problems in failures.items():
        if problems:
            total += len(problems)
            print(f"✘ {name}")
            for item in problems:
                print(f"   {item}")
        else:
            print(f"✔ {name}")
    print("全部检查通过" if not total else f"共 {total} 处问题")
    return 1 if total else 0


if __name__ == "__main__":
    sys.exit(main())
