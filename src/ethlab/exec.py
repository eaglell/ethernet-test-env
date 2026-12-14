"""命令执行辅助函数。

统一处理三件事：
  1. 是否需要 ``sudo``（实验环境需要 CAP_NET_ADMIN）；
  2. 是否在某个 network namespace 内执行（``ip netns exec``）；
  3. 超时、返回值检查与日志。
"""

from __future__ import annotations

import logging
import os
import shlex
import subprocess
import time
from dataclasses import dataclass

LOG = logging.getLogger("ethlab.exec")

#: 单条命令默认超时（秒）
DEFAULT_TIMEOUT = 30


def is_root() -> bool:
    return os.geteuid() == 0


def sudo_prefix() -> list[str]:
    """需要提权时返回 ``["sudo", "-n"]``，否则返回空列表。"""
    return [] if is_root() else ["sudo", "-n"]


@dataclass
class Result:
    """命令执行结果。"""

    cmd: str
    returncode: int
    stdout: str
    stderr: str

    @property
    def ok(self) -> bool:
        return self.returncode == 0

    def out(self) -> str:
        return self.stdout.strip()

    def __str__(self) -> str:  # pragma: no cover - 调试辅助
        return f"$ {self.cmd}\nrc={self.returncode}\n{self.stdout}{self.stderr}"


def run(
    cmd: str | list[str],
    ns: str | None = None,
    check: bool = True,
    timeout: int = DEFAULT_TIMEOUT,
    need_root: bool = False,
    input_text: str | None = None,
    env: dict | None = None,
    quiet: bool = True,
) -> Result:
    """执行一条命令并返回 :class:`Result`。

    :param cmd: 命令字符串或参数列表
    :param ns: 若指定，则在该 network namespace 内执行
    :param check: 失败时是否抛出 :class:`RuntimeError`
    :param need_root: 是否自动加 ``sudo -n``（进入 netns 时会自动提权）

    .. note::
       命令参数顺序固定为 ``[sudo -n] [ip netns exec NS] <cmd>``，
       因为非 root 用户无法直接进入 network namespace。
    """
    if isinstance(cmd, str):
        args = shlex.split(cmd)
    else:
        args = list(cmd)

    full: list[str] = []
    # 注意顺序：必须先提权再进入 netns。
    # 非 root 用户执行 `ip netns exec` 会因挂载 /sys 而失败。
    if need_root and not is_root():
        full += ["sudo", "-n"]
    if ns:
        full += ["ip", "netns", "exec", ns]
    full += args

    printable = " ".join(shlex.quote(a) for a in full)
    LOG.debug("exec: %s", printable)
    started = time.time()
    child_env = None
    if env:
        child_env = dict(os.environ)
        child_env.update(env)
    try:
        proc = subprocess.run(
            full,
            capture_output=True,
            text=True,
            timeout=timeout,
            input=input_text,
            env=child_env,
        )
    except subprocess.TimeoutExpired as exc:
        res = Result(printable, 124, exc.stdout or "", exc.stderr or f"timeout after {timeout}s")
        if check:
            raise RuntimeError(f"命令超时: {printable}") from exc
        return res
    except FileNotFoundError as exc:
        res = Result(printable, 127, "", str(exc))
        if check:
            raise RuntimeError(f"命令不存在: {printable}") from exc
        return res

    res = Result(printable, proc.returncode, proc.stdout, proc.stderr)
    LOG.debug("exec done in %.3fs rc=%s: %s", time.time() - started, proc.returncode, printable)
    if check and not res.ok:
        raise RuntimeError(f"命令失败(rc={proc.returncode}): {printable}\n{proc.stderr.strip()}")
    return res


def out(cmd: str | list[str], ns: str | None = None, need_root: bool = False) -> str:
    """执行命令并直接返回 stdout（去掉首尾空白）。"""
    return run(cmd, ns=ns, need_root=need_root).out()


def out_lines(cmd: str | list[str], ns: str | None = None, need_root: bool = False) -> list[str]:
    text = out(cmd, ns=ns, need_root=need_root)
    return [ln for ln in text.splitlines() if ln.strip()]


def exists(cmd: str | list[str], ns: str | None = None) -> bool:
    """判断命令是否成功执行（用于探测工具是否安装）。"""
    return run(cmd, ns=ns, check=False, timeout=10).ok


def tool_available(tool: str) -> bool:
    """检查宿主机上是否存在某个可执行文件。"""
    return run(["which", tool], check=False, timeout=10).ok
