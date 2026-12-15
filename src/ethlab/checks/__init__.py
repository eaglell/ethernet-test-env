"""检查项集合：导入即完成注册。

使用方式::

    from ethlab.checks import registry
    registry.select(["L2"])
"""

from .base import (  # noqa: F401
    CheckFailure,
    CheckResult,
    Context,
    LAYERS,
    Registry,
    expect,
    registry,
)
from . import dual_ip, dual_subnet, l2, l3, l4  # noqa: F401,E402  (导入即注册)

__all__ = ["CheckResult", "CheckFailure", "Context", "Registry", "registry", "expect", "LAYERS"]
