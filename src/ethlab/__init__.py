"""ethlab —— 以太网测试验证环境。

覆盖 Ethernet（层二）、IP/路由（层三）、TCP/UDP/NAT（层四）的可重复验证，
全部资源运行在独立的 network namespace 中，不影响宿主机既有网络。
"""

__version__ = "1.0.0"

from .config import DEFAULT_TOPOLOGY, Topology  # noqa: F401
from .topology import Lab  # noqa: F401

__all__ = ["Lab", "Topology", "DEFAULT_TOPOLOGY", "__version__"]
