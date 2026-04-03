"""
Request-level security controls.

- SSRF protection: blocks requests targeting RFC 1918 / loopback /
  link-local ranges and any hostname that resolves to them.
- Custom host blocklist.

PEP 8 compliant. No external dependencies.
"""

from __future__ import annotations

import ipaddress
import socket
from typing import TYPE_CHECKING, Union

if TYPE_CHECKING:
    from ..config import Config

_Network = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]

# RFC 1918 + special-purpose ranges that should never be reachable
# via a forward proxy (SSRF prevention).
_PRIVATE_RANGES: tuple[_Network, ...] = tuple(
    ipaddress.ip_network(cidr)
    for cidr in [
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "127.0.0.0/8",
        "::1/128",
        "fc00::/7",
        "169.254.0.0/16",   # link-local
        "100.64.0.0/10",    # shared address space (RFC 6598)
        "0.0.0.0/8",
        "240.0.0.0/4",      # reserved
        "255.255.255.255/32",
    ]
)


class SecurityFilter:
    """
    Evaluates whether a proxy target is permitted.

    Constructed once per server instance; all methods are thread-safe
    (read-only state after initialisation).
    """

    def __init__(self, cfg: "Config") -> None:
        self._block_private = cfg.block_private_ranges
        self._blocked_hosts: frozenset[str] = frozenset(
            h.strip().lower() for h in cfg.blocked_hosts if h.strip()
        )

    def is_blocked(self, host: str) -> tuple[bool, str]:
        """
        Return ``(True, reason)`` if the target should be denied,
        ``(False, "")`` if it is permitted.

        :param host: Hostname or IP address (no port).
        """
        host = host.strip().lower()

        # 1. Explicit blocklist
        if host in self._blocked_hosts:
            return True, "host is on the explicit blocklist"

        if not self._block_private:
            return False, ""

        # 2. Direct IP check
        try:
            addr = ipaddress.ip_address(host)
            if _is_private(addr):
                return True, f"SSRF protection: {addr} is a reserved/private address"
            return False, ""
        except ValueError:
            pass

        # 3. DNS resolution — block if *any* resolved address is private
        try:
            infos = socket.getaddrinfo(host, None)
            for info in infos:
                raw_ip = info[4][0]
                try:
                    addr = ipaddress.ip_address(raw_ip)
                    if _is_private(addr):
                        return (
                            True,
                            f"SSRF protection: {host} resolves to private address {addr}",
                        )
                except ValueError:
                    continue
        except OSError:
            # Cannot resolve — let the connection attempt fail naturally
            pass

        return False, ""


def _is_private(addr: Union[ipaddress.IPv4Address, ipaddress.IPv6Address]) -> bool:
    """Return True if the address falls within any protected range."""
    for network in _PRIVATE_RANGES:
        if addr in network:
            return True
    return False
