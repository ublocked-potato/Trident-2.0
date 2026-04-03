"""
Dual-mode authenticator.

Modes
-----
``none``   – open proxy, no authentication
``basic``  – HTTP Basic Auth via ``Proxy-Authorization`` header
``ip``     – source-IP whitelist (CIDR and plain IP supported)
``both``   – either Basic Auth OR IP whitelist satisfies the policy

PEP 8 compliant.
"""

from __future__ import annotations

import base64
import hmac
import ipaddress
import re
from typing import TYPE_CHECKING, Union

if TYPE_CHECKING:
    from ..config import Config

# Type alias for IPv4/IPv6 network objects
_Network = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]
_Address = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]


class Authenticator:
    """
    Evaluates authentication for incoming proxy requests.

    Constructed once per server instance; all methods are thread-safe
    (read-only state after initialisation).
    """

    def __init__(self, cfg: "Config") -> None:
        self._mode = cfg.auth_mode.lower()
        self._credentials: dict[str, str] = _parse_users(cfg.auth_users)
        self._networks: list[_Network] = []
        self._plain_ips: list[_Address] = []
        self._networks, self._plain_ips = _parse_ip_list(cfg.ip_whitelist)

    # ── Public interface ──────────────────────────────────────────────────────

    def authenticate(
        self,
        headers: dict[str, str],
        peer_addr: str,
    ) -> bool:
        """
        Return ``True`` if the request satisfies the configured policy.

        :param headers: Lowercased request headers dict.
        :param peer_addr: ``"host:port"`` string of the connecting client.
        """
        if self._mode in ("none", ""):
            return True
        if self._mode == "basic":
            return self._check_basic_auth(headers)
        if self._mode == "ip":
            return self._check_ip(peer_addr)
        if self._mode == "both":
            return self._check_basic_auth(headers) or self._check_ip(peer_addr)
        return False

    def authenticate_credentials(self, username: str, password: str) -> bool:
        """
        Validate a username/password pair directly (used by SOCKS5 path).

        Uses a constant-time comparison to prevent timing side-channels.
        """
        stored = self._credentials.get(username)
        if stored is None:
            # Perform a dummy comparison to keep timing consistent
            hmac.compare_digest("dummy", "dummy")
            return False
        return hmac.compare_digest(stored.encode(), password.encode())

    def requires_credentials(self) -> bool:
        """True if the configured mode uses username/password."""
        return self._mode in ("basic", "both")

    # ── Private helpers ───────────────────────────────────────────────────────

    def _check_basic_auth(self, headers: dict[str, str]) -> bool:
        auth_header = headers.get("proxy-authorization", "")
        if not auth_header.lower().startswith("basic "):
            return False
        try:
            decoded = base64.b64decode(auth_header[6:]).decode(errors="replace")
        except Exception:  # noqa: BLE001
            return False
        if ":" not in decoded:
            return False
        username, _, password = decoded.partition(":")
        return self.authenticate_credentials(username, password)

    def _check_ip(self, peer_addr: str) -> bool:
        client_ip = _extract_ip(peer_addr)
        if client_ip is None:
            return False
        for network in self._networks:
            if client_ip in network:
                return True
        for ip in self._plain_ips:
            if ip == client_ip:
                return True
        return False


# ── Module-level helpers ──────────────────────────────────────────────────────


def _parse_users(users: list[str]) -> dict[str, str]:
    """Parse ``["user:pass", ...]`` into a ``{user: pass}`` dict."""
    result: dict[str, str] = {}
    for entry in users:
        if ":" in entry:
            user, _, password = entry.partition(":")
            result[user.strip()] = password.strip()
    return result


def _parse_ip_list(
    entries: list[str],
) -> tuple[list[_Network], list[_Address]]:
    """Split entries into CIDR networks and plain IP addresses."""
    networks: list[_Network] = []
    plain_ips: list[_Address] = []
    for entry in entries:
        entry = entry.strip()
        if not entry:
            continue
        if "/" in entry:
            try:
                networks.append(ipaddress.ip_network(entry, strict=False))
            except ValueError:
                pass
        else:
            try:
                plain_ips.append(ipaddress.ip_address(entry))
            except ValueError:
                pass
    return networks, plain_ips


_PEER_RE = re.compile(r"^(.+):(\d+)$")


def _extract_ip(peer_addr: str) -> "_Address | None":
    """Parse ``"host:port"`` and return an ``ip_address`` object."""
    m = _PEER_RE.match(peer_addr)
    if m:
        host = m.group(1).strip("[]")  # strip IPv6 brackets
    else:
        host = peer_addr
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None
