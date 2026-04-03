"""
Asyncio SOCKS5 server — RFC 1928 (SOCKS5) + RFC 1929 (username/password auth).

Supports:
  - No-auth and username/password auth methods
  - CONNECT command (IPv4, IPv6, domain-name address types)

PEP 8 compliant. No external dependencies.
"""

from __future__ import annotations

import asyncio
import logging
import struct
from typing import TYPE_CHECKING

from ..auth.authenticator import Authenticator
from ..security.filter import SecurityFilter
from ..proxy.handler import _relay  # shared relay utility

if TYPE_CHECKING:
    from ..config import Config

# SOCKS5 constants
SOCKS5_VERSION = 0x05

# Auth methods
NO_AUTH = 0x00
USER_PASS_AUTH = 0x02
NO_ACCEPTABLE = 0xFF

# Commands
CMD_CONNECT = 0x01

# Address types
ATYP_IPV4 = 0x01
ATYP_DOMAIN = 0x03
ATYP_IPV6 = 0x04

# Reply codes
REP_SUCCESS = 0x00
REP_SERVER_FAILURE = 0x01
REP_NOT_ALLOWED = 0x02
REP_NET_UNREACHABLE = 0x03
REP_CONN_REFUSED = 0x05
REP_CMD_NOT_SUPPORTED = 0x07
REP_ADDR_NOT_SUPPORTED = 0x08


class SOCKS5Server:
    """Asyncio SOCKS5 server."""

    def __init__(self, cfg: "Config", log: logging.Logger) -> None:
        self._cfg = cfg
        self._log = log
        self._auth = Authenticator(cfg)
        self._security = SecurityFilter(cfg)

    async def handle_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        """asyncio.start_server connection callback."""
        peer = writer.get_extra_info("peername", ("?", 0))
        peer_str = f"{peer[0]}:{peer[1]}"

        try:
            await asyncio.wait_for(
                self._handle(reader, writer, peer_str),
                timeout=self._cfg.dial_timeout + 30,
            )
        except asyncio.TimeoutError:
            self._log.debug("SOCKS5 connection timed out", extra={"peer": peer_str})
        except Exception as exc:  # noqa: BLE001
            self._log.debug(
                "SOCKS5 connection error",
                extra={"peer": peer_str, "error": str(exc)},
            )
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:  # noqa: BLE001
                pass

    async def _handle(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        peer: str,
    ) -> None:
        # ── Method negotiation ────────────────────────────────────────────────
        ver_nmethods = await reader.readexactly(2)
        version, nmethods = ver_nmethods[0], ver_nmethods[1]

        if version != SOCKS5_VERSION:
            return

        offered_methods = list(await reader.readexactly(nmethods))
        chosen = self._choose_method(offered_methods)
        writer.write(bytes([SOCKS5_VERSION, chosen]))
        await writer.drain()

        if chosen == NO_ACCEPTABLE:
            return

        # ── Sub-authentication (if required) ─────────────────────────────────
        if chosen == USER_PASS_AUTH:
            ok = await self._do_user_pass_auth(reader, writer)
            if not ok:
                self._log.warning(
                    "SOCKS5 auth failed", extra={"peer": peer}
                )
                return

        # ── Request parsing ───────────────────────────────────────────────────
        req_hdr = await reader.readexactly(4)
        _, cmd, _, atyp = req_hdr[0], req_hdr[1], req_hdr[2], req_hdr[3]

        if cmd != CMD_CONNECT:
            writer.write(_socks5_reply(REP_CMD_NOT_SUPPORTED))
            await writer.drain()
            return

        host = await self._read_address(reader, atyp)
        if host is None:
            writer.write(_socks5_reply(REP_ADDR_NOT_SUPPORTED))
            await writer.drain()
            return

        port_bytes = await reader.readexactly(2)
        port = struct.unpack("!H", port_bytes)[0]
        target = f"{host}:{port}"

        # ── Security filter ───────────────────────────────────────────────────
        blocked, reason = self._security.is_blocked(host)
        if blocked:
            self._log.warning(
                "SOCKS5 blocked",
                extra={"peer": peer, "target": target, "reason": reason},
            )
            writer.write(_socks5_reply(REP_NOT_ALLOWED))
            await writer.drain()
            return

        # ── Dial upstream ─────────────────────────────────────────────────────
        try:
            up_reader, up_writer = await asyncio.wait_for(
                asyncio.open_connection(host, port),
                timeout=self._cfg.dial_timeout,
            )
        except (OSError, asyncio.TimeoutError) as exc:
            self._log.error(
                "SOCKS5 dial failed",
                extra={"target": target, "error": str(exc)},
            )
            writer.write(_socks5_reply(REP_CONN_REFUSED))
            await writer.drain()
            return

        # Send success reply
        writer.write(_socks5_reply(REP_SUCCESS))
        await writer.drain()

        self._log.info(
            "socks5 tunnel established",
            extra={"peer": peer, "target": target},
        )

        # ── Relay ─────────────────────────────────────────────────────────────
        await _relay(reader, writer, up_reader, up_writer, self._cfg.buffer_size)

    def _choose_method(self, offered: list[int]) -> int:
        needs_creds = self._auth.requires_credentials()
        for m in offered:
            if not needs_creds and m == NO_AUTH:
                return NO_AUTH
            if needs_creds and m == USER_PASS_AUTH:
                return USER_PASS_AUTH
        return NO_ACCEPTABLE

    async def _do_user_pass_auth(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> bool:
        """RFC 1929 username/password sub-negotiation."""
        _ver = await reader.readexactly(1)
        ulen = (await reader.readexactly(1))[0]
        username = (await reader.readexactly(ulen)).decode(errors="replace")
        plen = (await reader.readexactly(1))[0]
        password = (await reader.readexactly(plen)).decode(errors="replace")

        ok = self._auth.authenticate_credentials(username, password)
        writer.write(bytes([0x01, 0x00 if ok else 0x01]))
        await writer.drain()
        return ok

    @staticmethod
    async def _read_address(
        reader: asyncio.StreamReader, atyp: int
    ) -> str | None:
        if atyp == ATYP_IPV4:
            raw = await reader.readexactly(4)
            return ".".join(str(b) for b in raw)
        if atyp == ATYP_DOMAIN:
            dlen = (await reader.readexactly(1))[0]
            return (await reader.readexactly(dlen)).decode(errors="replace")
        if atyp == ATYP_IPV6:
            raw = await reader.readexactly(16)
            # Format as full IPv6 string
            groups = [f"{raw[i]:02x}{raw[i+1]:02x}" for i in range(0, 16, 2)]
            return ":".join(groups)
        return None


def _socks5_reply(rep: int) -> bytes:
    """Build a minimal SOCKS5 reply with a zeroed bound address."""
    return bytes([SOCKS5_VERSION, rep, 0x00, ATYP_IPV4, 0, 0, 0, 0, 0, 0])
