"""
Core asyncio forward proxy handler.

Handles both:
  - Plain HTTP proxying (GET/POST/etc. with full header sanitisation)
  - HTTPS CONNECT tunneling (blind TCP relay, elite anonymity)

PEP 8 compliant. No external dependencies.
"""

from __future__ import annotations

import asyncio
import logging
import ssl
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from ..auth.authenticator import Authenticator
from ..security.filter import SecurityFilter

if TYPE_CHECKING:
    from ..config import Config

# ── Identifying headers stripped for elite (level-1) anonymity ───────────────
# Any header that reveals the proxy's existence or the client's real IP
# is removed from every outbound request.
IDENTIFYING_HEADERS: frozenset[str] = frozenset({
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-forwarded-server",
    "x-forwarded-port",
    "x-real-ip",
    "x-client-ip",
    "x-cluster-client-ip",
    "forwarded",
    "via",
    "x-proxyuser-ip",
    "x-original-url",
    "x-rewrite-url",
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
    "true-client-ip",
    "cf-connecting-ip",
    "x-azure-clientip",
    "x-azure-socketip",
})

# Hop-by-hop headers per RFC 7230 §6.1 — must not be forwarded.
HOP_BY_HOP_HEADERS: frozenset[str] = frozenset({
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
})


@dataclass
class ProxyMetrics:
    """Thread-safe (asyncio-safe) atomic counters for /metrics."""
    active_connections: int = 0
    total_requests: int = 0
    total_errors: int = 0
    bytes_transferred: int = 0
    start_time: float = field(default_factory=time.monotonic)


class ForwardProxyHandler:
    """
    Asyncio connection handler for an HTTP/HTTPS forward proxy.

    One instance is shared across all connections (stateless apart from
    metrics).  asyncio.start_server passes each accepted connection to
    ``handle_client``.
    """

    def __init__(self, cfg: "Config", log: logging.Logger) -> None:
        self._cfg = cfg
        self._log = log
        self.metrics = ProxyMetrics()
        self._auth = Authenticator(cfg)
        self._security = SecurityFilter(cfg)
        self._sem = asyncio.Semaphore(cfg.max_connections)

    # ── Public entry point ────────────────────────────────────────────────────

    async def handle_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        """Called by asyncio.start_server for every accepted connection."""
        async with self._sem:
            self.metrics.active_connections += 1
            self.metrics.total_requests += 1
            try:
                await self._dispatch(reader, writer)
            except Exception as exc:  # noqa: BLE001
                self.metrics.total_errors += 1
                self._log.debug("unhandled proxy error", extra={"error": str(exc)})
            finally:
                self.metrics.active_connections -= 1
                try:
                    writer.close()
                    await writer.wait_closed()
                except Exception:  # noqa: BLE001
                    pass

    # ── Dispatch ──────────────────────────────────────────────────────────────

    async def _dispatch(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        start = time.monotonic()
        peer = writer.get_extra_info("peername", ("?", 0))
        peer_addr = f"{peer[0]}:{peer[1]}"

        # Parse the first request line + headers
        try:
            request_line, headers = await self._read_request_head(reader)
        except (asyncio.IncompleteReadError, ValueError):
            return

        parts = request_line.split()
        if len(parts) != 3:
            await self._send_error(writer, 400, "Bad Request")
            return

        method, target, _ = parts
        method = method.upper()

        # ── Authentication ────────────────────────────────────────────────────
        if not self._auth.authenticate(headers, peer_addr):
            self._log.warning(
                "authentication failed",
                extra={"peer": peer_addr, "method": method, "target": target},
            )
            await self._send_raw(
                writer,
                b"HTTP/1.1 407 Proxy Authentication Required\r\n"
                b'Proxy-Authenticate: Basic realm="PyProxy"\r\n'
                b"Content-Length: 0\r\n\r\n",
            )
            self.metrics.total_errors += 1
            return

        # ── Security filter ───────────────────────────────────────────────────
        host = _extract_host(target, headers)
        blocked, reason = self._security.is_blocked(host)
        if blocked:
            self._log.warning(
                "request blocked",
                extra={"peer": peer_addr, "host": host, "reason": reason},
            )
            await self._send_error(writer, 403, "Forbidden")
            self.metrics.total_errors += 1
            return

        # ── Route ─────────────────────────────────────────────────────────────
        if method == "CONNECT":
            await self._handle_connect(writer, reader, target, peer_addr, start)
        else:
            await self._handle_http(
                writer, reader, method, target, headers, peer_addr, start
            )

    # ── HTTPS CONNECT tunnel ──────────────────────────────────────────────────

    async def _handle_connect(
        self,
        writer: asyncio.StreamWriter,
        reader: asyncio.StreamReader,
        target: str,
        peer_addr: str,
        start: float,
    ) -> None:
        host, _, port_str = target.rpartition(":")
        try:
            port = int(port_str)
        except ValueError:
            await self._send_error(writer, 400, "Bad Request: invalid port")
            return

        try:
            up_reader, up_writer = await asyncio.wait_for(
                asyncio.open_connection(host, port),
                timeout=self._cfg.dial_timeout,
            )
        except (OSError, asyncio.TimeoutError) as exc:
            self._log.error(
                "CONNECT dial failed",
                extra={"target": target, "error": str(exc)},
            )
            await self._send_error(writer, 502, "Bad Gateway")
            self.metrics.total_errors += 1
            return

        # Signal tunnel established — no identifying headers added
        await self._send_raw(writer, b"HTTP/1.1 200 Connection Established\r\n\r\n")

        # Relay bytes in both directions concurrently
        bytes_in, bytes_out = await _relay(
            reader, writer,
            up_reader, up_writer,
            self._cfg.buffer_size,
        )
        self.metrics.bytes_transferred += bytes_in + bytes_out

        self._log.info(
            "connect tunnel closed",
            extra={
                "peer": peer_addr,
                "target": target,
                "bytes_in": bytes_in,
                "bytes_out": bytes_out,
                "duration_ms": round((time.monotonic() - start) * 1000),
            },
        )

    # ── Plain HTTP proxy ──────────────────────────────────────────────────────

    async def _handle_http(
        self,
        writer: asyncio.StreamWriter,
        reader: asyncio.StreamReader,
        method: str,
        target: str,
        headers: dict[str, str],
        peer_addr: str,
        start: float,
    ) -> None:
        # Resolve target URL
        if target.startswith("http://") or target.startswith("https://"):
            url = target
        else:
            url = f"http://{headers.get('host', target)}{target}"

        host, port, path = _parse_url(url)

        # Sanitise headers before forwarding
        clean_headers = _strip_identifying_headers(headers)
        clean_headers = _strip_hop_by_hop(clean_headers)
        # Also strip any Connection-listed tokens
        _strip_connection_tokens(clean_headers)

        # Read body if present
        body = b""
        content_length = int(clean_headers.get("content-length", "0") or "0")
        if content_length > 0:
            body = await reader.read(content_length)

        # Build raw HTTP/1.1 request to send upstream
        request = _build_http_request(method, path, host, clean_headers, body)

        try:
            up_reader, up_writer = await asyncio.wait_for(
                asyncio.open_connection(host, port),
                timeout=self._cfg.dial_timeout,
            )
        except (OSError, asyncio.TimeoutError) as exc:
            self._log.error(
                "upstream connection failed",
                extra={"host": host, "port": port, "error": str(exc)},
            )
            await self._send_error(writer, 502, "Bad Gateway")
            self.metrics.total_errors += 1
            return

        try:
            up_writer.write(request)
            await up_writer.drain()

            # Read upstream response
            resp_head = await _read_until_double_crlf(up_reader)
            resp_status_line, resp_headers_raw = resp_head.split(b"\r\n", 1)
            resp_headers = _parse_headers(resp_headers_raw.decode(errors="replace"))
            resp_headers = _strip_hop_by_hop(resp_headers)

            status_code = int(resp_status_line.split()[1])

            # Read response body
            resp_body_len = int(resp_headers.get("content-length", "0") or "0")
            resp_body = b""
            if resp_body_len > 0:
                resp_body = await up_reader.read(resp_body_len)

            # Forward response to client
            response = _build_http_response(status_code, resp_headers, resp_body)
            writer.write(response)
            await writer.drain()

            self.metrics.bytes_transferred += len(request) + len(response)

        finally:
            up_writer.close()
            try:
                await up_writer.wait_closed()
            except Exception:  # noqa: BLE001
                pass

        self._log.info(
            "http proxy",
            extra={
                "peer": peer_addr,
                "method": method,
                "url": url,
                "status": status_code,
                "duration_ms": round((time.monotonic() - start) * 1000),
            },
        )

    # ── TLS / SSL ─────────────────────────────────────────────────────────────

    def build_ssl_context(self) -> ssl.SSLContext:
        """
        Build a hardened TLS context enforcing TLS 1.2+
        with a curated cipher suite.  Falls back to a self-signed
        certificate when no cert files are configured.
        """
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2

        # Restrict to ECDHE + AES-GCM / ChaCha20 only
        modern_ciphers = ":".join([
            "ECDHE-ECDSA-AES256-GCM-SHA384",
            "ECDHE-RSA-AES256-GCM-SHA384",
            "ECDHE-ECDSA-CHACHA20-POLY1305",
            "ECDHE-RSA-CHACHA20-POLY1305",
            "ECDHE-ECDSA-AES128-GCM-SHA256",
            "ECDHE-RSA-AES128-GCM-SHA256",
        ])
        ctx.set_ciphers(modern_ciphers)
        ctx.options |= (
            ssl.OP_NO_SSLv2
            | ssl.OP_NO_SSLv3
            | ssl.OP_NO_TLSv1
            | ssl.OP_NO_TLSv1_1
            | ssl.OP_SINGLE_ECDH_USE
            | ssl.OP_CIPHER_SERVER_PREFERENCE
        )

        if self._cfg.tls_cert_file and self._cfg.tls_key_file:
            ctx.load_cert_chain(self._cfg.tls_cert_file, self._cfg.tls_key_file)
        else:
            # Generate in-memory self-signed cert for development
            from ..security.certgen import generate_self_signed_cert
            cert_pem, key_pem = generate_self_signed_cert()
            import tempfile, os
            with tempfile.NamedTemporaryFile(delete=False, suffix=".pem") as cf:
                cf.write(cert_pem)
                cert_path = cf.name
            with tempfile.NamedTemporaryFile(delete=False, suffix=".pem") as kf:
                kf.write(key_pem)
                key_path = kf.name
            ctx.load_cert_chain(cert_path, key_path)
            os.unlink(cert_path)
            os.unlink(key_path)
            self._log.warning(
                "using auto-generated self-signed TLS certificate (dev only)"
            )

        return ctx

    # ── Low-level I/O helpers ─────────────────────────────────────────────────

    async def _read_request_head(
        self, reader: asyncio.StreamReader
    ) -> tuple[str, dict[str, str]]:
        data = await _read_until_double_crlf(reader)
        lines = data.decode(errors="replace").split("\r\n")
        request_line = lines[0]
        headers = _parse_headers("\r\n".join(lines[1:]))
        return request_line, headers

    async def _send_error(
        self, writer: asyncio.StreamWriter, code: int, message: str
    ) -> None:
        body = f"{code} {message}".encode()
        await self._send_raw(
            writer,
            f"HTTP/1.1 {code} {message}\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"Content-Type: text/plain\r\n\r\n".encode() + body,
        )

    @staticmethod
    async def _send_raw(writer: asyncio.StreamWriter, data: bytes) -> None:
        writer.write(data)
        await writer.drain()


# ── Header sanitisation utilities ────────────────────────────────────────────


def _strip_identifying_headers(headers: dict[str, str]) -> dict[str, str]:
    """
    Remove all headers that would reveal the proxy's existence
    or the originating client's IP address (elite anonymity).
    """
    return {
        k: v
        for k, v in headers.items()
        if k.lower() not in IDENTIFYING_HEADERS
    }


def _strip_hop_by_hop(headers: dict[str, str]) -> dict[str, str]:
    """Remove hop-by-hop headers per RFC 7230."""
    return {
        k: v
        for k, v in headers.items()
        if k.lower() not in HOP_BY_HOP_HEADERS
    }


def _strip_connection_tokens(headers: dict[str, str]) -> None:
    """
    Remove headers named in the Connection header value, then remove
    Connection itself (mutates in-place).
    """
    conn = headers.pop("connection", headers.pop("Connection", ""))
    if conn:
        for token in conn.split(","):
            token = token.strip().lower()
            # Remove case-insensitively
            for k in list(headers.keys()):
                if k.lower() == token:
                    del headers[k]


# ── HTTP parsing / building helpers ─────────────────────────────────────────


def _parse_headers(raw: str) -> dict[str, str]:
    """Parse a CRLF-separated header block into a dict (lowercase keys)."""
    headers: dict[str, str] = {}
    for line in raw.split("\r\n"):
        if ":" in line:
            key, _, value = line.partition(":")
            headers[key.strip().lower()] = value.strip()
    return headers


async def _read_until_double_crlf(reader: asyncio.StreamReader) -> bytes:
    """Read from the stream until we hit the blank line ending the HTTP head."""
    buf = bytearray()
    while True:
        chunk = await reader.read(4096)
        if not chunk:
            raise asyncio.IncompleteReadError(bytes(buf), None)
        buf.extend(chunk)
        if b"\r\n\r\n" in buf:
            break
        if len(buf) > 64 * 1024:
            raise ValueError("HTTP head too large")
    return bytes(buf).split(b"\r\n\r\n", 1)[0]


def _extract_host(target: str, headers: dict[str, str]) -> str:
    """Best-effort host extraction from CONNECT target or HTTP Host header."""
    if "://" not in target and ":" in target:
        # CONNECT-style  host:port
        return target.split(":")[0]
    host = headers.get("host", target)
    if "://" in host:
        host = host.split("://", 1)[1]
    return host.split("/")[0].split(":")[0]


def _parse_url(url: str) -> tuple[str, int, str]:
    """Return (host, port, path) from an absolute HTTP URL."""
    scheme, _, rest = url.partition("://")
    host_part, _, path = rest.partition("/")
    path = "/" + path
    if ":" in host_part:
        host, _, port_str = host_part.partition(":")
        port = int(port_str)
    else:
        host = host_part
        port = 443 if scheme == "https" else 80
    return host, port, path


def _build_http_request(
    method: str,
    path: str,
    host: str,
    headers: dict[str, str],
    body: bytes,
) -> bytes:
    lines = [f"{method} {path} HTTP/1.1", f"Host: {host}"]
    for k, v in headers.items():
        if k.lower() not in ("host",):
            lines.append(f"{k}: {v}")
    if body:
        lines.append(f"Content-Length: {len(body)}")
    lines.append("")
    lines.append("")
    return "\r\n".join(lines).encode() + body


def _build_http_response(
    status: int,
    headers: dict[str, str],
    body: bytes,
) -> bytes:
    reason = {200: "OK", 301: "Moved Permanently", 302: "Found",
               400: "Bad Request", 403: "Forbidden", 404: "Not Found",
               500: "Internal Server Error", 502: "Bad Gateway"}.get(status, "")
    lines = [f"HTTP/1.1 {status} {reason}"]
    for k, v in headers.items():
        lines.append(f"{k}: {v}")
    if body and "content-length" not in {k.lower() for k in headers}:
        lines.append(f"Content-Length: {len(body)}")
    lines.append("")
    lines.append("")
    return "\r\n".join(lines).encode() + body


# ── Bidirectional relay ───────────────────────────────────────────────────────


async def _relay(
    c_reader: asyncio.StreamReader,
    c_writer: asyncio.StreamWriter,
    u_reader: asyncio.StreamReader,
    u_writer: asyncio.StreamWriter,
    buf_size: int,
) -> tuple[int, int]:
    """
    Relay bytes between client (c_*) and upstream (u_*) concurrently.
    Returns (bytes_client_to_upstream, bytes_upstream_to_client).
    """
    c2u: list[int] = [0]
    u2c: list[int] = [0]
    done = asyncio.Event()

    async def forward(
        src: asyncio.StreamReader,
        dst: asyncio.StreamWriter,
        counter: list[int],
    ) -> None:
        try:
            while True:
                chunk = await src.read(buf_size)
                if not chunk:
                    break
                dst.write(chunk)
                await dst.drain()
                counter[0] += len(chunk)
        except Exception:  # noqa: BLE001
            pass
        finally:
            try:
                dst.close()
            except Exception:  # noqa: BLE001
                pass
            done.set()

    task1 = asyncio.create_task(forward(c_reader, u_writer, c2u))
    task2 = asyncio.create_task(forward(u_reader, c_writer, u2c))
    await done.wait()
    task1.cancel()
    task2.cancel()
    await asyncio.gather(task1, task2, return_exceptions=True)

    return c2u[0], u2c[0]
