"""
TideProxy — unified server.

Serves:
  GET  /              → Tide frontend (index.html)
  GET  /static/*      → static assets
  GET  /health        → JSON liveness probe
  GET  /metrics       → JSON runtime counters
  *    /proxy?url=X   → forward-proxy a URL and stream the response back
  *    (CONNECT)      → HTTPS tunnel (HTTP proxy mode)

Run:
    python -m src.main
"""

import asyncio
import logging
import os
import signal
import sys
from pathlib import Path

from .config import Config
from .proxy.handler import ForwardProxyHandler
from .health.server import HealthServer
from .logging_utils.logger import setup_logging

__version__ = "1.0.0"

# Path to the static frontend directory
STATIC_DIR = Path(__file__).parent.parent / "static"


async def main() -> None:
    cfg = Config.from_env()
    log = setup_logging(cfg.log_level, cfg.log_format)

    log.info(
        "starting TideProxy",
        extra={
            "version": __version__,
            "addr": cfg.http_addr,
            "health_addr": cfg.health_addr,
        },
    )

    handler = ForwardProxyHandler(cfg, log)

    # Unified HTTP handler: frontend + proxy + health
    unified = UnifiedHandler(cfg, handler, log)

    host, port = _split_addr(cfg.http_addr)
    server = await asyncio.start_server(
        unified.handle,
        host=host,
        port=port,
        limit=2 ** 20,
    )
    log.info("server listening", extra={"addr": cfg.http_addr})

    loop = asyncio.get_running_loop()
    stop = asyncio.Event()

    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop.set)

    try:
        await stop.wait()
    finally:
        server.close()
        await server.wait_closed()
        log.info("TideProxy stopped")


class UnifiedHandler:
    """
    Routes incoming connections:
      - CONNECT method  → HTTPS tunnel via ForwardProxyHandler
      - GET /           → serve index.html
      - GET /static/*   → serve static files
      - GET /health     → health JSON
      - GET /metrics    → metrics JSON
      - * /proxy?url=*  → fetch URL through proxy and relay response
      - Everything else → 404
    """

    def __init__(self, cfg, proxy_handler, log):
        self._cfg = cfg
        self._proxy = proxy_handler
        self._log = log
        self._health = HealthServer(cfg, __version__, proxy_handler.metrics)

    async def handle(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        try:
            await self._dispatch(reader, writer)
        except Exception as exc:  # noqa: BLE001
            self._log.debug("handler error", extra={"error": str(exc)})
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:  # noqa: BLE001
                pass

    async def _dispatch(self, reader, writer):
        try:
            data = await asyncio.wait_for(
                _read_until_double_crlf(reader), timeout=15
            )
        except (asyncio.TimeoutError, asyncio.IncompleteReadError):
            return

        lines = data.decode(errors="replace").split("\r\n")
        if not lines:
            return

        parts = lines[0].split()
        if len(parts) < 2:
            return

        method = parts[0].upper()
        path   = parts[1]

        headers = {}
        for line in lines[1:]:
            if ":" in line:
                k, _, v = line.partition(":")
                headers[k.strip().lower()] = v.strip()

        # Add CORS headers to every response for browser access
        cors = (
            "Access-Control-Allow-Origin: *\r\n"
            "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n"
            "Access-Control-Allow-Headers: *\r\n"
        )

        # ── HTTPS CONNECT tunnel ─────────────────────────────────────────
        if method == "CONNECT":
            await self._proxy.handle_client(reader, writer)
            return

        # ── OPTIONS preflight ────────────────────────────────────────────
        if method == "OPTIONS":
            writer.write(
                f"HTTP/1.1 204 No Content\r\n{cors}\r\n".encode()
            )
            await writer.drain()
            return

        # ── Frontend routes ──────────────────────────────────────────────
        if path == "/" or path == "/index.html":
            await self._serve_file(writer, STATIC_DIR / "index.html", cors)
            return

        if path.startswith("/static/"):
            filename = path[len("/static/"):]
            await self._serve_file(writer, STATIC_DIR / "static" / filename, cors)
            return

        # ── Health / metrics ─────────────────────────────────────────────
        if path == "/health":
            body = self._health._health_body()
            writer.write(
                f"HTTP/1.1 200 OK\r\n{cors}"
                f"Content-Type: application/json\r\n"
                f"Content-Length: {len(body)}\r\n\r\n".encode() + body
            )
            await writer.drain()
            return

        if path == "/metrics":
            body = self._health._metrics_body()
            writer.write(
                f"HTTP/1.1 200 OK\r\n{cors}"
                f"Content-Type: application/json\r\n"
                f"Content-Length: {len(body)}\r\n\r\n".encode() + body
            )
            await writer.drain()
            return

        # ── Proxy endpoint: /proxy?url=https://example.com ───────────────
        if path.startswith("/proxy"):
            url = _extract_query_param(path, "url")
            if not url:
                await self._send_error(writer, 400, "Missing ?url= parameter", cors)
                return
            await self._proxy_url(writer, reader, url, headers, cors)
            return

        # ── 404 ──────────────────────────────────────────────────────────
        await self._send_error(writer, 404, "Not Found", cors)

    async def _proxy_url(self, writer, reader, url, req_headers, cors):
        """Fetch a URL through the proxy and stream the response back to the browser."""
        import urllib.parse

        parsed = urllib.parse.urlparse(url)
        scheme = parsed.scheme or "https"
        host   = parsed.netloc or parsed.path
        port   = 443 if scheme == "https" else 80
        if ":" in host:
            host, _, p = host.rpartition(":")
            port = int(p)
        path_q = (parsed.path or "/") + (("?" + parsed.query) if parsed.query else "")

        # Security: block private ranges
        blocked, reason = self._proxy._security.is_blocked(host)
        if blocked:
            await self._send_error(writer, 403, f"Blocked: {reason}", cors)
            return

        try:
            if scheme == "https":
                import ssl
                ssl_ctx = ssl.create_default_context()
                up_r, up_w = await asyncio.wait_for(
                    asyncio.open_connection(host, port, ssl=ssl_ctx),
                    timeout=self._cfg.dial_timeout,
                )
            else:
                up_r, up_w = await asyncio.wait_for(
                    asyncio.open_connection(host, port),
                    timeout=self._cfg.dial_timeout,
                )
        except Exception as exc:
            await self._send_error(writer, 502, f"Bad Gateway: {exc}", cors)
            return

        # Build a clean outbound request (strip identifying headers)
        out_headers = {
            "Host": host,
            "User-Agent": "Mozilla/5.0 (compatible; TideProxy/1.0)",
            "Accept": "*/*",
            "Connection": "close",
        }
        # Forward safe request headers from browser
        safe = {"accept", "accept-language", "accept-encoding", "content-type", "content-length"}
        for k, v in req_headers.items():
            if k.lower() in safe:
                out_headers[k.capitalize()] = v

        req_line = f"GET {path_q} HTTP/1.1\r\n"
        req_line += "".join(f"{k}: {v}\r\n" for k, v in out_headers.items())
        req_line += "\r\n"

        try:
            up_w.write(req_line.encode())
            await up_w.drain()

            # Read upstream response head
            resp_data = await asyncio.wait_for(
                _read_until_double_crlf(up_r), timeout=15
            )
            resp_lines = resp_data.decode(errors="replace").split("\r\n")
            status_line = resp_lines[0]  # e.g. "HTTP/1.1 200 OK"

            # Parse response headers
            resp_headers = {}
            for line in resp_lines[1:]:
                if ":" in line:
                    k, _, v = line.partition(":")
                    resp_headers[k.strip().lower()] = v.strip()

            # Forward safe response headers only
            forward_headers = cors
            safe_resp = {"content-type", "content-length", "cache-control",
                         "last-modified", "etag", "expires"}
            for k, v in resp_headers.items():
                if k in safe_resp:
                    forward_headers += f"{k}: {v}\r\n"

            writer.write(f"{status_line}\r\n{forward_headers}\r\n".encode())
            await writer.drain()

            # Stream body
            while True:
                chunk = await asyncio.wait_for(up_r.read(65536), timeout=30)
                if not chunk:
                    break
                writer.write(chunk)
                await writer.drain()

        except Exception as exc:
            self._log.debug("proxy_url error", extra={"error": str(exc)})
        finally:
            up_w.close()

    async def _serve_file(self, writer, path: Path, cors: str):
        if not path.exists() or not path.is_file():
            await self._send_error(writer, 404, "Not Found", cors)
            return
        content = path.read_bytes()
        ct = _content_type(path.suffix)
        writer.write(
            f"HTTP/1.1 200 OK\r\n{cors}"
            f"Content-Type: {ct}\r\n"
            f"Content-Length: {len(content)}\r\n\r\n".encode() + content
        )
        await writer.drain()

    async def _send_error(self, writer, code: int, msg: str, cors: str = ""):
        body = msg.encode()
        writer.write(
            f"HTTP/1.1 {code} {msg}\r\n{cors}"
            f"Content-Type: text/plain\r\n"
            f"Content-Length: {len(body)}\r\n\r\n".encode() + body
        )
        await writer.drain()


# ── Helpers ───────────────────────────────────────────────────────────────────

async def _read_until_double_crlf(reader: asyncio.StreamReader) -> bytes:
    buf = bytearray()
    while True:
        chunk = await reader.read(4096)
        if not chunk:
            raise asyncio.IncompleteReadError(bytes(buf), None)
        buf.extend(chunk)
        if b"\r\n\r\n" in buf:
            break
        if len(buf) > 64 * 1024:
            raise ValueError("headers too large")
    return bytes(buf).split(b"\r\n\r\n", 1)[0]


def _extract_query_param(path: str, key: str) -> str:
    import urllib.parse
    if "?" not in path:
        return ""
    qs = path.split("?", 1)[1]
    params = urllib.parse.parse_qs(qs)
    vals = params.get(key, [])
    return vals[0] if vals else ""


def _content_type(suffix: str) -> str:
    return {
        ".html": "text/html; charset=utf-8",
        ".css":  "text/css",
        ".js":   "application/javascript",
        ".json": "application/json",
        ".png":  "image/png",
        ".jpg":  "image/jpeg",
        ".svg":  "image/svg+xml",
        ".ico":  "image/x-icon",
        ".txt":  "text/plain",
    }.get(suffix.lower(), "application/octet-stream")


def _split_addr(addr: str) -> tuple[str, int]:
    if addr.startswith(":"):
        return ("0.0.0.0", int(addr[1:]))
    host, _, port = addr.rpartition(":")
    return (host or "0.0.0.0", int(port))


def run() -> None:
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        sys.exit(0)


if __name__ == "__main__":
    run()
