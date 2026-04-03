"""
Minimal async HTTP server for liveness and metrics endpoints.

Endpoints:
  GET /health   → JSON liveness probe
  GET /metrics  → JSON runtime counters

No auth required (bind to an internal-only port in production).

PEP 8 compliant. No external dependencies.
"""

from __future__ import annotations

import asyncio
import json
import platform
import sys
import time
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ..config import Config
    from ..proxy.handler import ProxyMetrics


class HealthServer:
    """Tiny asyncio HTTP server for /health and /metrics."""

    def __init__(
        self,
        cfg: "Config",
        version: str,
        metrics: "ProxyMetrics",
    ) -> None:
        self._cfg = cfg
        self._version = version
        self._metrics = metrics
        self._start_time = time.monotonic()

    async def handle_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        try:
            request_line = await asyncio.wait_for(reader.readline(), timeout=5)
            if not request_line:
                return
            # Consume remaining headers (we don't need them)
            while True:
                line = await asyncio.wait_for(reader.readline(), timeout=5)
                if line in (b"\r\n", b"\n", b""):
                    break

            parts = request_line.decode(errors="replace").split()
            path = parts[1] if len(parts) >= 2 else "/"

            if path == "/health":
                body = self._health_body()
                status = "200 OK"
            elif path == "/metrics":
                body = self._metrics_body()
                status = "200 OK"
            else:
                body = b'{"error": "not found"}'
                status = "404 Not Found"

            response = (
                f"HTTP/1.1 {status}\r\n"
                f"Content-Type: application/json\r\n"
                f"Content-Length: {len(body)}\r\n"
                f"Cache-Control: no-cache\r\n"
                f"\r\n"
            ).encode() + body

            writer.write(response)
            await writer.drain()
        except Exception:  # noqa: BLE001
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:  # noqa: BLE001
                pass

    def _health_body(self) -> bytes:
        payload = {
            "status": "ok",
            "version": self._version,
            "uptime_seconds": round(time.monotonic() - self._start_time),
            "python_version": sys.version.split()[0],
            "platform": platform.system(),
            "arch": platform.machine(),
        }
        return json.dumps(payload).encode()

    def _metrics_body(self) -> bytes:
        m = self._metrics
        payload = {
            "active_connections": m.active_connections,
            "total_requests": m.total_requests,
            "total_errors": m.total_errors,
            "bytes_transferred": m.bytes_transferred,
            "uptime_seconds": round(time.monotonic() - self._start_time),
        }
        return json.dumps(payload).encode()
