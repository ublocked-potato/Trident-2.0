"""
Configuration loader — all settings resolved from environment variables
with production-safe defaults. See .env.example for documentation.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Config:
    # ── Network ───────────────────────────────────────────────────────────────
    http_addr: str = ":8080"
    https_addr: str = ":8443"
    socks5_addr: str = ":1080"
    health_addr: str = ":9090"

    # ── TLS ───────────────────────────────────────────────────────────────────
    tls_cert_file: str = ""
    tls_key_file: str = ""

    # ── Authentication ────────────────────────────────────────────────────────
    # mode: "none" | "basic" | "ip" | "both"
    auth_mode: str = "none"
    # Comma-separated "user:password" pairs
    auth_users: list[str] = field(default_factory=list)
    # Comma-separated CIDR ranges or plain IPs
    ip_whitelist: list[str] = field(default_factory=list)

    # ── Security ──────────────────────────────────────────────────────────────
    block_private_ranges: bool = True
    blocked_hosts: list[str] = field(default_factory=list)

    # ── Performance ───────────────────────────────────────────────────────────
    max_connections: int = 10_000
    dial_timeout: float = 10.0   # seconds
    idle_timeout: float = 90.0   # seconds
    buffer_size: int = 65_536    # bytes per direction per tunnel

    # ── Observability ─────────────────────────────────────────────────────────
    log_level: str = "INFO"
    log_format: str = "json"     # "json" | "text"

    # ── Internal ──────────────────────────────────────────────────────────────
    version: str = "1.0.0"

    # ------------------------------------------------------------------

    @classmethod
    def from_env(cls) -> "Config":
        # Render (and many PaaS hosts) inject PORT — respect it
        port = os.environ.get("PORT", "")
        default_http = f":{port}" if port else ":8080"
        return cls(
            http_addr=_env("PROXY_HTTP_ADDR", default_http),
            https_addr=_env("PROXY_HTTPS_ADDR", ":8443"),
            socks5_addr=_env("PROXY_SOCKS5_ADDR", ":1080"),
            health_addr=_env("PROXY_HEALTH_ADDR", ":9090"),
            tls_cert_file=_env("PROXY_TLS_CERT", ""),
            tls_key_file=_env("PROXY_TLS_KEY", ""),
            auth_mode=_env("PROXY_AUTH_MODE", "none").lower(),
            auth_users=_env_list("PROXY_AUTH_USERS"),
            ip_whitelist=_env_list("PROXY_IP_WHITELIST"),
            block_private_ranges=_env_bool("PROXY_BLOCK_PRIVATE", True),
            blocked_hosts=_env_list("PROXY_BLOCKED_HOSTS"),
            max_connections=_env_int("PROXY_MAX_CONNECTIONS", 10_000),
            dial_timeout=_env_float("PROXY_DIAL_TIMEOUT", 10.0),
            idle_timeout=_env_float("PROXY_IDLE_TIMEOUT", 90.0),
            buffer_size=_env_int("PROXY_BUFFER_SIZE", 65_536),
            log_level=_env("PROXY_LOG_LEVEL", "INFO").upper(),
            log_format=_env("PROXY_LOG_FORMAT", "json").lower(),
        )


# ── Private helpers ──────────────────────────────────────────────────────────

def _env(key: str, default: str) -> str:
    return os.environ.get(key, default)


def _env_list(key: str) -> list[str]:
    raw = os.environ.get(key, "")
    if not raw:
        return []
    return [s.strip() for s in raw.split(",") if s.strip()]


def _env_bool(key: str, default: bool) -> bool:
    raw = os.environ.get(key, "")
    if not raw:
        return default
    return raw.lower() in ("1", "true", "yes", "on")


def _env_int(key: str, default: int) -> int:
    raw = os.environ.get(key, "")
    try:
        return int(raw)
    except (ValueError, TypeError):
        return default


def _env_float(key: str, default: float) -> float:
    raw = os.environ.get(key, "")
    try:
        return float(raw)
    except (ValueError, TypeError):
        return default
