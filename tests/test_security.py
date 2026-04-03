"""
Unit tests for src/security/filter.py

Tests cover:
  - Explicit host blocklist
  - Private/reserved IPv4 range blocking (SSRF)
  - Private/reserved IPv6 range blocking
  - Public IPs pass through
  - Loopback addresses blocked
  - Block-private disabled allows private IPs

Run:  pytest tests/test_security.py -v
"""

from __future__ import annotations

import unittest
from unittest.mock import MagicMock, patch


def _make_cfg(
    block_private: bool = True,
    blocked_hosts: list[str] | None = None,
) -> MagicMock:
    cfg = MagicMock()
    cfg.block_private_ranges = block_private
    cfg.blocked_hosts = blocked_hosts or []
    return cfg


from src.security.filter import SecurityFilter  # noqa: E402


class TestExplicitBlocklist(unittest.TestCase):
    def setUp(self):
        self.f = SecurityFilter(_make_cfg(blocked_hosts=["evil.example.com", "bad.host"]))

    def test_blocked_host_denied(self):
        blocked, reason = self.f.is_blocked("evil.example.com")
        self.assertTrue(blocked)
        self.assertIn("blocklist", reason)

    def test_blocked_host_case_insensitive(self):
        blocked, _ = self.f.is_blocked("EVIL.EXAMPLE.COM")
        self.assertTrue(blocked)

    def test_non_blocked_host_allowed(self):
        blocked, _ = self.f.is_blocked("safe.example.com")
        self.assertFalse(blocked)

    def test_subdomain_not_blocked_unless_explicit(self):
        """sub.evil.example.com is NOT blocked — only exact match."""
        blocked, _ = self.f.is_blocked("sub.evil.example.com")
        self.assertFalse(blocked)


class TestSSRFProtectionIPv4(unittest.TestCase):
    """Direct IP addresses in private/reserved ranges must be blocked."""

    def setUp(self):
        self.f = SecurityFilter(_make_cfg(block_private=True))

    def test_rfc1918_10_blocked(self):
        for ip in ["10.0.0.1", "10.255.255.255", "10.100.50.25"]:
            with self.subTest(ip=ip):
                blocked, reason = self.f.is_blocked(ip)
                self.assertTrue(blocked, f"{ip} should be blocked")
                self.assertIn("SSRF", reason)

    def test_rfc1918_172_blocked(self):
        for ip in ["172.16.0.1", "172.31.255.254"]:
            with self.subTest(ip=ip):
                blocked, _ = self.f.is_blocked(ip)
                self.assertTrue(blocked)

    def test_rfc1918_192_168_blocked(self):
        for ip in ["192.168.0.1", "192.168.100.200"]:
            with self.subTest(ip=ip):
                blocked, _ = self.f.is_blocked(ip)
                self.assertTrue(blocked)

    def test_loopback_blocked(self):
        for ip in ["127.0.0.1", "127.0.0.2", "127.255.255.255"]:
            with self.subTest(ip=ip):
                blocked, _ = self.f.is_blocked(ip)
                self.assertTrue(blocked)

    def test_link_local_blocked(self):
        blocked, _ = self.f.is_blocked("169.254.0.1")
        self.assertTrue(blocked)

    def test_public_ip_allowed(self):
        for ip in ["8.8.8.8", "1.1.1.1", "203.0.113.1", "93.184.216.34"]:
            with self.subTest(ip=ip):
                blocked, _ = self.f.is_blocked(ip)
                self.assertFalse(blocked, f"{ip} should be allowed")


class TestSSRFProtectionIPv6(unittest.TestCase):
    def setUp(self):
        self.f = SecurityFilter(_make_cfg(block_private=True))

    def test_loopback_ipv6_blocked(self):
        blocked, _ = self.f.is_blocked("::1")
        self.assertTrue(blocked)

    def test_ula_blocked(self):
        # fc00::/7 = ULA range
        blocked, _ = self.f.is_blocked("fd00::1")
        self.assertTrue(blocked)

    def test_public_ipv6_allowed(self):
        blocked, _ = self.f.is_blocked("2606:4700:4700::1111")
        self.assertFalse(blocked)


class TestBlockPrivateDisabled(unittest.TestCase):
    def setUp(self):
        self.f = SecurityFilter(_make_cfg(block_private=False))

    def test_private_ip_allowed_when_disabled(self):
        for ip in ["10.0.0.1", "192.168.1.1", "127.0.0.1"]:
            with self.subTest(ip=ip):
                blocked, _ = self.f.is_blocked(ip)
                self.assertFalse(blocked)

    def test_explicit_blocklist_still_applies(self):
        f = SecurityFilter(_make_cfg(block_private=False, blocked_hosts=["bad.host"]))
        blocked, _ = f.is_blocked("bad.host")
        self.assertTrue(blocked)


class TestDNSResolution(unittest.TestCase):
    """When the target is a hostname, DNS resolution triggers SSRF check."""

    def setUp(self):
        self.f = SecurityFilter(_make_cfg(block_private=True))

    def test_hostname_resolving_to_private_blocked(self):
        with patch("src.security.filter.socket.getaddrinfo") as mock_dns:
            # Simulate a hostname that resolves to a private IP
            mock_dns.return_value = [(None, None, None, None, ("192.168.1.100", 0))]
            blocked, reason = self.f.is_blocked("internal.corp")
        self.assertTrue(blocked)
        self.assertIn("SSRF", reason)

    def test_hostname_resolving_to_public_allowed(self):
        with patch("src.security.filter.socket.getaddrinfo") as mock_dns:
            mock_dns.return_value = [(None, None, None, None, ("93.184.216.34", 0))]
            blocked, _ = self.f.is_blocked("example.com")
        self.assertFalse(blocked)

    def test_unresolvable_hostname_allowed(self):
        """Unresolvable host — let the connection fail naturally."""
        import socket
        with patch("src.security.filter.socket.getaddrinfo",
                   side_effect=socket.gaierror):
            blocked, _ = self.f.is_blocked("thisdomaindoesnotexist.invalid")
        self.assertFalse(blocked)


if __name__ == "__main__":
    unittest.main()
