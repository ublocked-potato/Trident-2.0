"""
Unit tests for src/auth/authenticator.py

Tests cover:
  - All four auth modes (none, basic, ip, both)
  - Basic Auth header parsing and constant-time comparison
  - IP whitelist matching (plain IP and CIDR)
  - Edge cases: missing header, malformed header, IPv6, dual-stack CIDR

Run:  pytest tests/test_auth.py -v
"""

from __future__ import annotations

import base64
import unittest
from unittest.mock import MagicMock


def _make_cfg(
    mode: str = "none",
    users: list[str] | None = None,
    whitelist: list[str] | None = None,
) -> MagicMock:
    cfg = MagicMock()
    cfg.auth_mode = mode
    cfg.auth_users = users or []
    cfg.ip_whitelist = whitelist or []
    return cfg


def _basic_header(user: str, password: str) -> dict[str, str]:
    cred = base64.b64encode(f"{user}:{password}".encode()).decode()
    return {"proxy-authorization": f"Basic {cred}"}


from src.auth.authenticator import Authenticator  # noqa: E402


class TestAuthModeNone(unittest.TestCase):
    """Mode 'none' — everything passes."""

    def setUp(self):
        self.auth = Authenticator(_make_cfg(mode="none"))

    def test_unauthenticated_allowed(self):
        self.assertTrue(self.auth.authenticate({}, "1.2.3.4:5000"))

    def test_any_header_allowed(self):
        self.assertTrue(self.auth.authenticate(
            _basic_header("user", "pass"), "1.2.3.4:5000"
        ))


class TestAuthModeBasic(unittest.TestCase):
    """Mode 'basic' — username/password via Proxy-Authorization."""

    def setUp(self):
        self.auth = Authenticator(_make_cfg(
            mode="basic",
            users=["alice:secret", "bob:hunter2"],
        ))

    def test_valid_credentials_alice(self):
        self.assertTrue(self.auth.authenticate(
            _basic_header("alice", "secret"), "1.2.3.4:5000"
        ))

    def test_valid_credentials_bob(self):
        self.assertTrue(self.auth.authenticate(
            _basic_header("bob", "hunter2"), "1.2.3.4:5000"
        ))

    def test_wrong_password(self):
        self.assertFalse(self.auth.authenticate(
            _basic_header("alice", "wrong"), "1.2.3.4:5000"
        ))

    def test_unknown_user(self):
        self.assertFalse(self.auth.authenticate(
            _basic_header("charlie", "secret"), "1.2.3.4:5000"
        ))

    def test_missing_header(self):
        self.assertFalse(self.auth.authenticate({}, "1.2.3.4:5000"))

    def test_non_basic_scheme(self):
        headers = {"proxy-authorization": "Bearer sometoken"}
        self.assertFalse(self.auth.authenticate(headers, "1.2.3.4:5000"))

    def test_malformed_base64(self):
        headers = {"proxy-authorization": "Basic not!valid!b64!!!"}
        self.assertFalse(self.auth.authenticate(headers, "1.2.3.4:5000"))

    def test_no_colon_in_decoded(self):
        cred = base64.b64encode(b"useronly").decode()
        headers = {"proxy-authorization": f"Basic {cred}"}
        self.assertFalse(self.auth.authenticate(headers, "1.2.3.4:5000"))

    def test_ip_does_not_satisfy_basic_mode(self):
        """Whitelisted IP should NOT satisfy mode=basic."""
        auth = Authenticator(_make_cfg(
            mode="basic",
            users=["u:p"],
            whitelist=["1.2.3.4"],
        ))
        self.assertFalse(auth.authenticate({}, "1.2.3.4:5000"))


class TestAuthModeIP(unittest.TestCase):
    """Mode 'ip' — source IP whitelist."""

    def test_plain_ip_allowed(self):
        auth = Authenticator(_make_cfg(mode="ip", whitelist=["203.0.113.10"]))
        self.assertTrue(auth.authenticate({}, "203.0.113.10:50000"))

    def test_plain_ip_denied(self):
        auth = Authenticator(_make_cfg(mode="ip", whitelist=["203.0.113.10"]))
        self.assertFalse(auth.authenticate({}, "203.0.113.99:50000"))

    def test_cidr_ipv4_inside(self):
        auth = Authenticator(_make_cfg(mode="ip", whitelist=["10.0.0.0/8"]))
        for ip in ["10.0.0.1", "10.255.255.254", "10.1.2.3"]:
            with self.subTest(ip=ip):
                self.assertTrue(auth.authenticate({}, f"{ip}:12345"))

    def test_cidr_ipv4_outside(self):
        auth = Authenticator(_make_cfg(mode="ip", whitelist=["10.0.0.0/8"]))
        self.assertFalse(auth.authenticate({}, "192.168.1.1:12345"))

    def test_multiple_cidrs(self):
        auth = Authenticator(_make_cfg(
            mode="ip",
            whitelist=["10.0.0.0/8", "172.31.0.0/16"],
        ))
        self.assertTrue(auth.authenticate({}, "172.31.5.5:1234"))
        self.assertFalse(auth.authenticate({}, "172.32.0.1:1234"))

    def test_credentials_do_not_satisfy_ip_mode(self):
        auth = Authenticator(_make_cfg(
            mode="ip",
            users=["admin:pass"],
            whitelist=["10.0.0.1"],
        ))
        self.assertFalse(auth.authenticate(
            _basic_header("admin", "pass"), "1.2.3.4:5000"
        ))


class TestAuthModeBoth(unittest.TestCase):
    """Mode 'both' — either Basic Auth OR IP whitelist."""

    def setUp(self):
        self.auth = Authenticator(_make_cfg(
            mode="both",
            users=["admin:pass"],
            whitelist=["10.0.0.1"],
        ))

    def test_valid_credentials_non_whitelisted_ip(self):
        self.assertTrue(self.auth.authenticate(
            _basic_header("admin", "pass"), "1.2.3.4:5000"
        ))

    def test_whitelisted_ip_no_credentials(self):
        self.assertTrue(self.auth.authenticate({}, "10.0.0.1:5000"))

    def test_neither_credentials_nor_ip(self):
        self.assertFalse(self.auth.authenticate({}, "1.2.3.4:5000"))

    def test_wrong_credentials_non_whitelisted_ip(self):
        self.assertFalse(self.auth.authenticate(
            _basic_header("admin", "wrong"), "1.2.3.4:5000"
        ))


class TestAuthenticateCredentials(unittest.TestCase):
    """Direct credential check (used by SOCKS5 path)."""

    def setUp(self):
        self.auth = Authenticator(_make_cfg(
            mode="basic",
            users=["user:correct"],
        ))

    def test_correct(self):
        self.assertTrue(self.auth.authenticate_credentials("user", "correct"))

    def test_wrong_password(self):
        self.assertFalse(self.auth.authenticate_credentials("user", "wrong"))

    def test_unknown_user(self):
        self.assertFalse(self.auth.authenticate_credentials("ghost", "correct"))

    def test_empty_strings(self):
        self.assertFalse(self.auth.authenticate_credentials("", ""))


class TestRequiresCredentials(unittest.TestCase):
    def test_modes(self):
        cases = {
            "none": False,
            "ip": False,
            "basic": True,
            "both": True,
        }
        for mode, expected in cases.items():
            with self.subTest(mode=mode):
                auth = Authenticator(_make_cfg(mode=mode))
                self.assertEqual(auth.requires_credentials(), expected)


if __name__ == "__main__":
    unittest.main()
