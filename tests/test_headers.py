"""
Unit tests for proxy header sanitisation (elite anonymity).

Tests cover:
  - All identifying headers are stripped from outbound requests
  - Hop-by-hop headers are stripped
  - Connection-listed tokens are removed
  - Normal application headers are preserved

Run:  pytest tests/test_headers.py -v
"""

from __future__ import annotations

import unittest

from src.proxy.handler import (
    IDENTIFYING_HEADERS,
    HOP_BY_HOP_HEADERS,
    _strip_identifying_headers,
    _strip_hop_by_hop,
    _strip_connection_tokens,
)


class TestStripIdentifyingHeaders(unittest.TestCase):
    """Elite anonymity — no identifying headers reach the upstream."""

    def test_all_identifying_headers_removed(self):
        """Every header in IDENTIFYING_HEADERS must be stripped."""
        headers = {h: "injected-value" for h in IDENTIFYING_HEADERS}
        headers["accept"] = "application/json"  # innocent header

        result = _strip_identifying_headers(headers)

        for h in IDENTIFYING_HEADERS:
            self.assertNotIn(
                h, result,
                msg=f"Identifying header '{h}' was not stripped",
            )

    def test_innocent_headers_preserved(self):
        innocent = {
            "accept": "text/html",
            "accept-language": "en-US",
            "user-agent": "TestClient/1.0",
            "content-type": "application/json",
            "authorization": "Bearer token",
            "cookie": "session=abc",
        }
        result = _strip_identifying_headers(innocent)
        self.assertEqual(result, innocent)

    def test_x_forwarded_for_stripped(self):
        headers = {"x-forwarded-for": "1.2.3.4, 5.6.7.8", "accept": "*/*"}
        result = _strip_identifying_headers(headers)
        self.assertNotIn("x-forwarded-for", result)
        self.assertIn("accept", result)

    def test_via_stripped(self):
        headers = {"via": "1.1 proxy.example.com", "host": "example.com"}
        result = _strip_identifying_headers(headers)
        self.assertNotIn("via", result)
        self.assertIn("host", result)

    def test_forwarded_stripped(self):
        headers = {"forwarded": "for=1.2.3.4;proto=https"}
        result = _strip_identifying_headers(headers)
        self.assertNotIn("forwarded", result)

    def test_empty_headers_dict(self):
        self.assertEqual(_strip_identifying_headers({}), {})

    def test_returns_new_dict(self):
        """Must not mutate the original dict."""
        original = {"x-forwarded-for": "1.2.3.4"}
        result = _strip_identifying_headers(original)
        self.assertIn("x-forwarded-for", original)
        self.assertNotIn("x-forwarded-for", result)

    def test_no_new_identifying_headers_added(self):
        """Proxy must not inject its own identifying headers."""
        headers = {"accept": "application/json"}
        result = _strip_identifying_headers(headers)
        for h in IDENTIFYING_HEADERS:
            self.assertNotIn(h, result)


class TestStripHopByHopHeaders(unittest.TestCase):
    """Hop-by-hop headers per RFC 7230 §6.1 must not be forwarded."""

    def test_all_hop_by_hop_removed(self):
        headers = {h: "value" for h in HOP_BY_HOP_HEADERS}
        headers["content-type"] = "text/plain"
        result = _strip_hop_by_hop(headers)
        for h in HOP_BY_HOP_HEADERS:
            self.assertNotIn(h, result, msg=f"Hop-by-hop header '{h}' not stripped")

    def test_normal_headers_preserved(self):
        headers = {
            "content-type": "application/json",
            "content-length": "42",
            "accept": "text/html",
        }
        result = _strip_hop_by_hop(headers)
        self.assertEqual(result, headers)

    def test_transfer_encoding_stripped(self):
        headers = {"transfer-encoding": "chunked", "content-type": "text/plain"}
        result = _strip_hop_by_hop(headers)
        self.assertNotIn("transfer-encoding", result)

    def test_upgrade_stripped(self):
        headers = {"upgrade": "websocket"}
        result = _strip_hop_by_hop(headers)
        self.assertNotIn("upgrade", result)


class TestStripConnectionTokens(unittest.TestCase):
    """Headers named in the Connection value must also be stripped."""

    def test_connection_listed_header_removed(self):
        headers = {
            "connection": "keep-alive, x-custom-header",
            "keep-alive": "timeout=5",
            "x-custom-header": "secret",
            "accept": "text/html",
        }
        _strip_connection_tokens(headers)
        self.assertNotIn("connection", headers)
        self.assertNotIn("keep-alive", headers)
        self.assertNotIn("x-custom-header", headers)
        self.assertIn("accept", headers)

    def test_no_connection_header_is_noop(self):
        headers = {"accept": "text/html", "content-type": "application/json"}
        _strip_connection_tokens(headers)
        self.assertEqual(headers, {"accept": "text/html", "content-type": "application/json"})

    def test_empty_connection_value(self):
        headers = {"connection": "", "accept": "text/html"}
        _strip_connection_tokens(headers)
        self.assertNotIn("connection", headers)
        self.assertIn("accept", headers)

    def test_case_insensitive_token_removal(self):
        headers = {
            "connection": "X-Custom",
            "x-custom": "value",
            "accept": "*/*",
        }
        _strip_connection_tokens(headers)
        self.assertNotIn("x-custom", headers)
        self.assertIn("accept", headers)


class TestNoProxyHeadersInjected(unittest.TestCase):
    """Proxy must not add identifying headers itself after stripping."""

    def test_combined_pipeline_leaves_no_identifying_headers(self):
        """
        Simulate the full outbound header pipeline:
        strip identifying → strip hop-by-hop → strip connection tokens.
        Result must contain no identifying header.
        """
        # Start with a realistic client request header set
        headers = {
            "host": "example.com",
            "accept": "*/*",
            "user-agent": "Mozilla/5.0",
            "x-forwarded-for": "10.0.0.1",
            "via": "1.1 internal-proxy",
            "forwarded": "for=10.0.0.1",
            "connection": "keep-alive",
            "keep-alive": "timeout=5",
            "proxy-authorization": "Basic dXNlcjpwYXNz",
            "transfer-encoding": "chunked",
        }

        result = _strip_identifying_headers(headers)
        result = _strip_hop_by_hop(result)
        _strip_connection_tokens(result)

        for h in IDENTIFYING_HEADERS:
            self.assertNotIn(h, result, msg=f"Header '{h}' survived the pipeline")

        # Check innocent headers survived
        self.assertIn("host", result)
        self.assertIn("accept", result)
        self.assertIn("user-agent", result)


if __name__ == "__main__":
    unittest.main()
