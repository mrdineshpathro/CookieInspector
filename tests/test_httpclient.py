#!/usr/bin/env python3
"""HTTP layer: normalization, headers, redirect policy, live mock-server audits."""
import os
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _bootstrap  # noqa: F401

import cookie_auditor as ca


class TestNormalizeTarget(unittest.TestCase):
    def test_https_url_passes(self):
        url, err = ca.normalize_target("https://example.com/path?q=1")
        self.assertIsNone(err)
        self.assertEqual(url, "https://example.com/path?q=1")

    def test_bare_host_assumes_https(self):
        url, err = ca.normalize_target("example.com")
        self.assertIsNone(err)
        self.assertEqual(url, "https://example.com")

    def test_rejects_garbage(self):
        for bad in ["", "   ", "javascript:alert(1)", "ftp://example.com/",
                    "https://", "ht tp://example.com/", "https://exa mple.com/"]:
            url, err = ca.normalize_target(bad)
            self.assertTrue(err or url is None, msg=repr(bad))


class TestHeaderParsing(unittest.TestCase):
    def test_valid_header(self):
        headers, err = ca.parse_header_args(["Authorization: Bearer abc", "X-Test: one"])
        self.assertIsNone(err)
        self.assertEqual(headers["Authorization"], "Bearer abc")
        self.assertEqual(headers["X-Test"], "one")

    def test_rejects_bad_headers(self):
        for bad in ["NoColon", ": value-only", "Name with space: x", "Empty:"]:
            headers, err = ca.parse_header_args([bad])
            self.assertIsNotNone(err, msg=bad)

    def test_build_headers_case_insensitive_override(self):
        merged = ca.build_headers({"user-agent": "CustomUA/1.0"})
        uas = [v for k, v in merged.items() if k.lower() == "user-agent"]
        self.assertEqual(uas, ["CustomUA/1.0"])


class TestCrossHostDetection(unittest.TestCase):
    def test_host_change_detected(self):
        self.assertEqual(ca.cross_host_reason("https://a.com/", "https://b.com/"), "cross-host")

    def test_scheme_change_detected(self):
        self.assertEqual(ca.cross_host_reason("https://a.com/", "http://a.com/"), "scheme-change")

    def test_port_change_detected(self):
        self.assertEqual(ca.cross_host_reason("https://a.com:1/", "https://a.com:2/"), "port-change")

    def test_same_host_ok(self):
        self.assertIsNone(ca.cross_host_reason("https://a.com/x", "https://a.com/y"))


class DemoHandler(BaseHTTPRequestHandler):
    def _reply(self, status, body, cookies, location=None):
        payload = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(payload)))
        if location:
            self.send_header("Location", location)
        for c in cookies:
            self.send_header("Set-Cookie", c)
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        if self.path == "/ok":
            self._reply(200, "ok", [
                "session=demo-secret-value; Path=/; Secure; HttpOnly; SameSite=Strict",
                "prefs=dark; Path=/; Secure; HttpOnly; SameSite=Lax",
            ])
        elif self.path == "/empty":
            self._reply(200, "empty", [])
        elif self.path == "/redirect":
            self._reply(302, "redirect", ["hop=demo-secret-hop; Path=/; HttpOnly; SameSite=Lax"],
                        location="/landed")
        elif self.path == "/landed":
            self._reply(200, "landed", ["landed=demo-secret-landed; Path=/; Secure; HttpOnly; SameSite=Lax"])
        elif self.path == "/error":
            self._reply(500, "oops", ["err=demo-secret-err; Path=/; Secure; HttpOnly; SameSite=Lax"])
        else:
            self._reply(404, "nope", [])

    def log_message(self, *args):
        pass


class TestLiveMockServerAudit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), DemoHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def url(self, path):
        return "http://127.0.0.1:{}{}".format(self.port, path)

    def test_audit_ok(self):
        result = ca.audit_url(self.url("/ok"), timeout=5.0)
        self.assertEqual(result["http_status"], 200)
        self.assertEqual(result["summary"]["total_cookies"], 2)
        self.assertEqual(result["summary"]["average_score"], 100)
        blob = repr(result)
        self.assertNotIn("demo-secret-value", blob)
        self.assertNotIn("demo-secret-hop", blob)

    def test_audit_empty(self):
        result = ca.audit_url(self.url("/empty"), timeout=5.0)
        self.assertEqual(result["cookies"], [])
        self.assertIsNone(result["summary"]["average_score"])

    def test_redirect_chain_audited(self):
        result = ca.audit_url(self.url("/redirect"), timeout=5.0)
        self.assertEqual(len(result["redirects"]), 1)
        names = [ck["name"] for ck in result["cookies"]]
        self.assertEqual(names, ["hop", "landed"])
        hop = next(ck for ck in result["cookies"] if ck["name"] == "hop")
        self.assertEqual(hop["source_status"], 302)

    def test_error_response_headers_still_audited(self):
        result = ca.audit_url(self.url("/error"), timeout=5.0)
        self.assertEqual(result["http_status"], 500)
        self.assertEqual([ck["name"] for ck in result["cookies"]], ["err"])

    def test_connection_refused_is_error_not_exception(self):
        result = ca.audit_url("http://127.0.0.1:1/unreachable", timeout=2.0)
        self.assertIn("error", result)

    def test_batch_audit_and_aggregate(self):
        results = ca.run_audits([self.url("/ok"), self.url("/empty"), self.url("/missing-xyz")],
                                timeout=5.0, max_redirects=5, threads=3)
        self.assertEqual(len(results), 3)
        agg = ca.aggregate_summary(results)
        self.assertEqual(agg["urls_audited"], 3)
        self.assertEqual(agg["total_cookies"], 2)


if __name__ == "__main__":
    unittest.main()
