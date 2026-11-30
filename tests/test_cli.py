#!/usr/bin/env python3
"""End-to-end CLI tests against a local mock server (no network access needed)."""
import io
import json
import os
import sys
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _bootstrap  # noqa: F401

import cookie_auditor as ca
from cookie_auditor import cli


class CLIHandler(BaseHTTPRequestHandler):
    def _reply(self, status, body, cookies):
        payload = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(payload)))
        for c in cookies:
            self.send_header("Set-Cookie", c)
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        if self.path == "/good":
            self._reply(200, "ok", ["s=cli-secret-good; Path=/; Secure; HttpOnly; SameSite=Strict"])
        elif self.path == "/weak":
            self._reply(200, "weak", ["w=cli-secret-weak"])
        else:
            self._reply(404, "nope", [])

    def log_message(self, *args):
        pass


class TestCliEndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), CLIHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.good = "http://127.0.0.1:{}/good".format(cls.port)
        cls.weak = "http://127.0.0.1:{}/weak".format(cls.port)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def run_cli(self, argv):
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = cli.main(argv)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_text_report_exit_0(self):
        code, out, err = self.run_cli(["--no-color", self.good])
        self.assertEqual(code, 0)
        self.assertIn("Audit report", out)
        self.assertIn(ca.BANNER, out)
        self.assertNotIn("cli-secret-good", out)
        self.assertNotIn("cli-secret-good", err)

    def test_json_mode_pure_stdout_banner_on_stderr(self):
        code, out, err = self.run_cli(["--json", self.good])
        self.assertEqual(code, 0)
        payload = json.loads(out)  # must parse — banner must NOT be in stdout
        self.assertEqual(payload["http_status"], 200)
        self.assertIn(ca.BANNER, err)

    def test_fail_on_findings_exit_3_and_0(self):
        code_weak, _, _ = self.run_cli(["--quiet", "--fail-on-findings", self.weak])
        self.assertEqual(code_weak, 3)
        code_good, _, _ = self.run_cli(["--quiet", "--fail-on-findings", self.good])
        self.assertEqual(code_good, 0)

    def test_quiet_output_compact(self):
        code, out, _ = self.run_cli(["--quiet", self.weak])
        self.assertEqual(code, 0)
        self.assertIn("[ISSUES]", out)
        self.assertNotIn("Audit report", out)
        self.assertNotIn(ca.BANNER, out)

    def test_compare_flow(self):
        import tempfile
        code, out, _ = self.run_cli(["--json", self.good])
        payload = json.loads(out)
        payload["cookies"][0]["score"] = 40
        payload["summary"]["average_score"] = 40
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
            json.dump(payload, handle)
            baseline = handle.name
        try:
            code, out, err = self.run_cli(["--no-color", "--compare", baseline, self.good])
            self.assertEqual(code, 0)
            self.assertIn("Comparison vs baseline", out)
            self.assertIn("improved", out)
        finally:
            os.unlink(baseline)

    def test_compare_rejects_batch(self):
        with self.assertRaises(SystemExit) as ctx:
            self.run_cli(["--compare", "baseline.json", "--file", "urls.txt"])
        self.assertEqual(ctx.exception.code, 2)

    def test_invalid_url_exit_1(self):
        code, out, err = self.run_cli(["ht tp://broken url"])
        self.assertEqual(code, 1)
        self.assertIn("invalid URL", err)

    def test_example_config_is_valid_json(self):
        code, out, _ = self.run_cli(["--example-config"])
        self.assertEqual(code, 0)
        json.loads(out)

    def test_show_config_output(self):
        code, out, _ = self.run_cli(["--show-config", "--profile", "strict"])
        self.assertEqual(code, 0)
        view = json.loads(out)
        self.assertEqual(view["profile"], "strict")
        self.assertTrue(view["promote_context"])
        self.assertEqual(view["headers_set"], [])

    def test_output_html_file(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "report.html")
            code, _, _ = self.run_cli(["--quiet", "--output", path, self.good])
            self.assertEqual(code, 0)
            html = open(path, encoding="utf-8").read()
            self.assertIn("Cookie Security Auditor", html)
            self.assertNotIn("cli-secret-good", html)

    def test_output_json_comparison_embedded(self):
        import tempfile
        code, out, _ = self.run_cli(["--json", self.good])
        payload = json.loads(out)
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
            json.dump(payload, handle)
            baseline = handle.name
        with tempfile.TemporaryDirectory() as tmp:
            out_path = os.path.join(tmp, "report.json")
            code, _, _ = self.run_cli(["--quiet", "--compare", baseline, "--output", out_path, self.good])
            self.assertEqual(code, 0)
            report = json.load(open(out_path, encoding="utf-8"))
            self.assertIn("comparison", report)
        os.unlink(baseline)

    def test_conflicting_url_and_file_is_usage_error(self):
        with self.assertRaises(SystemExit) as ctx:
            self.run_cli([self.good, "--file", "urls.txt"])
        self.assertEqual(ctx.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
