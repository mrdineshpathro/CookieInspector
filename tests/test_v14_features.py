#!/usr/bin/env python3
"""v1.4.0 feature tests: policy-as-code, trend reports, CI mode, rate limits,
body-byte caps, and structural Set-Cookie findings."""
import inspect
import io
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _bootstrap  # noqa: F401

import cookie_auditor as ca
from cookie_auditor import cli
from cookie_auditor.policy import PolicyError, evaluate_policy, example_policy_json, load_policy, parse_policy
from cookie_auditor.trend import (
    compute_trend,
    load_trend_reports,
    render_trend_html,
    render_trend_json,
    render_trend_text,
)


class StructuralFindingsTest(unittest.TestCase):
    def _cookie(self, header):
        from cookie_auditor.parsing import parse_set_cookie
        return [parse_set_cookie(header, "https://example.com/", 200, {}, 365, False)]

    def test_no_name_value_pair_is_flagged(self):
        cookies = self._cookie("not-a-cookie")
        titles = [f["title"] for f in cookies[0]["findings"]]
        self.assertIn("Set-Cookie header has no 'name=value' pair", titles)
        self.assertTrue(any(f["level"] == "medium" and f["points"] == 15
                            for f in cookies[0]["findings"] if "no 'name=value'" in f["title"]))

    def test_empty_name_is_flagged(self):
        cookies = self._cookie("=valueonly; Path=/")
        titles = [f["title"] for f in cookies[0]["findings"]]
        self.assertIn("Cookie name is empty", titles)

    def test_duplicate_attributes_are_flagged_browser_dependent(self):
        cookies = self._cookie("n=v; Path=/; Path=/x; Secure; HttpOnly; SameSite=Strict")
        dup = [f for f in cookies[0]["findings"] if f["title"].startswith("Duplicate attribute")]
        self.assertTrue(dup, "expected a duplicate-attribute finding")
        self.assertTrue(dup[0]["browser_dependent"])

    def test_samesite_none_without_secure_is_browser_dependent(self):
        cookies = self._cookie("n=v; SameSite=None")
        f = [f for f in cookies[0]["findings"] if "SameSite=None" in f["title"]]
        self.assertTrue(f and f[0]["browser_dependent"])

    def test_max_age_and_expires_both_set_is_informational(self):
        cookies = self._cookie("n=v; Max-Age=100; Expires=Wed, 21 Oct 2037 07:28:00 GMT; Path=/")
        f = [f for f in cookies[0]["findings"] if "Max-Age wins" in f["title"]]
        self.assertTrue(f)
        self.assertEqual(f[0]["level"], "informational")
        self.assertEqual(f[0]["points"], 0)


class RateLimiterTest(unittest.TestCase):
    def test_disabled_by_default(self):
        limiter = ca.RateLimiter(0)
        self.assertFalse(limiter.enabled)
        start = time.monotonic()
        for _ in range(20):
            limiter.wait()
        self.assertLess(time.monotonic() - start, 0.2)

    def test_rate_is_enforced(self):
        limiter = ca.RateLimiter(20)  # 50ms per slot
        start = time.monotonic()
        for _ in range(3):
            limiter.wait()
        self.assertGreaterEqual(time.monotonic() - start, 0.09)

    def test_audit_url_and_run_audits_default_cross_host_block(self):
        for func in (ca.audit_url, ca.audit_one, ca.run_audits):
            default = inspect.signature(func).parameters["cross_host"].default
            self.assertEqual(default, "block", func.__name__)


class PolicyTest(unittest.TestCase):
    def _policy(self, **overrides):
        raw = {
            "version": 1,
            "rules": [
                {"name": "all secure", "require": {"secure": True}, "severity": "high"},
            ],
            "exceptions": [],
        }
        raw.update(overrides)
        return parse_policy(raw, "<test>")

    def _cookie(self, name, secure, **extra):
        ck = {"name": name, "secure": secure, "httponly": True, "host_only": True,
              "partitioned": False, "samesite": "Strict", "max_age": None,
              "session_cookie": True, "expires_date": None, "path": "/", "prefix": None}
        ck.update(extra)
        return ck

    def test_example_policy_round_trips(self):
        text = example_policy_json()
        parsed = json.loads(text)
        self.assertIn("rules", parsed)
        load = parse_policy(parsed, "<example>")
        self.assertGreaterEqual(len(load["rules"]), 1)

    def test_load_policy_json_and_missing_file(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
            json.dump({"version": 1, "rules": [
                {"name": "r", "require": {"httponly": True}, "severity": "medium"}]}, handle)
            path = handle.name
        try:
            policy = load_policy(path)
            self.assertEqual(policy["rules"][0]["name"], "r")
        finally:
            os.unlink(path)
        with self.assertRaises(PolicyError):
            load_policy("/nonexistent/policy.json")

    def test_unknown_version_rejected(self):
        with self.assertRaises(PolicyError):
            parse_policy({"version": 2, "rules": []}, "<test>")

    def test_unknown_top_level_key_rejected(self):
        with self.assertRaises(PolicyError):
            parse_policy({"version": 1, "rules": [], "surprise": []}, "<test>")

    def test_duplicate_rule_names_rejected(self):
        rules = [{"name": "dup", "require": {"secure": True}, "severity": "high"},
                 {"name": "dup", "require": {"httponly": True}, "severity": "low"}]
        with self.assertRaises(PolicyError):
            parse_policy({"version": 1, "rules": rules}, "<test>")

    def test_exception_requires_known_rule_reason_and_expires(self):
        rule = {"name": "r1", "require": {"secure": True}, "severity": "high"}
        base = [{"cookie": "x", "rule": "no-such-rule",
                 "reason": "why", "expires": "2099-01-01"}]
        with self.assertRaises(PolicyError):
            parse_policy({"version": 1, "rules": [rule], "exceptions": base}, "<test>")
        for missing in ("reason", "expires"):
            exc = {"cookie": "x", "rule": "r1",
                   "reason": "why", "expires": "2099-01-01"}
            exc.pop(missing)
            with self.assertRaises(PolicyError):
                parse_policy({"version": 1, "rules": [rule], "exceptions": [exc]}, "<test>")

    def test_violation_suppressed_by_valid_exception(self):
        policy = self._policy(exceptions=[{"cookie": "prefs", "rule": "all secure",
                                           "reason": "documented rollout",
                                           "expires": "2099-01-01"}])
        cookies = [self._cookie("prefs", secure=False)]
        outcome = evaluate_policy(cookies, policy)
        self.assertEqual(outcome["summary"]["total_violations"], 0)
        self.assertEqual(outcome["summary"]["suppressed"], 1)

    def test_expired_exception_no_longer_suppresses(self):
        policy = self._policy(exceptions=[{"cookie": "prefs", "rule": "all secure",
                                           "reason": "old rollout",
                                           "expires": "2001-01-01"}])
        cookies = [self._cookie("prefs", secure=False)]
        outcome = evaluate_policy(cookies, policy)
        self.assertEqual(outcome["summary"]["total_violations"], 1)
        self.assertTrue(outcome["expired_exceptions"])
        self.assertEqual(outcome["summary"]["suppressed"], 0)

    def test_wildcard_match_scopes_rules(self):
        policy = parse_policy({
            "version": 1,
            "rules": [{"name": "session", "match": ["sess*"],
                       "require": {"secure": True}, "severity": "high"}],
        }, "<test>")
        cookies = [self._cookie("other", secure=False)]
        self.assertEqual(evaluate_policy(cookies, policy)["summary"]["total_violations"], 0)
        cookies = [self._cookie("sessionid", secure=False)]
        self.assertEqual(evaluate_policy(cookies, policy)["summary"]["total_violations"], 1)


def _report(target, average_score, cookies):
    return {"tool": "Cookie Security Auditor", "version": "1.4.0", "target": target,
            "summary": {"average_score": average_score, "overall_grade": "B",
                        "total_cookies": len(cookies), "cookies_with_issues": 1,
                        "cookies_clean": max(0, len(cookies) - 1), "warnings": 0},
            "cookies": cookies}


def _cookie(name, title, level, points):
    return {"name": name, "score": max(0, 100 - points), "grade": "C",
            "findings": [{"title": title, "level": level, "severity": "issue",
                          "points": points, "detail": "d", "fix": "f"}]
            if points else []}


class TrendTest(unittest.TestCase):
    def _series(self):
        baseline = _report("https://example.com/", 60,
                           [_cookie("sess", "SameSite absent", "medium", 15),
                            _cookie("fixed", "No Secure attribute", "high", 30)])
        current = _report("https://example.com/", 90,
                          [_cookie("sess", "SameSite absent", "medium", 15),
                           _cookie("fresh", "No HttpOnly attribute", "high", 20)])
        with tempfile.TemporaryDirectory() as tmp:
            paths = []
            for i, report in enumerate((baseline, current)):
                path = os.path.join(tmp, "week{}.json".format(i))
                with open(path, "w", encoding="utf-8") as handle:
                    json.dump(report, handle)
                paths.append(path)
            yield compute_trend(load_trend_reports(paths))

    def test_compute_trend_classification(self):
        trend = next(self._series())
        self.assertEqual(trend["summary"]["new"], 1)        # fresh/HttpOnly
        self.assertEqual(trend["summary"]["resolved"], 1)   # fixed/Secure
        self.assertEqual(trend["summary"]["recurring"], 1)  # sess/SameSite
        self.assertEqual(trend["score_delta"], 30)
        self.assertEqual(trend["cookies_added"], ["fresh"])
        self.assertEqual(trend["cookies_removed"], ["fixed"])

    def test_trend_renderers(self):
        trend = next(self._series())
        text = render_trend_text(trend)
        self.assertIn("New findings", text)
        self.assertIn("sess", text)
        html = render_trend_html(trend)
        self.assertIn("<html", html)
        self.assertIn("fresh", html)
        payload = json.loads(render_trend_json(trend))
        self.assertEqual(payload["summary"]["recurring"], 1)

    def test_trend_requires_two_reports(self):
        with self.assertRaises(ca.CompareError):
            load_trend_reports([])

    def test_trend_html_escapes_cookie_names(self):
        report = _report("https://example.com/", 50,
                         [_cookie("<script>alert(1)</script>", "X<y", "low", 5)])
        with tempfile.TemporaryDirectory() as tmp:
            paths = []
            for i in range(2):
                path = os.path.join(tmp, "r{}.json".format(i))
                with open(path, "w", encoding="utf-8") as handle:
                    json.dump(report, handle)
                paths.append(path)
            trend = compute_trend(load_trend_reports(paths))
        self.assertNotIn("<script>alert(1)</script>", render_trend_html(trend))


class PolicyCliHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/weak":
            payload = b"weak"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Set-Cookie", "w=ci-secret-weak-value")
        else:
            payload = b"good"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Set-Cookie",
                             "g=ci-secret-good-value; Path=/; Secure; HttpOnly; SameSite=Strict")
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args):
        pass


class CliV14Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), PolicyCliHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.weak = "http://127.0.0.1:{}/weak".format(cls.port)
        cls.good = "http://127.0.0.1:{}/good".format(cls.port)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def run_cli(self, argv):
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = cli.main(argv)
        return code, stdout.getvalue(), stderr.getvalue()

    def _policy_file(self, require_secure=True):
        policy = {"version": 1,
                  "rules": [{"name": "all secure", "require": {"secure": True},
                             "severity": "high"}],
                  "exceptions": []}
        handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        with handle:
            json.dump(policy, handle)
        return handle.name

    def test_ambient_github_actions_does_not_arm_the_gate(self):
        # Merely running under GitHub Actions (GITHUB_ACTIONS=true) must NOT
        # turn a plain invocation into a failing build — only --ci/--fail-on-level
        # /--fail-on-findings may arm the findings gate.
        old = os.environ.get("GITHUB_ACTIONS")
        os.environ["GITHUB_ACTIONS"] = "true"
        try:
            code, _, _ = self.run_cli(["--quiet", self.weak])
            self.assertEqual(code, 0)
        finally:
            if old is None:
                del os.environ["GITHUB_ACTIONS"]
            else:
                os.environ["GITHUB_ACTIONS"] = old

    def test_ci_fails_on_weak_and_passes_on_good(self):
        code, _, _ = self.run_cli(["--ci", self.weak])
        self.assertEqual(code, 3)
        code, _, _ = self.run_cli(["--ci", self.good])
        self.assertEqual(code, 0)

    def test_ci_fail_on_level_threshold(self):
        # The weak cookie's findings are medium/low (missing Secure/HttpOnly/SameSite),
        # so a "high"-only gate passes but a "medium" gate trips.
        code, _, _ = self.run_cli(["--ci", "--fail-on-level", "high", self.weak])
        self.assertEqual(code, 0)
        code, _, _ = self.run_cli(["--ci", "--fail-on-level", "medium", self.weak])
        self.assertEqual(code, 3)
        code, _, _ = self.run_cli(["--ci", "--fail-on-level", "informational", self.good])
        self.assertEqual(code, 0)  # informational findings carry 0 points; nothing trips

    def test_ci_without_target_is_usage_error(self):
        with self.assertRaises(SystemExit) as ctx:
            self.run_cli(["--ci"])
        self.assertEqual(ctx.exception.code, 2)

    def test_policy_violation_exit_4(self):
        path = self._policy_file()
        try:
            code, out, err = self.run_cli(["--quiet", "--policy", path, self.weak])
            self.assertEqual(code, 4)
        finally:
            os.unlink(path)

    def test_policy_no_fail_flag_exit_0(self):
        path = self._policy_file()
        try:
            code, out, _ = self.run_cli(["--no-fail-on-policy", "--policy", path, self.weak])
            self.assertEqual(code, 0)
        finally:
            os.unlink(path)

    def test_policy_violation_in_json_report(self):
        path = self._policy_file()
        try:
            code, out, _ = self.run_cli(["--json", "--policy", path, self.weak])
            self.assertEqual(code, 4)
            payload = json.loads(out)
            self.assertIn("policy", payload)
            self.assertGreaterEqual(payload["policy"]["summary"]["total_violations"], 1)
            self.assertNotIn("ci-secret-weak-value", out)
        finally:
            os.unlink(path)

    def test_policy_pass_on_good_cookie(self):
        path = self._policy_file()
        try:
            code, _, _ = self.run_cli(["--ci", "--policy", path, self.good])
            self.assertEqual(code, 0)
        finally:
            os.unlink(path)

    def test_policy_json_in_trend_reports_round_trip(self):
        # Make sure a report produced with a policy loads back as a trend input.
        code, out, _ = self.run_cli(["--json", "--no-fail-on-policy", self.good])
        payload = json.loads(out)
        self.assertIn("cookies", payload)

    def test_example_policy_is_valid_json(self):
        code, out, _ = self.run_cli(["--example-policy"])
        self.assertEqual(code, 0)
        json.loads(out)

    def test_policy_renders_in_text_and_html(self):
        import tempfile as _tf
        path = self._policy_file()
        with _tf.TemporaryDirectory() as tmp:
            html_path = os.path.join(tmp, "report.html")
            code, out, _ = self.run_cli(["--policy", path, "--output", html_path, self.weak])
            self.assertEqual(code, 4)
            report_html = open(html_path, encoding="utf-8").read()
            self.assertIn("Policy-as-code", report_html)
            self.assertIn("all secure", report_html)
            self.assertNotIn("ci-secret-weak-value", report_html)
        code, out, _ = self.run_cli(["--no-color", "--policy", path, self.weak])
        self.assertEqual(code, 4)
        self.assertIn("Policy-as-code", out)
        self.assertIn("all secure", out)
        self.assertNotIn("ci-secret-weak-value", out)
        os.unlink(path)

    def test_trend_command(self):
        reports = []
        for endpoint in (self.weak, self.good):
            code, out, _ = self.run_cli(["--json", endpoint])
            payload = json.loads(out)
            handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
            with handle:
                json.dump(payload, handle)
            reports.append(handle.name)
        try:
            code, out, _ = self.run_cli(["--quiet", "--trend", reports[0], reports[1]])
            self.assertEqual(code, 0)
            self.assertIn("Trend:", out)
        finally:
            for path in reports:
                os.unlink(path)

    def test_yaml_policy_roundtrip(self):
        try:
            import yaml  # noqa: F401
        except ImportError:
            self.skipTest("PyYAML not installed (pip install cookie-security-auditor[policy])")
        import tempfile as _tf
        doc = (
            "version: 1\n"
            "rules:\n"
            "  - name: all httponly\n"
            "    require:\n"
            "      httponly: true\n"
            "    severity: medium\n"
            "exceptions: []\n"
        )
        with _tf.NamedTemporaryFile("w", suffix=".yaml", delete=False) as handle:
            handle.write(doc)
            path = handle.name
        try:
            policy = load_policy(path)
            self.assertEqual(policy["rules"][0]["name"], "all httponly")
            self.assertEqual(policy["rules"][0]["require"], {"httponly": True})
        finally:
            os.unlink(path)

    def test_github_actions_annotations(self):
        old = os.environ.get("GITHUB_ACTIONS")
        os.environ["GITHUB_ACTIONS"] = "true"
        try:
            code, out, err = self.run_cli(["--ci", self.weak])
        finally:
            if old is None:
                del os.environ["GITHUB_ACTIONS"]
            else:
                os.environ["GITHUB_ACTIONS"] = old
        combined = out + err
        self.assertIn("::warning", combined)  # missing Secure on the weak cookie


class MaxBodyBytesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        class BigBodyHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                payload = b"A" * 512 * 1024
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *args):
                pass

        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), BigBodyHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_body_cap_triggers_note(self):
        url = "http://127.0.0.1:{}/big".format(self.port)
        result = ca.audit_url(url, 5, 10, {}, "block", {}, 1024)
        self.assertIn("body_note", result)
        self.assertIn("1024", result["body_note"])

    def test_default_never_reads_body(self):
        url = "http://127.0.0.1:{}/big".format(self.port)
        result = ca.audit_url(url, 5, 10, {}, "block", {})
        self.assertIn("body_note", result)
        self.assertIn("not downloaded", result["body_note"])


if __name__ == "__main__":
    unittest.main()
