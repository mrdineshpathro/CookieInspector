#!/usr/bin/env python3
"""Profiles, config file validation, baseline comparison, browser-cookie logic."""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _bootstrap  # noqa: F401

from cookie_auditor.browser import compare_browser_cookies, safe_browser_cookie
from cookie_auditor.compare import CompareError, compare_reports, comparison_verdict, load_report
from cookie_auditor.profiles import ConfigError, example_config, load_config, resolve_options


def _write_json(tmpdir, name, payload):
    path = os.path.join(tmpdir, name)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle)
    return path


class TestProfilesAndConfig(unittest.TestCase):
    def test_example_config_loads(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _write_json(tmp, "example.json", json.loads(example_config()))
            cfg = load_config(path)
            self.assertEqual(cfg["profile"], "standard")
            self.assertIn("checks", cfg)

    def test_strict_profile_promotes_context_and_short_lifetime(self):
        runtime, audit_opts = resolve_options("strict", None)
        self.assertTrue(audit_opts["promote_context"])
        self.assertEqual(audit_opts["long_lifetime_days"], 30)
        runtime2, audit_opts2 = resolve_options("basic", None)
        self.assertFalse(audit_opts2["promote_context"])
        self.assertFalse(audit_opts2["security_headers"])
        self.assertEqual(audit_opts2["checks"]["secure"], True)
        self.assertEqual(audit_opts2["checks"]["domain_scope"], False)

    def test_config_overrides_profile(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _write_json(tmp, "cfg.json", {"profile": "basic", "long_lifetime_days": 10,
                                                  "checks": {"samesite": True}})
            runtime, audit_opts = resolve_options(None, path)
            self.assertEqual(runtime["profile"], "basic")
            self.assertEqual(audit_opts["long_lifetime_days"], 10)
            self.assertTrue(audit_opts["checks"]["samesite"])
            self.assertFalse(audit_opts["checks"]["domain_scope"])

    def test_cli_profile_beats_config_profile(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _write_json(tmp, "cfg.json", {"profile": "basic"})
            runtime, _ = resolve_options("strict", path)
            self.assertEqual(runtime["profile"], "strict")

    def test_invalid_config_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = [
                ("notjson.json", "{nope"),
                ("list.json", "[1, 2]"),
                ("unknownkey.json", json.dumps({"bogus": 1})),
                ("badprofile.json", json.dumps({"profile": "extreme"})),
                ("badtimeout.json", json.dumps({"timeout": -1})),
                ("badlevels.json", json.dumps({"fail_levels": ["extreme"]})),
                ("badcheck.json", json.dumps({"checks": {"telepathy": True}})),
                ("badcheckbool.json", json.dumps({"checks": {"secure": "yes"}})),
            ]
            for name, content in bad:
                path = os.path.join(tmp, name)
                with open(path, "w", encoding="utf-8") as handle:
                    handle.write(content)
                with self.assertRaises(ConfigError, msg=name):
                    load_config(path)

    def test_missing_config_rejected(self):
        with self.assertRaises(ConfigError):
            load_config("/nonexistent/auditor.json")


def _report(target, cookies):
    return {
        "tool": "Cookie Security Auditor",
        "version": "1.3.0",
        "target": target,
        "cookies": cookies,
        "summary": {"average_score": round(sum(c["score"] for c in cookies) / max(1, len(cookies))) if cookies else None},
    }


def _cookie(name, score, findings=()):
    return {"name": name, "score": score, "grade": "A" if score >= 90 else "C",
            "findings": list(findings)}


class TestCompare(unittest.TestCase):
    def test_load_report_rejects_garbage(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _write_json(tmp, "not-a-report.json", {"hello": "world"})
            with self.assertRaises(CompareError):
                load_report(path)
            with self.assertRaises(CompareError):
                load_report("/nonexistent/baseline.json")

    def test_identical_reports(self):
        report = _report("https://x/", [_cookie("s", 100, [{"title": "Session cookie (no Expires/Max-Age)", "points": 0, "level": "informational"}])])
        comparison = compare_reports(report, report)
        self.assertTrue(comparison["identical"])
        self.assertEqual(comparison["score_delta"], 0)
        self.assertEqual(comparison_verdict(comparison), "no change")

    def test_improved_and_fixed(self):
        baseline = _report("https://x/", [_cookie("s", 60, [{"title": "Secure attribute missing", "points": 20, "level": "medium"}])])
        current = _report("https://x/", [_cookie("s", 100)])
        comparison = compare_reports(baseline, current)
        self.assertEqual(comparison["improved"], ["s"])
        self.assertEqual(comparison["regressed"], [])
        self.assertEqual(comparison["fixed_findings"][0]["title"], "Secure attribute missing")
        self.assertEqual(comparison["fixed_findings"][0]["points"], 20)
        self.assertEqual(comparison["score_delta"], 40)
        self.assertIn("improved", comparison_verdict(comparison))

    def test_regressed_and_new_finding(self):
        baseline = _report("https://x/", [_cookie("s", 100)])
        current = _report("https://x/", [_cookie("s", 80, [{"title": "SameSite=None without Secure", "points": 20, "level": "high"}])])
        comparison = compare_reports(baseline, current)
        self.assertEqual(comparison["regressed"], ["s"])
        self.assertEqual(comparison["new_findings"][0]["title"], "SameSite=None without Secure")
        self.assertEqual(comparison["scored_new_findings"], 1)

    def test_added_and_removed_cookies(self):
        baseline = _report("https://x/", [_cookie("old", 100)])
        current = _report("https://x/", [_cookie("new", 100)])
        comparison = compare_reports(baseline, current)
        self.assertEqual(comparison["added_cookies"], ["new"])
        self.assertEqual(comparison["removed_cookies"], ["old"])
        self.assertFalse(comparison["identical"])

    def test_batch_baseline_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _write_json(tmp, "batch.json", {"tool": "Cookie Security Auditor",
                                                    "batch": True, "results": []})
            with self.assertRaises(CompareError):
                load_report(path)


class TestBrowserCompareLogic(unittest.TestCase):
    def test_safe_browser_cookie_drops_value(self):
        raw = {"name": "sess", "value": "topsecret", "path": "/", "domain": "x",
               "httpOnly": True, "secure": True, "sameSite": "Lax", "expires": -1}
        item = safe_browser_cookie(raw)
        self.assertNotIn("value", item)
        self.assertNotIn("topsecret", str(item))
        self.assertTrue(item["http_only"])
        self.assertFalse(item["persistent"])

    def test_safe_browser_cookie_requires_name(self):
        self.assertIsNone(safe_browser_cookie({"value": "x"}))

    def test_comparison_classification(self):
        server = [{"name": "a"}, {"name": "b"}, {"name": "c"}]
        browser = [{"name": "a"}, {"name": "b"}, {"name": "js_only"}]
        js_visible = ["a", "js_only"]
        cmp_ = compare_browser_cookies(server, browser, js_visible)
        self.assertEqual(cmp_["set_but_missing_in_browser"], ["c"])
        self.assertEqual(cmp_["browser_only_not_in_headers"], ["js_only"])
        self.assertEqual(cmp_["js_readable"], ["a", "js_only"])
        self.assertEqual(cmp_["js_hidden_httponly"], ["b"])
        self.assertTrue(any("HttpOnly" in n for n in cmp_["notes"]))

    def test_comparison_empty(self):
        cmp_ = compare_browser_cookies([], [], [])
        self.assertEqual(cmp_["browser_observed"], [])
        self.assertTrue(cmp_["notes"])


if __name__ == "__main__":
    unittest.main()
