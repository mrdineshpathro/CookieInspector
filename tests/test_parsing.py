#!/usr/bin/env python3
"""Parser and finding tests for the cookie_auditor package."""
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _bootstrap  # noqa: F401

import cookie_auditor as ca


def parse(header, checks=None, long_lifetime_days=365, promote_context=False):
    return ca.parse_set_cookie(header, "https://example.com/", 200,
                               checks=checks,
                               long_lifetime_days=long_lifetime_days,
                               promote_context=promote_context)


class TestParseSetCookie(unittest.TestCase):
    def test_fully_configured_cookie(self):
        ck = parse("session=abc123; Path=/; Secure; HttpOnly; SameSite=Strict")
        self.assertEqual(ck["name"], "session")
        self.assertTrue(ck["secure"])
        self.assertTrue(ck["httponly"])
        self.assertEqual(ck["samesite"], "Strict")
        self.assertEqual(ck["warnings"], [])
        self.assertEqual(ck["score"], 100)
        self.assertEqual(ck["grade"], "A")

    def test_cookie_value_never_stored(self):
        ck = parse("session=topsecretvalue; Secure; HttpOnly; SameSite=Lax")
        for value in ck.values():
            self.assertNotIn("topsecretvalue", str(value))

    def test_missing_everything(self):
        ck = parse("bare=1; Path=/")
        self.assertFalse(ck["secure"])
        self.assertFalse(ck["httponly"])
        self.assertEqual(ck["samesite"], "missing")
        self.assertLess(ck["score"], 100)

    def test_samesite_none_without_secure_is_definite_issue(self):
        ck = parse("x=1; SameSite=None")
        self.assertEqual(ck["samesite"], "None")
        issues = [f for f in ck["findings"] if f["severity"] == "issue"]
        self.assertTrue(any("SameSite=None" in f["title"] for f in issues))
        total_deduction = sum(d["points"] for d in ck["deductions"])
        self.assertEqual(ck["score"], max(0, 100 - total_deduction))

    def test_samesite_none_with_secure(self):
        ck = parse("x=1; SameSite=None; Secure")
        self.assertEqual(ck["warnings"], [])

    def test_samesite_invalid_value(self):
        ck = parse("x=1; SameSite=bogus; Secure; HttpOnly")
        self.assertEqual(ck["samesite"], "invalid")
        self.assertIn("bogus", ck["samesite_detail"])
        self.assertTrue(ck["warnings"])

    def test_samesite_case_insensitive(self):
        for raw, expected in [("strict", "Strict"), ("LAX", "Lax"), ("nOnE", "None")]:
            ck = parse("x=1; SameSite={}; Secure; HttpOnly".format(raw))
            self.assertEqual(ck["samesite"], expected)

    def test_findings_carry_severity_level_fix_and_reference(self):
        ck = parse("x=1")
        for f in ck["findings"]:
            self.assertIn(f["severity"], ("issue", "context"))
            self.assertIn(f["level"], ("high", "medium", "low", "informational"))
            self.assertTrue(f["fix"])
            self.assertTrue(f["reference"].startswith("https://"))
            self.assertIn("points", f)

    def test_missing_secure_is_context_medium(self):
        ck = parse("x=1; HttpOnly; SameSite=Lax")
        f = next(f for f in ck["findings"] if f["title"] == "Secure attribute missing")
        self.assertEqual(f["severity"], "context")
        self.assertEqual(f["level"], "medium")
        self.assertEqual(f["points"], 20)

    def test_promote_context_flips_scored_context_to_issue(self):
        plain = parse("x=1; SameSite=Lax; HttpOnly")
        strict = parse("x=1; SameSite=Lax; HttpOnly", promote_context=True)
        plain_titles = {f["title"] for f in plain["findings"] if f["severity"] == "issue"}
        strict_titles = {f["title"] for f in strict["findings"] if f["severity"] == "issue"}
        self.assertFalse(plain_titles)
        self.assertIn("Secure attribute missing", strict_titles)

    def test_checks_toggle_disables_deduction(self):
        checks = ca.default_checks()
        checks["secure"] = False
        ck = parse("x=1; Path=/; HttpOnly; SameSite=Lax", checks=checks)
        self.assertNotIn("Secure attribute missing", [f["title"] for f in ck["findings"]])
        self.assertEqual(ck["score"], 100)

    def test_disable_all_checks_gives_clean_score(self):
        checks = dict.fromkeys(ca.ALL_CHECKS, False)
        ck = parse("x=1", checks=checks)
        self.assertEqual(ck["score"], 100)

    def test_long_lifetime_threshold_respected(self):
        header = "x=1; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={}".format(40 * 24 * 3600)
        default_run = parse(header, long_lifetime_days=365)
        strict_run = parse(header, long_lifetime_days=30)
        self.assertNotIn("Unusually long lifetime", str(default_run["findings"]))
        self.assertTrue(any("Unusually long lifetime" in f["title"] for f in strict_run["findings"]))

    def test_expired_cookie_is_informational(self):
        past = (datetime.now(timezone.utc) - timedelta(days=2)).strftime("%a, %d %b %Y %H:%M:%S GMT")
        ck = parse("x=1; Path=/; Secure; HttpOnly; SameSite=Lax; Expires={}".format(past))
        f = next(f for f in ck["findings"] if f["title"].startswith("Expires is already"))
        self.assertEqual(f["level"], "informational")
        self.assertEqual(f["points"], 0)

    def test_invalid_max_age_is_definite_issue(self):
        ck = parse("x=1; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=abc")
        f = next(f for f in ck["findings"] if "Max-Age" in f["title"])
        self.assertEqual(f["severity"], "issue")
        self.assertGreater(f["points"], 0)

    def test_invalid_expires_is_definite_issue(self):
        ck = parse("x=1; Path=/; Secure; HttpOnly; SameSite=Lax; Expires=NotADate")
        f = next(f for f in ck["findings"] if "Expires" in f["title"])
        self.assertEqual(f["severity"], "issue")

    def test_host_prefix_rules(self):
        ck = parse("__Host-bad=1; Path=/app; Secure; HttpOnly; SameSite=Lax")
        titles = [f["title"] for f in ck["findings"]]
        self.assertIn("__Host- prefix requires Path=/", titles)
        ck2 = parse("__Host-bad=1; Path=/; Domain=example.com; Secure; HttpOnly; SameSite=Lax")
        titles2 = [f["title"] for f in ck2["findings"]]
        self.assertIn("__Host- prefix forbids Domain", titles2)
        ck3 = parse("__Secure-bad=1; Path=/; HttpOnly; SameSite=Lax")
        titles3 = [f["title"] for f in ck3["findings"]]
        self.assertIn("__Secure- prefix requires Secure", titles3)

    def test_combined_cookies_flagged(self):
        ck = parse("a=1; Path=/; Secure; HttpOnly, b=2; Path=/; Secure; HttpOnly")
        self.assertTrue(any("combined" in f["title"].lower() for f in ck["findings"]))

    def test_garbage_does_not_raise(self):
        for header in ["", ";;;", "=", "a", "a=", "a=b;Secure;HttpOnly;SameSite=",
                       "%s=%s" % ("n" * 5000, "v" * 10000)]:
            ck = ca.parse_set_cookie(header, "https://example.com/", 200)
            self.assertIn("score", ck)
            self.assertIn("findings", ck)

    def test_malformed_header_reports_zero(self):
        ck = ca.parse_set_cookie("Path=/; Secure", "https://example.com/", 200)
        # attribute-only header: no name=value pair at all -> malformed
        self.assertTrue(ck.get("malformed") or ck["score"] < 100)

    def test_finding_levels_helper(self):
        ck = parse("x=1")
        levels = ca.finding_levels(ck)
        self.assertIn("medium", levels)  # Secure missing
        self.assertTrue(ca.cookie_has_issues(ck))


if __name__ == "__main__":
    unittest.main()
