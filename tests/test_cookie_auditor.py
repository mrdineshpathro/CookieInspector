#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Unit tests for Cookie Security Auditor's parser and URL handling.

Run with:  python3 -m unittest discover -s tests -v
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import cookie_auditor as ca


def parse(header):
    return ca.parse_set_cookie(header, "https://example.com/", 200)


class TestParseSetCookie(unittest.TestCase):
    def test_fully_configured_cookie(self):
        ck = parse("session=abc123; Path=/; Secure; HttpOnly; SameSite=Strict")
        self.assertEqual(ck["name"], "session")
        self.assertTrue(ck["secure"])
        self.assertTrue(ck["httponly"])
        self.assertEqual(ck["samesite"], "Strict")
        self.assertEqual(ck["warnings"], [])

    def test_cookie_value_is_never_stored(self):
        ck = parse("session=topsecret; Secure; HttpOnly; SameSite=Lax")
        for value in ck.values():
            self.assertNotIn("topsecret", str(value))

    def test_missing_everything(self):
        ck = parse("bare=1; Path=/")
        self.assertFalse(ck["secure"])
        self.assertFalse(ck["httponly"])
        self.assertEqual(ck["samesite"], "missing")

    def test_samesite_none_without_secure_warns(self):
        ck = parse("x=1; SameSite=None")
        self.assertEqual(ck["samesite"], "None")
        self.assertTrue(any("SameSite=None" in w for w in ck["warnings"]))

    def test_samesite_none_with_secure_no_warning(self):
        ck = parse("x=1; SameSite=None; Secure")
        self.assertEqual(ck["samesite"], "None")
        self.assertEqual(ck["warnings"], [])

    def test_samesite_invalid_value(self):
        ck = parse("x=1; SameSite=bogus; Secure; HttpOnly")
        self.assertEqual(ck["samesite"], "invalid")
        self.assertIn("bogus", ck["samesite_detail"])
        self.assertTrue(ck["warnings"])

    def test_samesite_case_insensitive(self):
        for raw, expected in [("strict", "Strict"), ("LAX", "Lax"), ("none", "None")]:
            ck = parse("x=1; SameSite={}; Secure; HttpOnly".format(raw))
            self.assertEqual(ck["samesite"], expected)

    def test_samesite_empty_value_is_invalid(self):
        ck = parse("x=1; SameSite; Secure; HttpOnly")
        self.assertEqual(ck["samesite"], "invalid")

    def test_attribute_names_case_insensitive(self):
        ck = parse("x=1; sEcUrE; HTTPONLY; SAMESITE=lax")
        self.assertTrue(ck["secure"])
        self.assertTrue(ck["httponly"])
        self.assertEqual(ck["samesite"], "Lax")

    def test_value_with_equals_sign(self):
        ck = parse("x=abc==; Path=/; Secure; HttpOnly; SameSite=Strict")
        self.assertEqual(ck["name"], "x")
        self.assertTrue(ck["secure"])

    def test_recommendations_cover_all_gaps(self):
        ck = parse("x=1")
        joined = " ".join(ck["recommendations"])
        self.assertIn("Secure", joined)
        self.assertIn("HttpOnly", joined)
        self.assertIn("SameSite", joined)

    def test_score_and_grade_perfect_cookie(self):
        ck = parse("s=1; Secure; HttpOnly; SameSite=Strict")
        self.assertEqual(ck["score"], 100)
        self.assertEqual(ck["grade"], "A")

    def test_score_drops_for_bare_cookie(self):
        ck = parse("x=1")
        self.assertEqual(ck["score"], 25)  # 100 - 30 - 25 - 20
        self.assertEqual(ck["grade"], "F")

    def test_none_without_secure_lowers_score(self):
        ck = parse("x=1; SameSite=None")
        # -30 (Secure) -25 (HttpOnly) -10 (None w/o Secure) = 35
        self.assertEqual(ck["score"], 35)

    def test_partitioned_requires_secure(self):
        ck = parse("x=1; Partitioned")
        self.assertTrue(ck["partitioned"])
        self.assertTrue(any("Partitioned" in w for w in ck["warnings"]))

    def test_host_prefix_violations(self):
        ck = parse("__Host-id=1; Path=/admin")
        self.assertEqual(ck["prefix"], "__Host-")
        self.assertTrue(any("Path=/" in w for w in ck["warnings"]))
        self.assertTrue(any("Secure" in w for w in ck["warnings"]))

    def test_host_prefix_valid_cookie(self):
        ck = parse("__Host-id=1; Secure; Path=/")
        self.assertEqual(ck["prefix"], "__Host-")
        self.assertFalse(any("__Host-" in w for w in ck["warnings"]))

    def test_host_prefix_forbids_domain(self):
        ck = parse("__Host-id=1; Secure; Path=/; Domain=example.com")
        self.assertTrue(any("Domain" in w for w in ck["warnings"]))

    def test_secure_prefix_requires_secure(self):
        ck = parse("__Secure-tok=1; Path=/")
        self.assertEqual(ck["prefix"], "__Secure-")
        self.assertTrue(any("__Secure-" in w for w in ck["warnings"]))

    def test_extended_attributes_parsed(self):
        ck = parse("s=1; Secure; HttpOnly; SameSite=Lax; Path=/app; Domain=example.com; Max-Age=3600")
        self.assertEqual(ck["path"], "/app")
        self.assertEqual(ck["domain"], "example.com")
        self.assertFalse(ck["host_only"])
        self.assertEqual(ck["max_age"], 3600)
        self.assertFalse(ck["session_cookie"])

    def test_session_cookie_detection(self):
        ck = parse("s=1; Secure; HttpOnly; SameSite=Lax")
        self.assertTrue(ck["session_cookie"])


class TestAggregateSummary(unittest.TestCase):
    def _result(self, score_cookies, issues, warnings):
        return {
            "summary": {
                "total_cookies": len(score_cookies),
                "cookies_with_issues": issues,
                "cookies_clean": len(score_cookies) - issues,
                "warnings": warnings,
                "average_score": None,
                "overall_grade": None,
            },
            "cookies": score_cookies,
        }

    def test_aggregate_counts(self):
        ck = {"score": 95}
        results = [self._result([ck, ck], 1, 0), {"target": "u", "error": "boom"}]
        agg = ca.aggregate_summary(results)
        self.assertEqual(agg["urls_audited"], 1)
        self.assertEqual(agg["urls_failed"], 1)
        self.assertEqual(agg["total_cookies"], 2)
        self.assertEqual(agg["average_score"], 95)
        self.assertEqual(agg["overall_grade"], "A")

    def test_has_findings(self):
        clean = {"summary": {"cookies_with_issues": 0, "warnings": 0}}
        dirty = {"summary": {"cookies_with_issues": 1, "warnings": 0}}
        self.assertFalse(ca.has_findings([clean]))
        self.assertTrue(ca.has_findings([clean, dirty]))
        self.assertFalse(ca.has_findings([{"target": "x", "error": "boom"}]))


class TestRenderers(unittest.TestCase):
    def _sample_results(self):
        cookie = ca.parse_set_cookie(
            "s=supersecretvalue; Path=/; Secure; HttpOnly; SameSite=Lax",
            "https://example.com/", 200)
        return [{
            "target": "https://example.com/",
            "final_url": "https://example.com/",
            "http_status": 200,
            "redirects": [],
            "security_headers": [],
            "cookies": [cookie],
            "summary": {"total_cookies": 1, "cookies_with_issues": 0,
                        "cookies_clean": 1, "warnings": 0,
                        "average_score": 97, "overall_grade": "A"},
        }]

    def test_csv_never_contains_cookie_value(self):
        out = ca.render_csv(self._sample_results())
        self.assertNotIn("supersecretvalue", out)
        self.assertIn("cookie_name", out)

    def test_html_never_contains_cookie_value(self):
        out = ca.render_html(self._sample_results())
        self.assertNotIn("supersecretvalue", out)
        self.assertIn("Cookie Security Auditor", out)

    def test_html_escapes_injected_markup(self):
        results = self._sample_results()
        results[0]["cookies"][0]["name"] = "<script>alert(1)</script>"
        out = ca.render_html(results)
        self.assertNotIn("<script>alert(1)</script>", out)
        self.assertIn("&lt;script&gt;", out)


class TestReadUrlFile(unittest.TestCase):
    def test_comments_and_blanks_skipped(self):
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as handle:
            handle.write("# comment\n\nhttps://one.example/\n   \nhttps://two.example/\n")
            path = handle.name
        try:
            urls, err = ca.read_url_file(path)
            self.assertIsNone(err)
            self.assertEqual(urls, ["https://one.example/", "https://two.example/"])
        finally:
            os.unlink(path)

    def test_missing_file(self):
        urls, err = ca.read_url_file("/nonexistent/definitely-missing.txt")
        self.assertIsNone(urls)
        self.assertTrue(err)


class TestNormalizeTarget(unittest.TestCase):
    def test_https_url_passes(self):
        url, err = ca.normalize_target("https://example.com/path?q=1")
        self.assertIsNone(err)
        self.assertEqual(url, "https://example.com/path?q=1")

    def test_bare_host_assumes_https(self):
        url, err = ca.normalize_target("example.com")
        self.assertIsNone(err)
        self.assertTrue(url.startswith("https://example.com"))

    def test_invalid_scheme_rejected(self):
        url, err = ca.normalize_target("ftp://example.com/")
        self.assertIsNone(url)
        self.assertIn("scheme", err)

    def test_empty_url_rejected(self):
        url, err = ca.normalize_target("   ")
        self.assertIsNone(url)
        self.assertTrue(err)

    def test_missing_host_rejected(self):
        url, err = ca.normalize_target("https://")
        self.assertIsNone(url)


if __name__ == "__main__":
    unittest.main()
