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
        # context: Secure -20, HttpOnly -10, SameSite missing -15 => 55
        self.assertEqual(ck["score"], 55)
        self.assertEqual(ck["grade"], "D")

    def test_none_without_secure_lowers_score(self):
        ck = parse("x=1; SameSite=None")
        # context: Secure -20, HttpOnly -10 + issue: None w/o Secure -20 => 50
        self.assertEqual(ck["score"], 50)
        self.assertEqual(ck["grade"], "D")

    def test_deductions_are_itemised(self):
        ck = parse("x=1")
        labels = [d["label"] for d in ck["deductions"]]
        self.assertIn("Secure attribute missing", labels)
        self.assertIn("HttpOnly attribute missing", labels)
        self.assertIn("SameSite attribute missing", labels)
        self.assertEqual(sum(d["points"] for d in ck["deductions"]), 100 - ck["score"])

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


class TestProblemSplitting(unittest.TestCase):
    def test_secure_httponly_are_context_not_definite(self):
        ck = parse("x=1; SameSite=Lax")
        severities = {f["title"]: f["severity"] for f in ck["findings"]}
        self.assertEqual(severities["Secure attribute missing"], "context")
        self.assertEqual(severities["HttpOnly attribute missing"], "context")

    def test_samesite_none_without_secure_is_definite(self):
        ck = parse("x=1; SameSite=None")
        severities = {f["title"]: f["severity"] for f in ck["findings"]}
        self.assertEqual(severities["SameSite=None without Secure"], "issue")

    def test_every_finding_has_why_and_fix(self):
        ck = parse("__Host-x=1; Path=/other; SameSite=None")
        for finding in ck["findings"]:
            self.assertTrue(finding["detail"])
            self.assertTrue(finding["fix"])
            self.assertIn(finding["severity"], ("issue", "context"))


class TestLifetimeAndExpires(unittest.TestCase):
    def test_expires_with_comma_parses_as_one_cookie(self):
        ck = parse("dated=v; Path=/; Expires=Wed, 21 Oct 2037 07:28:00 GMT; Secure")
        self.assertEqual(ck["name"], "dated")
        self.assertEqual(ck["expires_date"], "2037-10-21")
        self.assertFalse(ck["session_cookie"])

    def test_expires_unparseable_is_definite_issue(self):
        ck = parse("x=v; Expires=not-a-date; Secure")
        self.assertTrue(any(f["severity"] == "issue" and "Expires" in f["title"] for f in ck["findings"]))
        self.assertTrue(any("Expires date cannot be parsed" in w for w in ck["warnings"]))

    def test_max_age_invalid_is_definite_issue(self):
        ck = parse("x=v; Max-Age=tomorrow; Secure")
        self.assertTrue(any("Max-Age" in f["title"] for f in ck["findings"] if f["severity"] == "issue"))

    def test_max_age_negative_is_definite_issue(self):
        ck = parse("x=v; Max-Age=-5; Secure")
        self.assertTrue(any("negative" in f["title"] for f in ck["findings"] if f["severity"] == "issue"))

    def test_long_lifetime_flagged_as_context(self):
        ck = parse("x=v; Max-Age=630720000; Secure; HttpOnly; SameSite=Lax")
        long_findings = [f for f in ck["findings"] if "long lifetime" in f["title"].lower()]
        self.assertEqual(len(long_findings), 1)
        self.assertEqual(long_findings[0]["severity"], "context")
        self.assertEqual(long_findings[0]["points"], 5)


class TestDomainScope(unittest.TestCase):
    URL = "https://app.example.com/path"

    def test_domain_equal_to_host_is_fine(self):
        ck = ca.parse_set_cookie("x=v; Domain=app.example.com; Secure", self.URL, 200)
        self.assertFalse(any("Domain" in f["title"] for f in ck["findings"]))

    def test_parent_domain_is_context_finding(self):
        ck = ca.parse_set_cookie("x=v; Domain=example.com; Secure", self.URL, 200)
        domain = [f for f in ck["findings"] if "broader than host" in f["title"]]
        self.assertEqual(len(domain), 1)
        self.assertEqual(domain[0]["severity"], "context")

    def test_unrelated_domain_is_definite_issue(self):
        ck = ca.parse_set_cookie("x=v; Domain=evil.example.net; Secure", self.URL, 200)
        self.assertTrue(any("does not cover host" in f["title"] and f["severity"] == "issue"
                            for f in ck["findings"]))

    def test_single_label_domain_is_definite_issue(self):
        ck = ca.parse_set_cookie("x=v; Domain=com; Secure", self.URL, 200)
        self.assertTrue(any("single label" in f["title"] for f in ck["findings"] if f["severity"] == "issue"))


class TestPathScopeNotes(unittest.TestCase):
    def test_path_root_is_context_note_with_zero_deduction(self):
        ck = parse("x=v; Path=/; Secure; HttpOnly; SameSite=Lax")
        notes = [f for f in ck["findings"] if f["title"].startswith("Path=/")]
        self.assertEqual(len(notes), 1)
        self.assertEqual(notes[0]["points"], 0)

    def test_missing_path_gets_note(self):
        ck = parse("x=v; Secure; HttpOnly; SameSite=Lax")
        self.assertTrue(any(f["title"] == "No Path attribute" for f in ck["findings"]))


class TestCombinedAndMalformed(unittest.TestCase):
    def test_combined_cookies_detected_not_split(self):
        ck = parse("a=1; Path=/; Secure, b=2; Path=/; Secure")
        # Not split — treated as one (broken) header line containing commas
        self.assertEqual(ck["name"], "a")
        self.assertTrue(any("combined" in f["title"].lower() for f in ck["findings"]))

    def test_expires_comma_is_not_a_cookie_boundary(self):
        ck = parse("dated=v; Expires=Wed, 21 Oct 2037 07:28:00 GMT; Path=/; Secure")
        self.assertFalse(any("combined" in f["title"].lower() for f in ck["findings"]))
        self.assertEqual(ck["expires_date"], "2037-10-21")

    def test_fuzz_no_exceptions_no_values(self):
        samples = [";;;", "a", "=", "===", "a=b=c=d", "\x00\x01\x02", "%" * 500,
                   "x=; ", "; Secure; ", "__Host-"]
        for sample in samples:
            ck = ca.parse_set_cookie(sample, "https://example.com/", 200)
            self.assertIn("name", ck)
            self.assertIn("score", ck)


class TestCrossHostDetection(unittest.TestCase):
    def test_same_host(self):
        self.assertIsNone(ca.cross_host_reason("https://a.example.com/x", "https://a.example.com/y"))

    def test_different_host(self):
        self.assertEqual(ca.cross_host_reason("https://a.example.com/", "https://b.example.com/"), "cross-host")

    def test_scheme_change(self):
        self.assertEqual(ca.cross_host_reason("http://a.example.com/", "https://a.example.com/"), "scheme-change")

    def test_port_change(self):
        self.assertEqual(ca.cross_host_reason("https://a.example.com:8443/", "https://a.example.com:444/"), "port-change")

    def test_default_ports_match(self):
        self.assertIsNone(ca.cross_host_reason("https://a.example.com:443/", "https://a.example.com/"))


class TestCustomHeaders(unittest.TestCase):
    def test_parse_valid(self):
        headers, err = ca.parse_header_args(["Authorization: Bearer abc", "X-Custom: yes"])
        self.assertIsNone(err)
        self.assertEqual(headers["Authorization"], "Bearer abc")

    def test_missing_colon_rejected(self):
        headers, err = ca.parse_header_args(["NoColonHere"])
        self.assertIsNone(headers)
        self.assertTrue(err)

    def test_invalid_name_rejected(self):
        headers, err = ca.parse_header_args(["Bad Name: value"])
        self.assertIsNone(headers)

    def test_empty_value_rejected(self):
        headers, err = ca.parse_header_args(["X-Empty:   "])
        self.assertIsNone(headers)

    def test_custom_header_overrides_default(self):
        merged = ca.build_headers({"user-agent": "MyScanner/1.0"})
        self.assertEqual(merged["user-agent"], "MyScanner/1.0")
        # default User-Agent must not also linger under a different case
        self.assertNotIn("User-Agent", merged)


class TestGradeBands(unittest.TestCase):
    def test_bands(self):
        self.assertEqual(ca.grade_for_score(100), "A")
        self.assertEqual(ca.grade_for_score(90), "A")
        self.assertEqual(ca.grade_for_score(75), "B")
        self.assertEqual(ca.grade_for_score(60), "C")
        self.assertEqual(ca.grade_for_score(40), "D")
        self.assertEqual(ca.grade_for_score(39), "F")


class TestRendererVocabulary(unittest.TestCase):
    def _results(self):
        cookie = ca.parse_set_cookie(
            "s=supersecretvalue; SameSite=None", "https://example.com/", 200)
        return [{
            "target": "https://example.com/", "final_url": "https://example.com/",
            "http_status": 200, "redirects": [], "cross_host_redirects": [],
            "security_headers": [], "cookies": [cookie],
            "summary": {"total_cookies": 1, "cookies_with_issues": 1,
                        "cookies_clean": 0, "warnings": 1,
                        "average_score": cookie["score"], "overall_grade": cookie["grade"]},
        }]

    def test_csv_has_severity_columns(self):
        out = ca.render_csv(self._results())
        self.assertIn("issue_findings", out.splitlines()[0])
        self.assertIn("context_recommendations", out.splitlines()[0])
        self.assertNotIn("supersecretvalue", out)

    def test_html_has_findings_sections_and_escapes(self):
        out = ca.render_html(self._results())
        self.assertIn("Issues (definite problems)", out)
        self.assertIn("Context-dependent recommendations", out)
        self.assertIn("SameSite=None without Secure", out)
        self.assertNotIn("supersecretvalue", out)

    def test_json_includes_findings_and_deductions(self):
        payload = ca.build_json_payload(self._results())
        ck = payload["cookies"][0]
        self.assertTrue(ck["findings"])
        self.assertTrue(ck["deductions"])
        self.assertEqual(ck["secure"], "missing")
