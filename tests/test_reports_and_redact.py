#!/usr/bin/env python3
"""Renderer + redaction tests — exports must never leak values or credentials."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _bootstrap  # noqa: F401

import cookie_auditor as ca


def _result():
    cookie = ca.parse_set_cookie(
        "s=supersecretvalue; Path=/; Secure; HttpOnly; SameSite=Lax",
        "https://example.com/", 200)
    return [{
        "target": "https://example.com/",
        "final_url": "https://example.com/",
        "http_status": 200,
        "redirects": [],
        "cross_host_redirects": [],
        "security_headers": [{"name": "content-security-policy", "present": False,
                              "value": None, "purpose": "CSP"}],
        "cookies": [cookie],
        "summary": {"total_cookies": 1, "cookies_with_issues": 0,
                    "cookies_clean": 1, "warnings": 0,
                    "average_score": 100, "overall_grade": "A"},
    }]


class TestRenderersNeverLeakValues(unittest.TestCase):
    def test_csv(self):
        out = ca.render_csv(_result())
        self.assertNotIn("supersecretvalue", out)
        self.assertIn("cookie_name", out)

    def test_html(self):
        out = ca.render_html(_result())
        self.assertNotIn("supersecretvalue", out)
        self.assertIn("Cookie Security Auditor", out)

    def test_text(self):
        out = ca.render_text(_result(), use_color=False)
        self.assertNotIn("supersecretvalue", out)
        self.assertIn("Audit report", out)

    def test_json(self):
        payload = ca.build_json_payload(_result())
        blob = repr(payload)
        self.assertNotIn("supersecretvalue", blob)
        self.assertEqual(payload["tool"], "Cookie Security Auditor")
        self.assertEqual(payload["cookies"][0]["name"], "s")

    def test_error_result_json_is_sanitized(self):
        payload = ca.build_json_payload([{"target": "https://x/",
                                          "error": "failed with Authorization: Bearer abc.def.ghi1234567890"}])
        self.assertNotIn("abc.def.ghi1234567890", repr(payload))

    def test_html_escapes_injected_markup(self):
        results = _result()
        results[0]["cookies"][0]["name"] = "<script>alert(1)</script>"
        out = ca.render_html(results)
        self.assertNotIn("<script>alert(1)</script>", out)
        self.assertIn("&lt;script&gt;", out)

    def test_csv_formula_injection_guarded(self):
        results = _result()
        results[0]["cookies"][0]["name"] = "=HYPERLINK(\"http://evil\",\"x\")"
        out = ca.render_csv(results)
        self.assertNotIn(",=HYPERLINK", out)
        self.assertIn("'=HYPERLINK", out)


class TestRedact(unittest.TestCase):
    def test_jwt_redacted(self):
        token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJVadQss5c"
        out = ca.redact("token is {}".format(token))
        self.assertNotIn(token, out)
        self.assertIn("[REDACTED", out)

    def test_authorization_header_redacted(self):
        out = ca.redact("Authorization: Bearer supersecrettoken123")
        self.assertNotIn("supersecrettoken123", out)

    def test_set_cookie_header_redacted(self):
        out = ca.redact("Set-Cookie: session=abc123def456; Path=/")
        self.assertNotIn("abc123def456", out)

    def test_query_credentials_redacted(self):
        out = ca.redact("https://x/?access_token=tok123secret&ok=1")
        self.assertNotIn("tok123secret", out)
        self.assertIn("ok=1", out)

    def test_plain_text_untouched(self):
        text = "nothing sensitive here: score 100 grade A"
        self.assertEqual(ca.redact(text), text)

    def test_redact_url(self):
        self.assertNotIn("hunter2", ca.redact_url("https://x/?password=hunter2"))


class TestBannerExactness(unittest.TestCase):
    def test_banner_is_exactly_the_specified_four_lines(self):
        self.assertEqual(
            ca.BANNER,
            "Cookie Security Auditor\n"
            "GitHub: https://github.com/mrdineshpathro\n"
            "Instagram: https://www.instagram.com/mr_dineshpatro\n"
            "Support: https://buymeacoffee.com/mrdineshpathro")


class TestAggregateAndFindings(unittest.TestCase):
    def _result_fixture(self, scores_and_findings):
        cookies = []
        for score, findings in scores_and_findings:
            cookies.append({"score": score, "findings": findings})
        return [{"summary": {"total_cookies": len(cookies),
                             "cookies_with_issues": sum(1 for c in cookies if any(f.get("points", 0) > 0 for f in c["findings"])),
                             "cookies_clean": sum(1 for c in cookies if all(f.get("points", 0) == 0 for f in c["findings"])),
                             "warnings": 0,
                             "average_score": round(sum(c["score"] for c in cookies) / max(1, len(cookies))),
                             "overall_grade": "A"},
                 "cookies": cookies}]

    def test_aggregate_counts(self):
        results = [self._result_fixture([(95, []), (100, [])])[0],
                   {"target": "u", "error": "boom"}]
        agg = ca.aggregate_summary(results)
        self.assertEqual(agg["urls_audited"], 1)
        self.assertEqual(agg["urls_failed"], 1)
        self.assertEqual(agg["total_cookies"], 2)
        self.assertEqual(agg["average_score"], 98)

    def test_has_findings_respects_levels(self):
        info_only = self._result_fixture([(100, [{"title": "note", "points": 0, "level": "informational"}])])
        low_deduction = self._result_fixture([(95, [{"title": "minor", "points": 5, "level": "low"}])])
        self.assertFalse(ca.has_findings(info_only))
        self.assertTrue(ca.has_findings(low_deduction))
        self.assertFalse(ca.has_findings(low_deduction, fail_levels=("high",)))
        self.assertFalse(ca.has_findings([{"target": "x", "error": "boom"}]))


class TestGradeBands(unittest.TestCase):
    def test_bands(self):
        for score, grade in [(100, "A"), (90, "A"), (89, "B"), (75, "B"),
                             (74, "C"), (60, "C"), (59, "D"), (40, "D"), (39, "F"), (0, "F")]:
            self.assertEqual(ca.grade_for_score(score), grade)
        self.assertIsNone(ca.grade_for_score(None))


if __name__ == "__main__":
    unittest.main()
