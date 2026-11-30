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
