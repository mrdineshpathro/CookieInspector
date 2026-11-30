#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Cookie Security Auditor
=======================

Audit the cookies set by a website and report whether each cookie carries
the ``Secure``, ``HttpOnly`` and ``SameSite`` attributes.

* Inspects every ``Set-Cookie`` header, including headers returned by
  intermediate redirect responses (301/302/303/307/308).
* Cookie *values* are never displayed, logged or stored -- only the
  cookie *name* and its attributes are examined.
* Uses only the Python 3 standard library. No external dependencies.
* Audits only the supplied URL(s). It does not crawl, scan other hosts,
  or attempt to bypass any security control.

For authorized security testing and education only. Run it against sites
you own or have explicit permission to audit.

GitHub: https://github.com/mrdineshpathro
"""

import argparse
import csv
import html
import http.client
import io
import json
import os
import socket
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

__version__ = "1.1.0"
__tool_name__ = "Cookie Security Auditor"
USER_AGENT = "CookieSecurityAuditor/{} (+https://github.com/mrdineshpathro)".format(__version__)

BANNER = """Cookie Security Auditor
GitHub: https://github.com/mrdineshpathro
Instagram: https://www.instagram.com/mr_dineshpatro
Support: https://buymeacoffee.com/mrdineshpatro"""

# Grade thresholds for the per-cookie / overall score (0-100).
GRADE_BANDS = ((90, "A"), (75, "B"), (60, "C"), (40, "D"), (0, "F"))

ALWAYS_CHECK_SECURITY_HEADERS = (
    ("strict-transport-security", "HSTS — forces HTTPS for future visits"),
    ("content-security-policy", "CSP — mitigates XSS and data injection"),
    ("x-content-type-options", "should be 'nosniff'"),
    ("x-frame-options", "clickjacking protection"),
    ("referrer-policy", "controls how much referrer info is leaked"),
    ("permissions-policy", "restricts browser features for the page"),
)

INLINE_LOGO_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256" width="96" height="96" aria-hidden="true">'
    '<rect width="256" height="256" rx="48" fill="#101827"/>'
    '<path d="M128 24 207 55v61c0 51-31 90-79 116-48-26-79-65-79-116V55z" fill="#1f3a5f" stroke="#38bdf8" stroke-width="7"/>'
    '<circle cx="128" cy="120" r="55" fill="#f5c77a"/>'
    '<circle cx="108" cy="99" r="7" fill="#704526"/><circle cx="147" cy="92" r="6" fill="#704526"/>'
    '<circle cx="153" cy="131" r="8" fill="#704526"/><circle cx="111" cy="142" r="7" fill="#704526"/>'
    '<circle cx="130" cy="118" r="5" fill="#704526"/>'
    '<path d="m105 177 15 15 34-36" fill="none" stroke="#4ade80" stroke-width="10" stroke-linecap="round" stroke-linejoin="round"/>'
    "</svg>"
)

# ---------------------------------------------------------------------------
# Small styling helper (ANSI colours only when attached to a terminal)
# ---------------------------------------------------------------------------

_USE_COLOR = False
_CODES = {
    "reset": "\033[0m",
    "bold": "\033[1m",
    "red": "\033[31m",
    "green": "\033[32m",
    "yellow": "\033[33m",
    "cyan": "\033[36m",
    "grey": "\033[90m",
}


def c(color, text):
    if not _USE_COLOR:
        return text
    return "{}{}{}".format(_CODES[color], text, _CODES["reset"])


def grade_for_score(score):
    for threshold, letter in GRADE_BANDS:
        if score >= threshold:
            return letter
    return "F"


# ---------------------------------------------------------------------------
# Redirect recorder: captures Set-Cookie headers from every redirect hop
# ---------------------------------------------------------------------------

class CookieRedirectRecorder(urllib.request.HTTPRedirectHandler):
    """HTTPRedirectHandler that records Set-Cookie headers of redirect
    responses before they are followed, so cookies set on 30x responses
    are audited too. Also keeps a short history of the redirect chain.

    ``max_redirects`` caps how many redirects may be followed. With 0 the
    first 30x response is still audited (via HTTPError) but never followed.
    """

    def __init__(self, max_redirects=10):
        super().__init__()
        self.max_redirects = max_redirects
        self.redirects = []  # list of {status, url, location, set_cookie:[...]}

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if len(self.redirects) >= self.max_redirects:
            raise urllib.error.HTTPError(
                req.full_url, code,
                "too many redirects (limit {}); giving up".format(self.max_redirects),
                headers, fp)
        self.redirects.append({
            "status": code,
            "url": req.full_url,
            "location": newurl,
            "set_cookie": headers.get_all("Set-Cookie", []) or [],
        })
        return super().redirect_request(req, fp, code, msg, headers, newurl)


# ---------------------------------------------------------------------------
# Cookie parsing (values are deliberately discarded)
# ---------------------------------------------------------------------------

SAMESITE_LABELS = {"strict": "Strict", "lax": "Lax", "none": "None"}


def parse_set_cookie(header, source_url, source_status):
    """Parse one Set-Cookie header into an audit record.

    The cookie value is never copied out of the first segment -- it is
    dropped on the floor so it cannot leak into output, logs or reports.
    """
    segments = header.split(";")
    first = segments[0].strip()

    if "=" in first:
        name = first.split("=", 1)[0].strip()
    else:
        name = first.strip()
    name = name if name else "(unnamed-cookie)"
    # NOTE: everything after the '=' in `first` is the cookie value and is
    # intentionally discarded here.

    attrs = {}
    for raw in segments[1:]:
        item = raw.strip()
        if not item:
            continue
        if "=" in item:
            key, value = item.split("=", 1)
            attrs[key.strip().lower()] = value.strip()
        else:
            attrs[item.lower()] = True

    secure = "secure" in attrs
    httponly = "httponly" in attrs
    partitioned = "partitioned" in attrs

    path = attrs.get("path")
    path = None if path is True else (str(path).strip() if path is not None else None)
    domain = attrs.get("domain")
    domain = None if domain is True else (str(domain).strip().lower() if domain is not None else None)

    expires_present = "expires" in attrs
    max_age_raw = attrs.get("max-age")
    max_age = None
    if max_age_raw is not None and max_age_raw is not True:
        try:
            max_age = int(str(max_age_raw).strip())
        except ValueError:
            max_age = None
    session_cookie = not expires_present and max_age is None

    samesite_raw = attrs.get("samesite")
    samesite_detail = None
    if samesite_raw is None:
        samesite = "missing"
    elif samesite_raw is True:
        samesite = "invalid"
        samesite_detail = "SameSite attribute present with no value"
    else:
        norm = str(samesite_raw).strip().lower()
        samesite = SAMESITE_LABELS.get(norm, "invalid")
        if samesite == "invalid":
            samesite_detail = "unrecognised SameSite value: {!r}".format(samesite_raw)

    warnings = []
    recommendations = []

    if samesite == "None" and not secure:
        warnings.append(
            "SameSite=None without the Secure attribute: modern browsers "
            "reject (or ignore) such cookies, and the cookie is exposed to "
            "cross-site sending over plain HTTP."
        )
    if samesite == "invalid":
        warnings.append(
            "Invalid SameSite value ({}). Browsers treat this as if no "
            "SameSite policy was set, leaving the cookie unprotected."
            .format(samesite_detail or "unknown")
        )
    if partitioned and not secure:
        warnings.append(
            "Partitioned (CHIPS) cookies must also set Secure; browsers "
            "ignore Partitioned without it."
        )

    if not secure:
        recommendations.append(
            "Add the Secure attribute so the cookie is only ever sent over "
            "HTTPS and cannot leak over plain-text connections."
        )
    if not httponly:
        recommendations.append(
            "Add the HttpOnly attribute so JavaScript cannot read the "
            "cookie, sharply reducing theft via cross-site scripting (XSS)."
        )
    if samesite == "missing":
        recommendations.append(
            "Add SameSite=Lax (or SameSite=Strict for sensitive cookies such "
            "as session identifiers) to protect against cross-site request "
            "forgery (CSRF)."
        )
    elif samesite == "None":
        if not secure:
            recommendations.append(
                "SameSite=None requires Secure to be honoured by browsers -- "
                "add Secure immediately."
            )
        recommendations.append(
            "SameSite=None sends the cookie on every cross-site request. "
            "Use it only if cross-site delivery is genuinely required "
            "(e.g. embedded widgets); otherwise prefer Lax or Strict."
        )
    elif samesite == "Lax":
        recommendations.append(
            "SameSite=Lax is a solid baseline. Consider SameSite=Strict for "
            "high-value cookies (e.g. session tokens) for stronger CSRF "
            "protection."
        )
    elif samesite == "Strict":
        recommendations.append(
            "SameSite=Strict is the most restrictive setting -- good for "
            "sensitive cookies. Keep it."
        )
    elif samesite == "invalid":
        recommendations.append(
            "Set SameSite to exactly one of: Strict, Lax or None "
            "(case-insensitive)."
        )
    if domain:
        recommendations.append(
            "Domain={} shares the cookie with every subdomain. Prefer a "
            "host-only cookie (omit Domain) unless cross-subdomain use is "
            "required.".format(domain)
        )

    # __Host- / __Secure- prefix validation
    lowered = name.lower()
    prefix = None
    if lowered.startswith("__host-"):
        prefix = "__Host-"
    elif lowered.startswith("__secure-"):
        prefix = "__Secure-"

    score = 100
    if not secure:
        score -= 30
    if not httponly:
        score -= 25
    if samesite == "missing":
        score -= 20
    elif samesite == "invalid":
        score -= 15
    elif samesite == "None" and not secure:
        score -= 10
    if partitioned and not secure:
        score -= 10

    if prefix == "__Host-":
        if not secure:
            score -= 10
            warnings.append("__Host- prefix requires the Secure attribute.")
            recommendations.append("A __Host- cookie must set Secure.")
        if path != "/":
            score -= 10
            warnings.append(
                "__Host- prefix requires Path=/ (got: {}).".format(
                    path if path else "no Path attribute"))
            recommendations.append("Set Path=/ on __Host- cookies.")
        if domain:
            score -= 10
            warnings.append("__Host- prefix forbids the Domain attribute.")
            recommendations.append("Remove Domain from __Host- cookies.")
    elif prefix == "__Secure-":
        if not secure:
            score -= 10
            warnings.append("__Secure- prefix requires the Secure attribute.")
            recommendations.append("A __Secure- cookie must set Secure.")

    score = max(0, min(100, score))
    grade = grade_for_score(score)

    if score >= 90:
        recommendations.append("No critical issues found for this cookie.")

    return {
        "name": name,
        "source_url": source_url,
        "source_status": source_status,
        "secure": secure,
        "httponly": httponly,
        "samesite": samesite,  # 'Strict' | 'Lax' | 'None' | 'missing' | 'invalid'
        "samesite_detail": samesite_detail,
        "path": path,
        "domain": domain,
        "host_only": domain is None,
        "partitioned": partitioned,
        "session_cookie": session_cookie,
        "expires_present": expires_present,
        "max_age": max_age,
        "prefix": prefix,
        "score": score,
        "grade": grade,
        "warnings": warnings,
        "recommendations": recommendations,
    }


def cookie_has_issues(ck):
    return (
        (not ck["secure"]) or (not ck["httponly"])
        or ck["samesite"] in ("missing", "invalid")
        or (ck["samesite"] == "None" and not ck["secure"])
        or bool(ck["warnings"])
    )


# ---------------------------------------------------------------------------
# URL handling
# ---------------------------------------------------------------------------

def normalize_target(raw_url):
    """Validate and normalise the target URL.

    Returns (url, error). On success error is None.
    """
    raw_url = (raw_url or "").strip()
    if not raw_url:
        return None, "no URL supplied"

    if any(ch.isspace() or ord(ch) < 32 for ch in raw_url):
        return None, "the URL contains whitespace or control characters"

    candidate = raw_url
    if "://" not in candidate:
        # Convenience: bare hosts are assumed to be https://
        candidate = "https://" + candidate

    try:
        parsed = urllib.parse.urlsplit(candidate)
    except ValueError as exc:
        return None, "could not parse URL: {}".format(exc)

    if parsed.scheme not in ("http", "https"):
        return None, "unsupported scheme {!r} (only http and https are supported)".format(parsed.scheme)
    if not parsed.netloc or not parsed.hostname:
        return None, "the URL has no host part"

    try:
        # Force a DNS/punycode sanity check on the hostname.
        parsed.hostname.encode("idna")
    except (UnicodeError, ValueError):
        return None, "the host part of the URL is invalid"

    return urllib.parse.urlunsplit(parsed), None


def read_url_file(path):
    """Read URLs from a file (one per line).

    Blank lines and lines starting with '#' are ignored.
    Returns (urls, error).
    """
    try:
        with open(path, "r", encoding="utf-8") as handle:
            lines = handle.readlines()
    except OSError as exc:
        return None, "could not read URL file {}: {}".format(path, exc)
    urls = []
    for line in lines:
        entry = line.strip()
        if not entry or entry.startswith("#"):
            continue
        urls.append(entry)
    if not urls:
        return None, "URL file {} contains no usable URLs".format(path)
    return urls, None


# ---------------------------------------------------------------------------
# The audit itself
# ---------------------------------------------------------------------------

def audit_url(target_url, timeout, max_redirects=10):
    """Fetch *target_url*, following redirects, and collect cookie findings.

    Returns a result dict. Never raises for expected failure modes;
    instead returns {"error": "..."} so both output modes can handle it.
    """
    recorder = CookieRedirectRecorder(max_redirects=max_redirects)
    opener = urllib.request.build_opener(recorder)  # no cookie jar: cookies are not stored or re-sent

    request = urllib.request.Request(
        target_url,
        method="GET",
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
            "Connection": "close",
        },
    )

    final_url = target_url
    final_status = None
    final_set_cookie = []
    response_headers = {}
    http_error = None

    try:
        with opener.open(request, timeout=timeout) as response:
            final_url = response.geturl()
            final_status = response.status
            final_set_cookie = response.headers.get_all("Set-Cookie", []) or []
            response_headers = {k.lower(): v for k, v in response.headers.items()}
    except urllib.error.HTTPError as exc:
        # 4xx/5xx (and redirect overflow) responses: still audit any
        # Set-Cookie headers they carry.
        http_error = exc
        final_url = exc.geturl() or target_url
        final_status = exc.code
        if exc.headers is not None:
            final_set_cookie = exc.headers.get_all("Set-Cookie", []) or []
            response_headers = {k.lower(): v for k, v in exc.headers.items()}
    except urllib.error.URLError as exc:
        reason = exc.reason
        if isinstance(reason, socket.timeout):
            reason = "timed out after {} seconds".format(timeout)
        elif isinstance(reason, ssl.SSLError):
            reason = "TLS/SSL error: {}".format(reason)
        return {"target": target_url, "error": "could not connect to {}: {}".format(target_url, reason)}
    except (socket.timeout, TimeoutError):
        return {"target": target_url, "error": "request to {} timed out after {} seconds".format(target_url, timeout)}
    except ssl.SSLError as exc:
        return {"target": target_url, "error": "TLS/SSL error for {}: {}".format(target_url, exc)}
    except (http.client.HTTPException, ValueError, OSError) as exc:
        return {"target": target_url, "error": "failed to audit {}: {}".format(target_url, exc)}

    cookies = []
    for hop in recorder.redirects:
        for header in hop["set_cookie"]:
            cookies.append(parse_set_cookie(header, hop["url"], hop["status"]))
    for header in final_set_cookie:
        cookies.append(parse_set_cookie(header, final_url, final_status))

    warning_count = sum(len(ck["warnings"]) for ck in cookies)
    issue_count = sum(1 for ck in cookies if cookie_has_issues(ck))
    avg_score = round(sum(ck["score"] for ck in cookies) / len(cookies)) if cookies else None

    security_headers = []
    for name, purpose in ALWAYS_CHECK_SECURITY_HEADERS:
        value = response_headers.get(name)
        if value is not None:
            security_headers.append({"name": name, "present": True,
                                     "value": value[:160], "purpose": purpose})
        else:
            security_headers.append({"name": name, "present": False,
                                     "value": None, "purpose": purpose})

    result = {
        "target": target_url,
        "final_url": final_url,
        "http_status": final_status,
        "redirects": [
            {"status": hop["status"], "url": hop["url"], "location": hop["location"]}
            for hop in recorder.redirects
        ],
        "cookies": cookies,
        "security_headers": security_headers,
        "summary": {
            "total_cookies": len(cookies),
            "cookies_with_issues": issue_count,
            "cookies_clean": len(cookies) - issue_count,
            "warnings": warning_count,
            "average_score": avg_score,
            "overall_grade": grade_for_score(avg_score) if avg_score is not None else None,
        },
    }
    if http_error is not None:
        result["note"] = "server responded with HTTP {}; headers from this error response were still audited".format(http_error.code)
    return result


def audit_one(raw_target, timeout, max_redirects):
    url, error = normalize_target(raw_target)
    if error:
        return {"target": raw_target, "error": "invalid URL: {}".format(error)}
    return audit_url(url, timeout, max_redirects)


def aggregate_summary(results):
    audited = [r for r in results if "error" not in r]
    total_cookies = sum(r["summary"]["total_cookies"] for r in audited)
    total_issues = sum(r["summary"]["cookies_with_issues"] for r in audited)
    total_warnings = sum(r["summary"]["warnings"] for r in audited)
    scores = [ck["score"] for r in audited for ck in r["cookies"]]
    avg = round(sum(scores) / len(scores)) if scores else None
    return {
        "urls_audited": len(audited),
        "urls_failed": len(results) - len(audited),
        "total_cookies": total_cookies,
        "cookies_with_issues": total_issues,
        "warnings": total_warnings,
        "average_score": avg,
        "overall_grade": grade_for_score(avg) if avg is not None else None,
    }


def has_findings(results):
    return any(
        ("error" not in r) and (
            r["summary"]["cookies_with_issues"] > 0 or r["summary"]["warnings"] > 0
        )
        for r in results
    )


# ---------------------------------------------------------------------------
# Output: text
# ---------------------------------------------------------------------------

def _bool_mark(flag):
    return c("green", "present") if flag else c("red", "MISSING")


def _grade_mark(grade):
    color = {"A": "green", "B": "green", "C": "yellow", "D": "yellow", "F": "red"}.get(grade, "yellow")
    return c(color, grade)


def _print_security_headers(result):
    headers = result.get("security_headers") or []
    if not headers:
        return
    print()
    print(c("bold", "Response security headers") + c("grey", "  (final response — informational, not scored)"))
    for item in headers:
        if item["present"]:
            detail = item["value"]
            print("    {} {:<30} {}{}".format(c("green", "✓"), item["name"],
                                              c("grey", "present — "), c("grey", detail)))
        else:
            print("    {} {:<30} {}{}".format(c("yellow", "✗"), item["name"],
                                              c("yellow", "missing — "), c("grey", item["purpose"])))


def print_text_report(result):
    print()
    print(c("bold", "Audit report"))
    print(c("grey", "─" * 60))
    print("Target      : {}".format(result["target"]))
    print("Final URL   : {}".format(result["final_url"]))
    print("HTTP status : {}".format(result["http_status"]))
    if result["redirects"]:
        print("Redirects   : {} hop(s)".format(len(result["redirects"])))
        for i, hop in enumerate(result["redirects"], 1):
            print("              {}. HTTP {} {} -> {}".format(
                i, hop["status"], hop["url"], hop["location"]))
    else:
        print("Redirects   : none")
    if result.get("note"):
        print(c("yellow", "Note        : {}".format(result["note"])))

    _print_security_headers(result)
    print()

    cookies = result["cookies"]
    if not cookies:
        print(c("cyan", "No Set-Cookie headers were found in the response(s) from this server."))
        print()
        print("This can mean the site is not setting cookies for this path, or cookies")
        print("are set by JavaScript (document.cookie) instead of HTTP headers -- this")
        print("tool only audits Set-Cookie response headers.")
        return

    print(c("bold", "Found {} Set-Cookie header(s)".format(len(cookies))))
    print(c("grey", "Cookie values are never displayed or stored."))
    print()

    for i, ck in enumerate(cookies, 1):
        print(c("grey", "─" * 60))
        source = "final response" if ck["source_url"] == result["final_url"] and ck["source_status"] == result["http_status"] else "redirect response"
        print(c("bold", "[{}] {}".format(i, ck["name"])) + c("grey", "  (source: {}, HTTP {})".format(source, ck["source_status"]))
              + "   " + c("bold", "Score: {}/100  Grade: {}".format(ck["score"], ck["grade"])))
        print("    Secure:   {}".format(_bool_mark(ck["secure"])))
        print("    HttpOnly: {}".format(_bool_mark(ck["httponly"])))
        samesite = ck["samesite"]
        if samesite in ("Strict", "Lax", "None"):
            samesite_text = c("green", samesite) if samesite != "None" else c("yellow", samesite)
            print("    SameSite: {}".format(samesite_text))
        elif samesite == "missing":
            print("    SameSite: {}".format(c("yellow", "missing")))
        else:
            detail = " ({})".format(ck["samesite_detail"]) if ck.get("samesite_detail") else ""
            print("    SameSite: {}{}".format(c("red", "INVALID"), c("grey", detail)))

        path_text = ck["path"] if ck["path"] else c("grey", "(not set)")
        if ck["host_only"]:
            domain_text = c("green", "host-only (omitted)")
        else:
            domain_text = c("yellow", "Domain={} (shared with subdomains)".format(ck["domain"]))
        if ck["session_cookie"]:
            lifetime_text = "session (no Expires/Max-Age)"
        else:
            bits = []
            if ck["expires_present"]:
                bits.append("Expires")
            if ck["max_age"] is not None:
                bits.append("Max-Age={}".format(ck["max_age"]))
            lifetime_text = "persistent ({})".format(", ".join(bits) or "attribute set")
        print("    Path: {}    Domain: {}".format(path_text, domain_text))
        print("    Lifetime: {}    Partitioned: {}    Prefix: {}".format(
            lifetime_text,
            "yes" if ck["partitioned"] else "no",
            ck["prefix"] if ck["prefix"] else "none"))

        if ck["warnings"]:
            print("    Warnings:")
            for w in ck["warnings"]:
                print("      {} {}".format(c("yellow", "!"), w))
        else:
            print("    Warnings: none")

        print("    Recommendations:")
        for rec in ck["recommendations"]:
            print("      - {}".format(rec))
        print()

    s = result["summary"]
    print(c("grey", "─" * 60))
    print(c("bold", "Summary:"),
          "{} cookie(s) audited, {} clean, {} with issues, {} warning(s). "
          "Overall score: {}/100 (grade {}).".format(
              s["total_cookies"], s["cookies_clean"], s["cookies_with_issues"],
              s["warnings"], s["average_score"], s["overall_grade"]))


def print_compact_result(result):
    if "error" in result:
        print("{} {} — {}".format(c("red", "[ERROR]"), result.get("target", "?"), result["error"]))
        return
    s = result["summary"]
    grade = s["overall_grade"] if s["overall_grade"] else "N/A"
    status = c("green", "[OK]") if s["cookies_with_issues"] == 0 and s["warnings"] == 0 else c("yellow", "[ISSUES]")
    print("{} {} — HTTP {} — {} cookie(s), {} with issues, {} warning(s) — grade {}".format(
        status, result["target"], result["http_status"],
        s["total_cookies"], s["cookies_with_issues"], s["warnings"], grade))


def print_aggregate(results):
    agg = aggregate_summary(results)
    print(c("grey", "─" * 60))
    print(c("bold", "Batch summary:"),
          "{} URL(s) audited, {} failed — {} cookie(s), {} with issues, {} warning(s){}{}.".format(
              agg["urls_audited"], agg["urls_failed"],
              agg["total_cookies"], agg["cookies_with_issues"], agg["warnings"],
              " — average score {}/100 (grade {})".format(agg["average_score"], agg["overall_grade"]) if agg["average_score"] is not None else "",
              ""))


# ---------------------------------------------------------------------------
# Output: JSON
# ---------------------------------------------------------------------------

def build_json_report(result):
    report = {
        "tool": __tool_name__,
        "version": __version__,
        "target": result["target"],
        "final_url": result["final_url"],
        "http_status": result["http_status"],
        "redirects": result["redirects"],
        "security_headers": result.get("security_headers", []),
        "cookies": [
            {
                "name": ck["name"],
                "source_url": ck["source_url"],
                "source_status": ck["source_status"],
                "secure": "present" if ck["secure"] else "missing",
                "httponly": "present" if ck["httponly"] else "missing",
                "samesite": ck["samesite"],
                "samesite_detail": ck["samesite_detail"],
                "path": ck["path"],
                "domain": ck["domain"],
                "host_only": ck["host_only"],
                "partitioned": ck["partitioned"],
                "session_cookie": ck["session_cookie"],
                "expires_present": ck["expires_present"],
                "max_age": ck["max_age"],
                "prefix": ck["prefix"],
                "score": ck["score"],
                "grade": ck["grade"],
                "warnings": ck["warnings"],
                "recommendations": ck["recommendations"],
            }
            for ck in result["cookies"]
        ],
        "summary": result["summary"],
    }
    if result.get("note"):
        report["note"] = result["note"]
    if not result["cookies"]:
        report["message"] = "No Set-Cookie headers were found in the response(s) from this server."
    return report


def build_json_payload(results):
    if len(results) == 1:
        only = results[0]
        if "error" in only:
            return {"tool": __tool_name__, "version": __version__, "error": only["error"], "target": only["target"]}
        return build_json_report(only)
    reports = []
    for r in results:
        if "error" in r:
            reports.append({"target": r["target"], "error": r["error"]})
        else:
            reports.append(build_json_report(r))
    return {
        "tool": __tool_name__,
        "version": __version__,
        "batch": True,
        "results": reports,
        "aggregate": aggregate_summary(results),
    }


# ---------------------------------------------------------------------------
# Output: CSV
# ---------------------------------------------------------------------------

def render_csv(results):
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow([
        "target", "source_url", "source_status", "cookie_name",
        "secure", "httponly", "samesite", "samesite_detail",
        "path", "domain", "host_only", "session_cookie", "partitioned", "prefix",
        "score", "grade", "warnings", "recommendations",
    ])
    for result in results:
        if "error" in result:
            writer.writerow([result.get("target", ""), "", "", "", "", "", "", "", "", "",
                             "", "", "", "", "", "", "", "ERROR: " + result["error"]])
            continue
        for ck in result["cookies"]:
            writer.writerow([
                result["target"], ck["source_url"], ck["source_status"], ck["name"],
                "present" if ck["secure"] else "missing",
                "present" if ck["httponly"] else "missing",
                ck["samesite"], ck["samesite_detail"] or "",
                ck["path"] or "", ck["domain"] or "",
                "yes" if ck["host_only"] else "no",
                "yes" if ck["session_cookie"] else "no",
                "yes" if ck["partitioned"] else "no",
                ck["prefix"] or "",
                ck["score"], ck["grade"],
                " | ".join(ck["warnings"]),
                " | ".join(ck["recommendations"]),
            ])
    return buffer.getvalue()


# ---------------------------------------------------------------------------
# Output: HTML
# ---------------------------------------------------------------------------

_SECURE_STATES = {"A": "good", "B": "good", "C": "warn", "D": "warn", "F": "bad"}


def _esc(value):
    return html.escape(str(value), quote=True)


def _http_status_html(result):
    parts = ['<div class="panel"><h2>Audit summary</h2><table class="meta"><tbody>']
    rows = [
        ("Target", _esc(result["target"])),
        ("Final URL", _esc(result["final_url"])),
        ("HTTP status", _esc(result["http_status"])),
        ("Redirects", _esc("{} hop(s)".format(len(result["redirects"])) if result["redirects"] else "none")),
    ]
    if result.get("note"):
        rows.append(("Note", _esc(result["note"])))
    s = result["summary"]
    rows.append(("Cookies audited", _esc(s["total_cookies"])))
    rows.append(("With issues", _esc(s["cookies_with_issues"])))
    rows.append(("Warnings", _esc(s["warnings"])))
    if s["average_score"] is not None:
        rows.append(("Overall score", "{}/100 — grade {}".format(
            _esc(s["average_score"]), _esc(s["overall_grade"]))))
    else:
        rows.append(("Overall score", "N/A (no cookies)"))
    for key, value in rows:
        parts.append('<tr><th>{}</th><td>{}</td></tr>'.format(_esc(key), value))
    parts.append("</tbody></table></div>")
    return "\n".join(parts)


def _security_headers_html(result):
    headers = result.get("security_headers") or []
    if not headers:
        return ""
    parts = ['<div class="panel"><h3>Response security headers <span class="muted">(informational)</span></h3><table class="headers"><thead><tr><th>Header</th><th>Status</th><th>Value / purpose</th></tr></thead><tbody>']
    for item in headers:
        if item["present"]:
            status = '<span class="badge good">present</span>'
            detail = _esc(item["value"])
        else:
            status = '<span class="badge bad">missing</span>'
            detail = _esc(item["purpose"])
        parts.append("<tr><td><code>{}</code></td><td>{}</td><td>{}</td></tr>".format(
            _esc(item["name"]), status, detail))
    parts.append("</tbody></table></div>")
    return "\n".join(parts)


def _cookie_card_html(index, ck):
    grade_cls = _SECURE_STATES.get(ck["grade"], "warn")

    def badge(flag):
        return '<span class="badge good">present</span>' if flag else '<span class="badge bad">MISSING</span>'

    samesite = ck["samesite"]
    if samesite in ("Strict", "Lax"):
        samesite_html = '<span class="badge good">{}</span>'.format(_esc(samesite))
    elif samesite == "None":
        samesite_html = '<span class="badge warn">None</span>'
    elif samesite == "missing":
        samesite_html = '<span class="badge warn">missing</span>'
    else:
        samesite_html = '<span class="badge bad">INVALID</span>'

    domain_text = "host-only" if ck["host_only"] else "Domain={} (subdomains)".format(_esc(ck["domain"]))
    if ck["session_cookie"]:
        lifetime = "session cookie"
    else:
        bits = []
        if ck["expires_present"]:
            bits.append("Expires")
        if ck["max_age"] is not None:
            bits.append("Max-Age={}".format(_esc(ck["max_age"])))
        lifetime = "persistent ({})".format(", ".join(bits) or "attribute set")

    warnings_html = "".join("<li>{}</li>".format(_esc(w)) for w in ck["warnings"]) or "<li>none</li>"
    recs_html = "".join("<li>{}</li>".format(_esc(r)) for r in ck["recommendations"])

    return """<div class="cookie">
  <div class="cookie-head">
    <h3>[{index}] {name}</h3>
    <div class="score {grade_cls}"><span class="score-num">{score}</span><span class="score-max">/100</span><span class="grade">{grade}</span></div>
  </div>
  <div class="cookie-meta">source: {source} · HTTP {status}</div>
  <div class="attr-grid">
    <div class="attr"><span class="attr-label">Secure</span>{secure_badge}</div>
    <div class="attr"><span class="attr-label">HttpOnly</span>{httponly_badge}</div>
    <div class="attr"><span class="attr-label">SameSite</span>{samesite_html}</div>
    <div class="attr"><span class="attr-label">Path</span><span class="attr-value">{path}</span></div>
    <div class="attr"><span class="attr-label">Domain</span><span class="attr-value">{domain}</span></div>
    <div class="attr"><span class="attr-label">Lifetime</span><span class="attr-value">{lifetime}</span></div>
    <div class="attr"><span class="attr-label">Partitioned</span><span class="attr-value">{partitioned}</span></div>
    <div class="attr"><span class="attr-label">Prefix</span><span class="attr-value">{prefix}</span></div>
  </div>
  <div class="cookie-cols">
    <div><h4>Warnings</h4><ul>{warnings}</ul></div>
    <div><h4>Recommendations</h4><ul>{recs}</ul></div>
  </div>
</div>""".format(
        index=index,
        name=_esc(ck["name"]),
        grade_cls=grade_cls,
        score=_esc(ck["score"]),
        grade=_esc(ck["grade"]),
        source=_esc(ck["source_url"]),
        status=_esc(ck["source_status"]),
        secure_badge=badge(ck["secure"]),
        httponly_badge=badge(ck["httponly"]),
        samesite_html=samesite_html,
        path=_esc(ck["path"]) if ck["path"] else "(not set)",
        domain=domain_text,
        lifetime=lifetime,
        partitioned="yes" if ck["partitioned"] else "no",
        prefix=_esc(ck["prefix"]) if ck["prefix"] else "none",
        warnings=warnings_html,
        recs=recs_html,
    )


def render_html(results):
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    aggregate = aggregate_summary(results)

    sections = []
    if len(results) > 1:
        sections.append(
            '<div class="panel aggregate"><h2>Batch summary</h2><p>{audited} URL(s) audited, '
            '{failed} failed — {cookies} cookie(s), {issues} with issues, '
            '{warnings} warning(s){score}.</p></div>'.format(
                audited=aggregate["urls_audited"], failed=aggregate["urls_failed"],
                cookies=aggregate["total_cookies"], issues=aggregate["cookies_with_issues"],
                warnings=aggregate["warnings"],
                score=" — average score {}/100 (grade {})".format(
                    aggregate["average_score"], aggregate["overall_grade"])
                if aggregate["average_score"] is not None else ""))

    for result in results:
        if "error" in result:
            sections.append('<div class="panel error"><h2>{}</h2><p>ERROR: {}</p></div>'.format(
                _esc(result.get("target", "?")), _esc(result["error"])))
            continue
        parts = ['<section class="result"><h1>{}</h1>'.format(_esc(result["target"]))]
        parts.append(_http_status_html(result))
        parts.append(_security_headers_html(result))
        if not result["cookies"]:
            parts.append('<div class="panel"><h3>No cookies</h3><p>No Set-Cookie headers were '
                         'found in the response(s). Cookies set via JavaScript '
                         '(document.cookie) are out of scope for this tool.</p></div>')
        else:
            parts.append('<p class="muted">Found {} Set-Cookie header(s). '
                         'Cookie values are never displayed or stored.</p>'.format(len(result["cookies"])))
            for i, ck in enumerate(result["cookies"], 1):
                parts.append(_cookie_card_html(i, ck))
        parts.append('</section>')
        sections.append("\n".join(parts))

    body = "\n".join(sections)
    return """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Cookie Security Auditor — Report</title>
<style>
  :root {{ color-scheme: dark; }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: 'Segoe UI', system-ui, -apple-system, sans-serif;
         background: #0b1220; color: #dbe4f0; line-height: 1.5; }}
  header.masthead {{ display: flex; align-items: center; gap: 1.5rem; padding: 1.5rem 2rem;
         background: #101827; border-bottom: 2px solid #38bdf8; }}
  header.masthead h1 {{ margin: 0; font-size: 1.6rem; color: #f8fafc; }}
  header.masthead p {{ margin: .15rem 0 0; color: #7dd3fc; font-size: .85rem; }}
  main {{ max-width: 1080px; margin: 0 auto; padding: 1.5rem; }}
  .panel {{ background: #111c2e; border: 1px solid #1f3a5f; border-radius: 10px;
           padding: 1rem 1.25rem; margin: 1rem 0; }}
  .panel h2, .panel h3 {{ margin: .1rem 0 .6rem; color: #e2e8f0; }}
  .aggregate p {{ margin: .2rem 0; }}
  .meta th {{ text-align: left; color: #7dd3fc; padding: .15rem 1.25rem .15rem 0; vertical-align: top; }}
  .meta td {{ color: #e2e8f0; word-break: break-all; }}
  .headers {{ width: 100%; border-collapse: collapse; }}
  .headers th, .headers td {{ text-align: left; padding: .3rem .5rem; border-bottom: 1px solid #1f3a5f; }}
  .muted {{ color: #8aa0b8; font-size: .85rem; }}
  .cookie {{ background: #131f33; border: 1px solid #24405f; border-radius: 10px;
            margin: 1rem 0; padding: 1rem 1.25rem; }}
  .cookie-head {{ display: flex; justify-content: space-between; align-items: center; gap: 1rem; flex-wrap: wrap; }}
  .cookie-head h3 {{ margin: 0; color: #f1f5f9; }}
  .cookie-meta {{ color: #8aa0b8; font-size: .8rem; margin: .3rem 0 .75rem; word-break: break-all; }}
  .score {{ display: flex; align-items: baseline; gap: .3rem; padding: .25rem .75rem;
           border-radius: 8px; border: 1px solid; }}
  .score.good {{ color: #4ade80; border-color: #4ade80; }}
  .score.warn {{ color: #facc15; border-color: #facc15; }}
  .score.bad {{ color: #f87171; border-color: #f87171; }}
  .score-num {{ font-size: 1.4rem; font-weight: 700; }}
  .score-max {{ font-size: .8rem; opacity: .8; }}
  .grade {{ font-weight: 700; margin-left: .4rem; }}
  .attr-grid {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(220px, 1fr)); gap: .4rem; }}
  .attr {{ background: #0e1728; border-radius: 6px; padding: .35rem .6rem; }}
  .attr-label {{ display: block; font-size: .68rem; text-transform: uppercase; color: #7dd3fc; letter-spacing: .05em; }}
  .attr-value {{ color: #e2e8f0; }}
  .badge {{ display: inline-block; padding: .05rem .5rem; border-radius: 999px; font-size: .8rem; font-weight: 600; }}
  .badge.good {{ background: #052e16; color: #4ade80; border: 1px solid #16a34a; }}
  .badge.warn {{ background: #2f2103; color: #facc15; border: 1px solid #ca8a04; }}
  .badge.bad {{ background: #2f0b0b; color: #f87171; border: 1px solid #dc2626; }}
  .cookie-cols {{ display: grid; grid-template-columns: 1fr 1fr; gap: 1rem; margin-top: .75rem; }}
  @media (max-width: 720px) {{ .cookie-cols {{ grid-template-columns: 1fr; }} }}
  .cookie-cols h4 {{ margin: .2rem 0 .3rem; color: #cbd5e1; font-size: .85rem; text-transform: uppercase; letter-spacing: .05em; }}
  .cookie-cols ul {{ margin: 0; padding-left: 1.1rem; }}
  footer {{ padding: 1.5rem 2rem 2.5rem; color: #64748b; font-size: .8rem; border-top: 1px solid #1f3a5f; }}
  footer a {{ color: #38bdf8; }}
  .error {{ border-color: #dc2626; }}
</style>
</head>
<body>
<header class="masthead">
  {logo}
  <div>
    <h1>Cookie Security Auditor</h1>
    <p>GitHub: github.com/mrdineshpathro &nbsp;·&nbsp; Report generated {generated}</p>
  </div>
</header>
<main>
{body}
</main>
<footer>
  Cookie Security Auditor v{version} — generated {generated}. Cookie values are never displayed or stored.<br>
  For authorized security testing only. Only the URL(s) you supply are contacted.<br>
  <a href="https://github.com/mrdineshpathro">GitHub</a> ·
  <a href="https://www.instagram.com/mr_dineshpatro">Instagram</a> ·
  <a href="https://buymeacoffee.com/mrdineshpatro">Support on Buy Me a Coffee</a>
</footer>
</body>
</html>
""".format(logo=INLINE_LOGO_SVG, generated=generated, body=body, version=_esc(__version__))


# ---------------------------------------------------------------------------
# Output dispatch
# ---------------------------------------------------------------------------

def render_text_full(results):
    import contextlib

    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        if len(results) == 1:
            only = results[0]
            if "error" in only:
                print_compact_result(only)
            else:
                print_text_report(only)
        else:
            for r in results:
                print_compact_result(r)
            print_aggregate(results)
    return out.getvalue()


def write_output_file(path, results):
    ext = os.path.splitext(path)[1].lower()
    if ext == ".html":
        content = render_html(results)
    elif ext == ".csv":
        content = render_csv(results)
    elif ext == ".json":
        content = json.dumps(build_json_payload(results), indent=2)
    else:  # .txt / .md / unknown extensions get the plain text report
        content = render_text_full(results)
    try:
        with open(path, "w", encoding="utf-8", newline="") as handle:
            handle.write(content)
    except OSError as exc:
        return None, "could not write output file {}: {}".format(path, exc)
    return ext.lstrip(".") or "txt", None


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def build_arg_parser():
    parser = argparse.ArgumentParser(
        prog="cookie-auditor",
        description="Audit the Set-Cookie headers returned by a URL and report "
                    "whether each cookie sets Secure, HttpOnly and SameSite. "
                    "Redirect responses are followed and their Set-Cookie "
                    "headers are audited too. Cookie values are never shown "
                    "or stored. For authorized testing only.",
        epilog="examples:\n"
               "  cookie-auditor https://example.com\n"
               "  cookie-auditor --json https://example.com\n"
               "  cookie-auditor --file urls.txt --threads 16 --output report.html\n"
               "  cookie-auditor --fail-on-findings https://example.com   (CI mode)\n\n"
               "Exit codes: 0 = audit completed, 1 = audit failed (network/URL/output error), "
               "2 = usage error, 3 = findings present (only with --fail-on-findings).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("url", nargs="?",
                        help="the target URL to audit (http:// or https://). "
                             "A bare host is treated as https://")
    parser.add_argument("--file", metavar="FILE",
                        help="audit every URL listed in FILE (one per line; blank lines and "
                             "lines starting with # are ignored)")
    parser.add_argument("--threads", type=int, default=8, metavar="N",
                        help="concurrent workers for --file batch mode (default: 8)")
    parser.add_argument("--max-redirects", type=int, default=10, metavar="N",
                        help="maximum number of redirects to follow (default: 10; "
                             "0 audits the redirect response without following it)")
    parser.add_argument("--timeout", type=float, default=10.0, metavar="SECONDS",
                        help="network timeout in seconds (default: 10.0)")
    parser.add_argument("--json", action="store_true", dest="json_output",
                        help="emit the audit report as JSON instead of text "
                             "(banner goes to stderr in this mode)")
    parser.add_argument("--output", metavar="PATH",
                        help="also write the report to PATH; format is inferred from the "
                             "extension: .html, .csv, .json or anything else for plain text")
    parser.add_argument("--quiet", action="store_true",
                        help="suppress the banner and per-cookie details; print one "
                             "compact line per URL plus an aggregate summary")
    parser.add_argument("--fail-on-findings", action="store_true",
                        help="exit with code 3 when any cookie has issues or warnings "
                             "(useful in CI/CD pipelines)")
    parser.add_argument("--version", action="version", version="{} {}".format(__tool_name__, __version__))
    return parser


def main(argv=None):
    global _USE_COLOR

    parser = build_arg_parser()
    args = parser.parse_args(argv)

    _USE_COLOR = (not args.json_output) and (not args.quiet) and sys.stdout.isatty()

    # Exactly one of: positional URL or --file
    if bool(args.url) == bool(args.file):
        parser.error("provide exactly one of a URL argument or --file FILE")

    if args.timeout <= 0:
        parser.error("--timeout must be greater than 0 seconds")
    if args.threads < 1:
        parser.error("--threads must be at least 1")
    if args.max_redirects < 0:
        parser.error("--max-redirects cannot be negative")

    # The banner is shown whenever the program starts. In JSON mode it goes
    # to stderr so stdout stays valid, machine-parseable JSON. Quiet mode
    # suppresses it entirely.
    if not args.quiet:
        banner_stream = sys.stderr if args.json_output else sys.stdout
        print(BANNER, file=banner_stream)

    # Gather the raw targets
    if args.file:
        raw_targets, error = read_url_file(args.file)
        if error:
            message = error
            if args.json_output:
                print(json.dumps({"tool": __tool_name__, "version": __version__, "error": message}))
            else:
                print(c("red", "Error:"), message, file=sys.stderr)
            return 1
    else:
        raw_targets = [args.url]

    # Audit (in parallel for batch mode)
    if len(raw_targets) > 1:
        with ThreadPoolExecutor(max_workers=args.threads) as pool:
            results = list(pool.map(
                lambda raw: audit_one(raw, args.timeout, args.max_redirects), raw_targets))
    else:
        results = [audit_one(raw_targets[0], args.timeout, args.max_redirects)]

    hard_errors = [r for r in results if "error" in r]

    # Console output
    batch = len(results) > 1
    if args.json_output:
        print(json.dumps(build_json_payload(results), indent=2))
    elif args.quiet:
        for r in results:
            print_compact_result(r)
        if batch:
            print_aggregate(results)
    else:
        if batch:
            for r in results:
                print_compact_result(r)
            print_aggregate(results)
            print(c("grey", "(batch mode prints one line per URL; run single-URL mode for the full per-cookie report)"))
        else:
            only = results[0]
            if "error" in only:
                print(c("red", "Error:"), only["error"], file=sys.stderr)
            else:
                print_text_report(only)

    # File output
    if args.output:
        fmt, error = write_output_file(args.output, results)
        if error:
            if args.json_output:
                print(json.dumps({"error": error}), file=sys.stderr)
            else:
                print(c("red", "Error:"), error, file=sys.stderr)
            return 1
        print(c("grey", "Report written to {} ({} format)".format(args.output, fmt)), file=sys.stderr)

    # Exit code
    if hard_errors:
        return 1
    if args.fail_on_findings and has_findings(results):
        if not args.json_output:
            print(c("yellow", "Findings present -- exiting with code 3 (--fail-on-findings)."), file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
