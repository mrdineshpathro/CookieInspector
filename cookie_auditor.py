#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Cookie Security Auditor
=======================

Audit the cookies set by a website and report whether each cookie carries
the ``Secure``, ``HttpOnly`` and ``SameSite`` attributes, among others.

* Accepts a URL argument, or an interactive terminal menu when run without
  arguments (or with ``-i``).
* Inspects every ``Set-Cookie`` header, including headers returned by
  intermediate redirect responses (301/302/303/307/308) and by error
  responses (4xx/5xx).
* Never splits a header on commas, so ``Expires`` dates containing commas
  are parsed correctly.
* Cookie *values* are never displayed, logged, exported or stored -- only
  the cookie *name* and its attributes are examined.
* Findings are split into **definite problems** (browser-rejected or
  spec-violating cookies) and **context-dependent recommendations**.
* Cross-host redirects are clearly flagged *before* they are followed;
  ``--same-host-only`` refuses to follow them at all, and the interactive
  menu asks for confirmation.
* Uses only the Python 3 standard library. No external dependencies.
* Audits only the supplied URL(s). It does not scan other hosts, crawl,
  or attempt to bypass authentication or any security control.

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
import re
import shlex
import socket
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

__version__ = "1.2.0"
__tool_name__ = "Cookie Security Auditor"
USER_AGENT = "CookieSecurityAuditor/{} (+https://github.com/mrdineshpathro)".format(__version__)

BANNER = """Cookie Security Auditor
GitHub: https://github.com/mrdineshpathro
Instagram: https://www.instagram.com/mr_dineshpatro
Support: https://buymeacoffee.com/mrdineshpathro"""

ONE_YEAR_SECONDS = 365 * 24 * 3600
ONE_DAY_SECONDS = 24 * 3600

# Grade thresholds for the per-cookie / overall score (0-100).
GRADE_BANDS = ((90, "A"), (75, "B"), (60, "C"), (40, "D"), (0, "F"))

DEFAULT_HEADERS = {
    "User-Agent": USER_AGENT,
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
    "Connection": "close",
}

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
# Small styling helper (ANSI colours; disabled with --no-color / NO_COLOR)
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


def set_color(enabled):
    global _USE_COLOR
    _USE_COLOR = bool(enabled)


def grade_for_score(score):
    for threshold, letter in GRADE_BANDS:
        if score >= threshold:
            return letter
    return "F"


def origin_of(url):
    """Return a comparable (scheme, host, port) tuple for a URL."""
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError:
        return ("", "", 0)
    port = parsed.port
    if port is None:
        port = 443 if (parsed.scheme or "").lower() == "https" else 80
    return ((parsed.scheme or "").lower(), (parsed.hostname or "").lower().rstrip("."), port)


def cross_host_reason(from_url, to_url):
    """Classify how *to_url* differs from *from_url*.

    Returns None when it is the same host, otherwise one of
    'cross-host', 'scheme-change', 'port-change'.
    """
    s1, h1, p1 = origin_of(from_url)
    s2, h2, p2 = origin_of(to_url)
    if h1 != h2:
        return "cross-host"
    if s1 != s2:
        return "scheme-change"
    if p1 != p2:
        return "port-change"
    return None


# ---------------------------------------------------------------------------
# Redirect recorder: captures Set-Cookie headers, flags cross-host hops
# ---------------------------------------------------------------------------

class CookieRedirectRecorder(urllib.request.HTTPRedirectHandler):
    """HTTPRedirectHandler that records Set-Cookie headers of redirect
    responses before they are followed, classifies cross-host hops, and lets
    a policy callback decide whether a cross-host redirect may be followed.

    ``max_redirects`` caps how many redirects may be followed (0 audits the
    30x response without following it).

    ``on_cross_host`` is called *before* following any hop that is not
    same-host; it receives (from_url, to_url, kind) and must return True to
    follow or False to stop the chain.
    """

    def __init__(self, max_redirects=10, on_cross_host=None):
        super().__init__()
        self.max_redirects = max_redirects
        self.on_cross_host = on_cross_host
        self.redirects = []        # list of {status, url, location, set_cookie, kind}
        self.stop_reason = None    # why the chain stopped early (if it did)

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if len(self.redirects) >= self.max_redirects:
            self.stop_reason = "stopped after {} redirect(s) (--max-redirects)".format(self.max_redirects)
            raise urllib.error.HTTPError(req.full_url, code, self.stop_reason, headers, fp)

        reason = cross_host_reason(req.full_url, newurl)
        follow = True
        if reason == "cross-host":
            if self.on_cross_host is not None:
                follow = bool(self.on_cross_host(req.full_url, newurl, reason))
            if not follow:
                self.stop_reason = (
                    "redirect not followed: it points to a different host "
                    "({} -> {})".format(req.full_url, newurl))
                raise urllib.error.HTTPError(req.full_url, code, self.stop_reason, headers, fp)
        elif reason in ("scheme-change", "port-change"):
            if self.on_cross_host is not None:
                self.on_cross_host(req.full_url, newurl, reason)

        self.redirects.append({
            "status": code,
            "url": req.full_url,
            "location": newurl,
            "set_cookie": headers.get_all("Set-Cookie", []) or [],
            "kind": reason or "same-host",
        })
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def make_cross_host_policy(policy):
    """Build an on_cross_host callback.

    policy: 'warn-follow' (warn, then follow — default),
            'ask'         (warn, ask the user; follow only on explicit yes),
            'block'       (warn, refuse to follow).
    """
    def handler(from_url, to_url, kind):
        if kind == "cross-host":
            print("WARNING: redirect points to a DIFFERENT host:\n"
                  "         {} -> {}\n"
                  "         Only the supplied URL's own redirect chain is contacted; "
                  "no other hosts are scanned.".format(from_url, to_url),
                  file=sys.stderr)
            if policy == "block":
                print("         Not following it (--same-host-only).", file=sys.stderr)
                return False
            if policy == "ask":
                try:
                    answer = input("         Follow this cross-host redirect? [y/N] ").strip().lower()
                except EOFError:
                    answer = "n"
                if answer in ("y", "yes"):
                    print("         Following it (single hop of the user-requested chain).", file=sys.stderr)
                    return True
                print("         Not following it; the redirect response itself is still audited.", file=sys.stderr)
                return False
            return True
        # scheme-change / port-change: same host, just note it
        print("note: redirect changes {} for the same host: {} -> {}".format(kind, from_url, to_url),
              file=sys.stderr)
        return True

    return handler


# ---------------------------------------------------------------------------
# Cookie parsing (values are deliberately discarded)
# ---------------------------------------------------------------------------

SAMESITE_LABELS = {"strict": "Strict", "lax": "Lax", "none": "None"}
_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")
# A comma directly after an expires= value marks an IMF-fixdate, not a
# cookie boundary. Mask those commas before looking for combined cookies.
_EXPIRES_SEGMENT_RE = re.compile(r"(?is)expires\s*=[^;]*")
_COMBINED_COOKIE_RE = re.compile(r"(?i),\s*[A-Za-z0-9!#$%&'*+.^_`|~-]+\s*=")


def _mask_expires_commas(header):
    return _EXPIRES_SEGMENT_RE.sub(lambda m: m.group(0).replace(",", "\x00"), header)


def _parse_expires(raw):
    """Parse an Expires attribute into an aware datetime, or None if invalid."""
    if raw is None or raw is True:
        return None, "missing"
    text = str(raw).strip()
    try:
        parsed = parsedate_to_datetime(text)
    except (TypeError, ValueError, OverflowError):
        return None, "invalid"
    if parsed is None:
        return None, "invalid"
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc), "ok"


def _new_finding(severity, title, detail, fix, points=0):
    return {"severity": severity, "title": title, "detail": detail, "fix": fix, "points": points}


def analyze_domain(domain, host):
    """Analyse a Domain attribute against the host that set the cookie.

    Returns a list of findings (issue = browser rejects/violation,
    context = shared wider than needed, 0 points for pure notes).
    """
    findings = []
    if not host:
        return findings
    norm = domain.lstrip(".").rstrip(".").lower()
    if not norm:
        findings.append(_new_finding(
            "issue", "Empty Domain attribute",
            "The Domain attribute has no value; browsers reject the cookie.",
            "Remove the Domain attribute entirely (host-only cookie) or set it to the registered domain.",
            15))
        return findings
    if "." not in norm:
        findings.append(_new_finding(
            "issue", "Domain '{}' is a single label".format(norm),
            "A Domain with no dot (e.g. a bare TLD like 'com') is rejected by modern browsers; "
            "public-suffix cookies are never allowed.",
            "Remove Domain (recommended) or use your registered domain, e.g. example.com.",
            15))
        return findings
    if not _DOMAIN_RE.match(norm):
        findings.append(_new_finding(
            "issue", "Domain '{}' contains invalid characters".format(norm),
            "The value is not a syntactically valid DNS name; browsers will reject the cookie.",
            "Use a valid ASCII DNS name (or omit Domain for a host-only cookie).",
            15))
        return findings
    covers = host == norm or host.endswith("." + norm)
    if not covers:
        findings.append(_new_finding(
            "issue", "Domain '{}' does not cover host '{}'".format(norm, host),
            "A server may only set Domain to itself or a parent domain of its own host. "
            "Browsers reject cookies whose Domain does not domain-match the setting host, "
            "so this cookie will simply never be stored.",
            "Set Domain to {} (or drop Domain for a host-only cookie).".format(host),
            15))
        return findings
    if norm != host:
        findings.append(_new_finding(
            "context", "Domain '{}' is broader than host '{}'".format(norm, host),
            "Every subdomain of {} will receive this cookie. That is sometimes intended "
            "(SSO across subdomains) but widens the blast radius of a stolen or leaked cookie.".format(norm),
            "Omit Domain so the cookie is host-only, unless cross-subdomain sharing is required.",
            5))
    return findings


def analyze_path(path):
    """Context notes for the Path attribute (0-point findings)."""
    if path is None:
        return [_new_finding(
            "context", "No Path attribute",
            "Per RFC 6265 the cookie is scoped to the request's directory (the 'directory' of the URL path). "
            "That is narrower than Path=/ but also rarely conscious.",
            "Set Path=/ explicitly if the cookie is needed host-wide, or a narrow prefix such as /app if it is not.",
            0)]
    if path == "/":
        return [_new_finding(
            "context", "Path=/ is the broadest path scope",
            "The cookie is sent with every request to this host, including static assets and unrelated endpoints. "
            "That is the norm for session cookies, but it is flagged because 'potentially broad path scopes' were requested.",
            "If the cookie is only needed for a subtree (e.g. /app), set Path=/app instead.",
            0)]
    return []


def parse_set_cookie(header, source_url, source_status):
    """Parse one Set-Cookie header into an audit record.

    The cookie value is never copied out of the first segment -- it is
    dropped on the floor so it cannot leak into output, logs or reports.
    Findings are split into definite 'issue' findings and context-dependent
    'context' recommendations; each finding carries its score deduction.
    """
    try:
        return _parse_set_cookie_inner(header, source_url, source_status)
    except Exception as exc:  # never let a malformed header crash the audit
        # Note: exc text may embed the header, so do NOT include it verbatim.
        return {
            "name": "(unparseable Set-Cookie header)",
            "source_url": source_url,
            "source_status": source_status,
            "secure": False, "httponly": False,
            "samesite": "missing", "samesite_detail": "unparseable header",
            "path": None, "domain": None, "host_only": True,
            "partitioned": False, "session_cookie": True,
            "expires_present": False, "expires_date": None, "max_age": None,
            "prefix": None, "malformed": True,
            "score": 0, "grade": "F",
            "findings": [_new_finding(
                "issue", "Malformed Set-Cookie header",
                "The header could not be parsed ({}). Browsers will reject the cookie.".format(type(exc).__name__),
                "Fix the server's Set-Cookie output to comply with RFC 6265.", 100)],
            "deductions": [{"label": "malformed header", "points": 100}],
            "warnings": ["Malformed Set-Cookie header"],
            "recommendations": [],
        }


def _parse_set_cookie_inner(header, source_url, source_status):
    segments = header.split(";")
    first = segments[0].strip()

    if "=" in first:
        name = first.split("=", 1)[0].strip()
    else:
        name = first.strip()
    name = name if name else "(unnamed-cookie)"
    # NOTE: everything after the '=' in `first` is the cookie value and is
    # intentionally discarded here.

    host = ""
    try:
        host = (urllib.parse.urlsplit(source_url).hostname or "").lower()
    except ValueError:
        host = ""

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
    expires_raw = attrs.get("expires")
    expires_dt, expires_state = _parse_expires(expires_raw if expires_present else None)
    expires_date = expires_dt.strftime("%Y-%m-%d") if expires_dt else None

    max_age_raw = attrs.get("max-age")
    max_age = None
    max_age_state = "absent"
    if max_age_raw is not None:
        if max_age_raw is True:
            max_age_state = "invalid"
        else:
            try:
                max_age = int(str(max_age_raw).strip())
                max_age_state = "ok" if max_age >= 0 else "negative"
            except ValueError:
                max_age_state = "invalid"
    session_cookie = not expires_present and max_age_state == "absent"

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

    findings = []
    add = findings.append

    # --- definite problems (issue) ---------------------------------------
    if samesite == "None" and not secure:
        add(_new_finding(
            "issue", "SameSite=None without Secure",
            "Browsers reject (or ignore) SameSite=None cookies that are not also Secure, "
            "and the cookie would be sent cross-site over plain HTTP.",
            "Add the Secure attribute, or switch SameSite to Lax/Strict if cross-site sending is not required.",
            20))
    if samesite == "invalid":
        add(_new_finding(
            "issue", "Invalid SameSite value ({})".format(samesite_detail or "unknown"),
            "Browsers do not recognise the value and treat the cookie as having no SameSite policy, "
            "leaving it unprotected from cross-site requests.",
            "Set SameSite to exactly one of: Strict, Lax or None (case-insensitive).",
            15))
    if partitioned and not secure:
        add(_new_finding(
            "issue", "Partitioned (CHIPS) cookie without Secure",
            "Partitioned cookies must also set Secure; browsers ignore the Partitioned attribute otherwise.",
            "Add Secure alongside Partitioned.",
            10))
    if max_age_state == "invalid":
        add(_new_finding(
            "issue", "Max-Age is not a valid integer",
            "RFC 6265 requires Max-Age to be an integer number of seconds. Browsers ignore the cookie "
            "when the value is invalid, so it will never be stored.",
            "Set Max-Age to an integer number of seconds, e.g. Max-Age=3600.",
            5))
    elif max_age_state == "negative":
        add(_new_finding(
            "issue", "Max-Age is negative ({} seconds)".format(max_age),
            "A negative Max-Age makes the cookie expire immediately; RFC 6265 forbids it. "
            "Anything you meant to keep for a session will never stick.",
            "Use a positive integer, or omit Max-Age for a session cookie.",
            5))
    if expires_present and expires_state == "invalid":
        add(_new_finding(
            "issue", "Expires date cannot be parsed ({!r})".format(str(expires_raw)[:40]),
            "The Expires attribute is not a valid HTTP-date, so browsers reject or ignore the cookie.",
            "Use an IMF-fixdate such as: Expires=Wed, 21 Oct 2026 07:28:00 GMT.",
            5))

    if domain:
        findings.extend(analyze_domain(domain, host))

    # __Host- / __Secure- prefix validation (browsers enforce these strictly)
    lowered = name.lower()
    prefix = None
    if lowered.startswith("__host-"):
        prefix = "__Host-"
    elif lowered.startswith("__secure-"):
        prefix = "__Secure-"

    if prefix == "__Host-":
        if not secure:
            add(_new_finding(
                "issue", "__Host- prefix requires Secure",
                "Browsers REJECT __Host- cookies that lack Secure, so this cookie is never stored.",
                "Add Secure to this cookie (and serve it over HTTPS).", 10))
        if path != "/":
            add(_new_finding(
                "issue", "__Host- prefix requires Path=/",
                "Browsers REJECT __Host- cookies whose Path is not / (got: {}).".format(
                    path if path else "no Path attribute"),
                "Set Path=/ on __Host- cookies.", 10))
        if domain:
            add(_new_finding(
                "issue", "__Host- prefix forbids Domain",
                "Browsers REJECT __Host- cookies that set Domain, because they are meant to be host-only.",
                "Remove the Domain attribute from this cookie.", 10))
    elif prefix == "__Secure-":
        if not secure:
            add(_new_finding(
                "issue", "__Secure- prefix requires Secure",
                "Browsers REJECT __Secure- cookies that lack Secure.",
                "Add Secure to this cookie (and serve it over HTTPS).", 10))

    # Non-compliant combined Set-Cookie headers (never auto-split: Expires
    # dates contain commas too).
    if _COMBINED_COOKIE_RE.search(_mask_expires_commas(header)):
        add(_new_finding(
            "issue", "Header may contain multiple combined cookies",
            "This Set-Cookie contains a comma-separated list that looks like 'name=value'. "
            "RFC 6265 forbids combining cookies in one header; some browsers silently drop them all.",
            "Send one Set-Cookie header per cookie from the server.", 5))

    # --- context-dependent recommendations (context) ----------------------
    if not secure:
        add(_new_finding(
            "context", "Secure attribute missing",
            "The cookie will be sent over plain HTTP too, exposing it to network eavesdroppers and SSL-stripping. "
            "(If this app is plain-HTTP internally, Secure would break it -- but that is its own bug.)",
            "Add the Secure attribute and serve the site over HTTPS.", 20))
    if not httponly:
        add(_new_finding(
            "context", "HttpOnly attribute missing",
            "JavaScript can read this cookie. If it ever holds a session token, one XSS bug hands it to the attacker. "
            "(Cookies that must be read by JS, e.g. preferences, legitimately omit HttpOnly.)",
            "Add HttpOnly to any cookie that JavaScript does not need to read.", 10))
    if samesite == "missing":
        add(_new_finding(
            "context", "SameSite attribute missing",
            "Modern browsers default to Lax, but older browsers and some embedded flows do not, "
            "so CSRF protection is left to chance.",
            "Add SameSite=Lax (or Strict for high-value cookies).", 15))

    # Lifetime analysis
    if session_cookie:
        add(_new_finding(
            "context", "Session cookie (no Expires/Max-Age)",
            "The cookie vanishes when the browser closes. For auth cookies that is good hygiene; "
            "for anything that must survive restarts it means users re-login.",
            "Keep as-is for auth cookies; otherwise set an explicit Max-Age.", 0))
    else:
        now = datetime.now(timezone.utc)
        lifetime_seconds = None
        if max_age is not None:
            lifetime_seconds = max_age
        elif expires_dt is not None:
            lifetime_seconds = (expires_dt - now).total_seconds()
            if lifetime_seconds < 0:
                add(_new_finding(
                    "context", "Expires is already in the past ({})".format(expires_date),
                    "Browsers will not store a cookie whose Expires has passed; the cookie is effectively being deleted.",
                    "Set a future Expires, or remove the attribute to delete the cookie deliberately.", 0))
        if lifetime_seconds is not None and lifetime_seconds > ONE_YEAR_SECONDS:
            days = int(lifetime_seconds // ONE_DAY_SECONDS)
            add(_new_finding(
                "context", "Unusually long lifetime (~{} days)".format(days),
                "Cookies that live more than a year widen the window in which a stolen cookie remains usable. "
                "Auth and session cookies are rarely needed for this long.",
                "Shorten Max-Age/Expires (e.g. days to weeks), or use a session cookie.", 5))

    findings.extend(analyze_path(path))

    # --- score -------------------------------------------------------------
    deductions = [{"label": f["title"], "points": f["points"]} for f in findings if f["points"] > 0]
    score = max(0, 100 - sum(d["points"] for d in deductions))
    grade = grade_for_score(score)

    warnings = [f["title"] for f in findings if f["severity"] == "issue"]
    recommendations = [f["title"] for f in findings if f["severity"] == "context" and f["points"] > 0]
    if not any(d["points"] for d in deductions):
        recommendations.append("No security issues found for this cookie.")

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
        "expires_date": expires_date,
        "max_age": max_age,
        "max_age_state": max_age_state,
        "prefix": prefix,
        "malformed": False,
        "score": score,
        "grade": grade,
        "findings": findings,
        "deductions": deductions,
        "warnings": warnings,
        "recommendations": recommendations,
    }


def cookie_has_issues(ck):
    return bool(ck.get("deductions"))


# ---------------------------------------------------------------------------
# URL handling and custom headers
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


def parse_header_args(values):
    """Parse repeated --header 'Name: value' options.

    Returns (headers_dict, error). Custom headers always beat the built-in
    defaults (case-insensitive).
    """
    headers = {}
    for raw in values or []:
        if ":" not in raw:
            return None, "header {!r} is missing a colon — expected 'Name: value'".format(raw)
        name, value = raw.split(":", 1)
        name = name.strip()
        value = value.strip()
        if not _HEADER_NAME_RE.match(name):
            return None, "header name {!r} contains invalid characters".format(name)
        if not value:
            return None, "header {!r} has an empty value".format(name)
        headers[name] = value
    return headers, None


def build_headers(extra_headers):
    merged = dict(DEFAULT_HEADERS)
    if extra_headers:
        for name, value in extra_headers.items():
            lowered = name.lower()
            for key in list(merged):
                if key.lower() == lowered:
                    del merged[key]
            merged[name] = value
    return merged


# ---------------------------------------------------------------------------
# The audit itself
# ---------------------------------------------------------------------------

def audit_url(target_url, timeout, max_redirects=10, extra_headers=None,
              cross_host="warn-follow"):
    """Fetch *target_url*, following redirects, and collect cookie findings.

    ``cross_host`` is one of 'warn-follow' (default), 'ask' (interactive)
    or 'block' (--same-host-only).

    Returns a result dict. Never raises for expected failure modes;
    instead returns {"error": "..."} so both output modes can handle it.
    """
    recorder = CookieRedirectRecorder(
        max_redirects=max_redirects,
        on_cross_host=make_cross_host_policy(cross_host),
    )
    opener = urllib.request.build_opener(recorder)  # no cookie jar: cookies are not stored or re-sent

    request = urllib.request.Request(
        target_url,
        method="GET",
        headers=build_headers(extra_headers),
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
        # 4xx/5xx (and redirect stops) still carry auditable Set-Cookie headers.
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

    cross_host_redirects = [
        {"status": hop["status"], "url": hop["url"], "location": hop["location"], "kind": hop["kind"]}
        for hop in recorder.redirects if hop["kind"] != "same-host"
    ]

    result = {
        "target": target_url,
        "final_url": final_url,
        "http_status": final_status,
        "redirects": [
            {"status": hop["status"], "url": hop["url"], "location": hop["location"], "kind": hop["kind"]}
            for hop in recorder.redirects
        ],
        "cross_host_redirects": cross_host_redirects,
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
    if recorder.stop_reason:
        result["note"] = recorder.stop_reason
    elif http_error is not None:
        result["note"] = "server responded with HTTP {}; headers from this error response were still audited".format(http_error.code)
    return result


def audit_one(raw_target, timeout, max_redirects=10, extra_headers=None,
              cross_host="warn-follow", threads=1):
    url, error = normalize_target(raw_target)
    if error:
        return {"target": raw_target, "error": "invalid URL: {}".format(error)}
    return audit_url(url, timeout, max_redirects, extra_headers, cross_host)


def aggregate_summary(results):
    audited = [r for r in results if "error" not in r]
    total_cookies = sum(r["summary"]["total_cookies"] for r in audited)
    total_issues = sum(r["summary"]["cookies_with_issues"] for r in audited)
    total_warnings = sum(r["summary"]["warnings"] for r in audited)
    scores = [ck["score"] for r in audited for ck in r["cookies"]]
    avg = round(sum(scores) / len(scores)) if scores else None
    cross_host = sum(len(r.get("cross_host_redirects", [])) for r in audited)
    return {
        "urls_audited": len(audited),
        "urls_failed": len(results) - len(audited),
        "total_cookies": total_cookies,
        "cookies_with_issues": total_issues,
        "warnings": total_warnings,
        "cross_host_redirects": cross_host,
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


def run_audits(raw_targets, timeout, max_redirects, threads,
               extra_headers=None, cross_host="warn-follow"):
    """Audit a list of raw URL strings, in parallel when useful."""
    if len(raw_targets) > 1:
        with ThreadPoolExecutor(max_workers=threads) as pool:
            return list(pool.map(
                lambda raw: audit_one(raw, timeout, max_redirects, extra_headers, cross_host),
                raw_targets))
    return [audit_one(raw_targets[0], timeout, max_redirects, extra_headers, cross_host)]


# ---------------------------------------------------------------------------
# Output: text
# ---------------------------------------------------------------------------

def _bool_mark(flag):
    return c("green", "present") if flag else c("red", "MISSING")


def _print_security_headers(result):
    headers = result.get("security_headers") or []
    if not headers:
        return
    print()
    print(c("bold", "Response security headers") + c("grey", "  (final response — informational, not scored)"))
    for item in headers:
        if item["present"]:
            print("    {} {:<30} {}{}".format(c("green", "✓"), item["name"],
                                              c("grey", "present — "), c("grey", item["value"])))
        else:
            print("    {} {:<30} {}{}".format(c("yellow", "✗"), item["name"],
                                              c("yellow", "missing — "), c("grey", item["purpose"])))


def _print_redirects(result):
    redirects = result.get("redirects", [])
    if not redirects:
        print("Redirects   : none")
        return
    print("Redirects   : {} hop(s)".format(len(redirects)))
    for i, hop in enumerate(redirects, 1):
        marker = hop.get("kind", "same-host")
        suffix = c("yellow", "  [CROSS-HOST]") if marker == "cross-host" else ""
        print("              {}. HTTP {} {} -> {}{}".format(i, hop["status"], hop["url"], hop["location"], suffix))


def _print_cookie_findings(ck):
    findings = ck.get("findings", [])
    issues = [f for f in findings if f["severity"] == "issue"]
    context = [f for f in findings if f["severity"] == "context" and f["points"] > 0]
    notes = [f for f in findings if f["severity"] == "context" and f["points"] == 0]

    deductions = ck.get("deductions", [])
    if deductions:
        print("    Score deductions: " + ", ".join(
            "{} (-{})".format(d["label"], d["points"]) for d in deductions))
    else:
        print("    Score deductions: none")

    def block(title, items, mark, color):
        if not items:
            return
        print("    {}:".format(title))
        for f in items:
            print("      {} {}".format(c(color, mark), f["title"]))
            print("          Why: {}".format(f["detail"]))
            print("          Fix: {}".format(f["fix"]))

    block("Issues (definite problems)", issues, "!", "red")
    block("Context-dependent recommendations", context, "~", "yellow")
    if notes:
        print("    Notes:")
        for f in notes:
            print("      - {} — {}".format(f["title"], f["detail"]))


def print_text_report(result):
    print()
    print(c("bold", "Audit report"))
    print(c("grey", "─" * 60))
    print("Target      : {}".format(result["target"]))
    print("Final URL   : {}".format(result["final_url"]))
    print("HTTP status : {}".format(result["http_status"]))
    _print_redirects(result)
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
        is_final = ck["source_url"] == result["final_url"] and ck["source_status"] == result["http_status"]
        source = "final response" if is_final else "redirect response"
        print(c("bold", "[{}] {}".format(i, ck["name"]))
              + c("grey", "  (source: {} @ {}, HTTP {})".format(source, ck["source_url"], ck["source_status"]))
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

        path_text = ck["path"] if ck["path"] else c("grey", "(not set — request directory)")
        if ck["host_only"]:
            domain_text = c("green", "host-only (omitted)")
        else:
            domain_text = c("yellow", "Domain={} (shared with subdomains)".format(ck["domain"]))
        if ck["session_cookie"]:
            lifetime_text = "session (no Expires/Max-Age)"
        else:
            bits = []
            if ck["expires_present"]:
                bits.append("Expires={}".format(ck["expires_date"] or "unparseable"))
            if ck["max_age"] is not None:
                bits.append("Max-Age={}".format(ck["max_age"]))
            elif ck.get("max_age_state") == "invalid":
                bits.append("Max-Age=INVALID (unparseable)")
            elif ck.get("max_age_state") == "negative":
                bits.append("Max-Age=negative (expires immediately)")
            lifetime_text = "persistent ({})".format(", ".join(bits) or "attribute set")
        print("    Path: {}    Domain: {}".format(path_text, domain_text))
        print("    Lifetime: {}    Partitioned: {}    Prefix: {}".format(
            lifetime_text,
            "yes" if ck["partitioned"] else "no",
            ck["prefix"] if ck["prefix"] else "none"))
        print()
        _print_cookie_findings(ck)
        print()

    s = result["summary"]
    print(c("grey", "─" * 60))
    print(c("bold", "Summary:"),
          "{} cookie(s) audited, {} clean, {} with issues, {} definite warning(s). "
          "Overall score: {}/100 (grade {}).".format(
              s["total_cookies"], s["cookies_clean"], s["cookies_with_issues"],
              s["warnings"], s["average_score"], s["overall_grade"]))


def print_compact_result(result):
    if "error" in result:
        print("{} {} — {}".format(c("red", "[ERROR]"), result.get("target", "?"), result["error"]))
        return
    s = result["summary"]
    grade = s["overall_grade"] if s["overall_grade"] else "N/A"
    cross = len(result.get("cross_host_redirects", []))
    cross_note = " — {} cross-host redirect(s)!".format(cross) if cross else ""
    status = c("green", "[OK]") if s["cookies_with_issues"] == 0 and s["warnings"] == 0 else c("yellow", "[ISSUES]")
    print("{} {} — HTTP {} — {} cookie(s), {} with issues, {} warning(s) — grade {}{}".format(
        status, result["target"], result["http_status"],
        s["total_cookies"], s["cookies_with_issues"], s["warnings"], grade, cross_note))


def print_aggregate(results):
    agg = aggregate_summary(results)
    cross_note = ", {} cross-host redirect(s)".format(agg["cross_host_redirects"]) if agg["cross_host_redirects"] else ""
    print(c("grey", "─" * 60))
    print(c("bold", "Batch summary:"),
          "{} URL(s) audited, {} failed — {} cookie(s), {} with issues, {} warning(s){}{}.".format(
              agg["urls_audited"], agg["urls_failed"],
              agg["total_cookies"], agg["cookies_with_issues"], agg["warnings"],
              " — average score {}/100 (grade {})".format(agg["average_score"], agg["overall_grade"]) if agg["average_score"] is not None else "",
              cross_note))


# ---------------------------------------------------------------------------
# Output: JSON
# ---------------------------------------------------------------------------

def build_json_cookie(ck):
    return {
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
        "expires_date": ck["expires_date"],
        "max_age": ck["max_age"],
        "prefix": ck["prefix"],
        "malformed": ck.get("malformed", False),
        "score": ck["score"],
        "grade": ck["grade"],
        "deductions": ck["deductions"],
        "findings": ck["findings"],
        "warnings": ck["warnings"],
        "recommendations": ck["recommendations"],
    }


def build_json_report(result):
    report = {
        "tool": __tool_name__,
        "version": __version__,
        "target": result["target"],
        "final_url": result["final_url"],
        "http_status": result["http_status"],
        "redirects": result["redirects"],
        "cross_host_redirects": result.get("cross_host_redirects", []),
        "security_headers": result.get("security_headers", []),
        "cookies": [build_json_cookie(ck) for ck in result["cookies"]],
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
        "path", "domain", "host_only", "session_cookie", "expires_date", "max_age",
        "partitioned", "prefix", "score", "grade",
        "issue_findings", "context_recommendations", "deductions",
    ])
    for result in results:
        if "error" in result:
            writer.writerow([result.get("target", ""), "", "", "", "", "", "", "", "", "", "", "", "", "",
                             "", "", "", "", "", "", "ERROR: " + result["error"]])
            continue
        for ck in result["cookies"]:
            findings = ck.get("findings", [])
            issues = " | ".join(f["title"] for f in findings if f["severity"] == "issue")
            context = " | ".join(f["title"] for f in findings if f["severity"] == "context" and f["points"] > 0)
            deductions = " | ".join("{} (-{})".format(d["label"], d["points"]) for d in ck["deductions"])
            writer.writerow([
                result["target"], ck["source_url"], ck["source_status"], ck["name"],
                "present" if ck["secure"] else "missing",
                "present" if ck["httponly"] else "missing",
                ck["samesite"], ck["samesite_detail"] or "",
                ck["path"] or "", ck["domain"] or "",
                "yes" if ck["host_only"] else "no",
                "yes" if ck["session_cookie"] else "no",
                ck["expires_date"] or "", ck["max_age"] if ck["max_age"] is not None else "",
                "yes" if ck["partitioned"] else "no",
                ck["prefix"] or "",
                ck["score"], ck["grade"],
                issues, context, deductions,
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
    ]
    if result["redirects"]:
        chain = " → ".join(str(hop["status"]) for hop in result["redirects"])
        cross = len(result.get("cross_host_redirects", []))
        rows.append(("Redirects", "{} hop(s) [{}]{}".format(
            len(result["redirects"]), _esc(chain),
            ' <span class="badge bad">CROSS-HOST ×{}</span>'.format(cross) if cross else "")))
    else:
        rows.append(("Redirects", "none"))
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


def _findings_html(ck):
    findings = ck.get("findings", [])
    issues = [f for f in findings if f["severity"] == "issue"]
    context = [f for f in findings if f["severity"] == "context" and f["points"] > 0]
    notes = [f for f in findings if f["severity"] == "context" and f["points"] == 0]

    def group(title, items, badge):
        if not items:
            return ""
        rows = ["<h4>{}</h4><ul class=\"findings\">".format(_esc(title))]
        for f in items:
            rows.append(
                '<li><span class="badge {b}">{tag}</span> <strong>{t}</strong>'
                '<div class="why">Why: {d}</div>'
                '<div class="fix">Fix: {fx}</div></li>'.format(
                    b=badge, tag="issue" if badge == "bad" else "context",
                    t=_esc(f["title"]), d=_esc(f["detail"]), fx=_esc(f["fix"])))
        rows.append("</ul>")
        return "\n".join(rows)

    notes_html = ""
    if notes:
        items = "".join("<li>{} — {}</li>".format(_esc(f["title"]), _esc(f["detail"])) for f in notes)
        notes_html = "<h4>Notes</h4><ul class=\"findings notes\">{}</ul>".format(items)

    deductions = ck.get("deductions", [])
    if deductions:
        ded = " · ".join("{} (−{})".format(_esc(d["label"]), _esc(d["points"])) for d in deductions)
        deductions_html = '<p class="deductions"><span class="attr-label">Deductions</span>{}</p>'.format(ded)
    else:
        deductions_html = '<p class="deductions"><span class="attr-label">Deductions</span>none</p>'

    return deductions_html + group("Issues (definite problems)", issues, "bad") \
        + group("Context-dependent recommendations", context, "warn") + notes_html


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
            bits.append("Expires={}".format(_esc(ck["expires_date"] or "unparseable")))
        if ck["max_age"] is not None:
            bits.append("Max-Age={}".format(_esc(ck["max_age"])))
        elif ck.get("max_age_state") == "invalid":
            bits.append("Max-Age=INVALID")
        elif ck.get("max_age_state") == "negative":
            bits.append("Max-Age=negative")
        lifetime = "persistent ({})".format(", ".join(bits) or "attribute set")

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
  <div class="findings-block">
{findings}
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
        findings=_findings_html(ck),
    )


def render_html(results):
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    aggregate = aggregate_summary(results)

    sections = []
    if len(results) > 1:
        sections.append(
            '<div class="panel aggregate"><h2>Batch summary</h2><p>{audited} URL(s) audited, '
            '{failed} failed — {cookies} cookie(s), {issues} with issues, '
            '{warnings} warning(s){score}{cross}.</p></div>'.format(
                audited=aggregate["urls_audited"], failed=aggregate["urls_failed"],
                cookies=aggregate["total_cookies"], issues=aggregate["cookies_with_issues"],
                warnings=aggregate["warnings"],
                score=" — average score {}/100 (grade {})".format(
                    aggregate["average_score"], aggregate["overall_grade"])
                if aggregate["average_score"] is not None else "",
                cross=", {} cross-host redirect(s)".format(aggregate["cross_host_redirects"])
                if aggregate["cross_host_redirects"] else ""))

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
  .badge {{ display: inline-block; padding: .05rem .5rem; border-radius: 999px; font-size: .75rem; font-weight: 600; }}
  .badge.good {{ background: #052e16; color: #4ade80; border: 1px solid #16a34a; }}
  .badge.warn {{ background: #2f2103; color: #facc15; border: 1px solid #ca8a04; }}
  .badge.bad {{ background: #2f0b0b; color: #f87171; border: 1px solid #dc2626; }}
  .deductions {{ color: #c4b5fd; font-size: .85rem; }}
  .findings-block h4 {{ margin: .6rem 0 .2rem; color: #cbd5e1; font-size: .8rem; text-transform: uppercase; letter-spacing: .06em; }}
  ul.findings {{ margin: 0; padding-left: 1.2rem; }}
  ul.findings li {{ margin: .45rem 0; }}
  .why {{ color: #9fb3cc; font-size: .83rem; }}
  .fix {{ color: #86efac; font-size: .83rem; }}
  ul.notes li {{ color: #9fb3cc; font-size: .83rem; }}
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
  <a href="https://buymeacoffee.com/mrdineshpathro">Support on Buy Me a Coffee</a>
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
# Interactive terminal menu
# ---------------------------------------------------------------------------

MENU_HELP_TEXT = """\
Interactive menu — enter the number of an option, or 'q' to quit.

  1) Audit a URL (full text report)
  2) Audit a URL (JSON output)
  3) Audit URLs from a file (batch, concurrent)
  4) Export an HTML report for a URL
  5) Export a CSV report for a URL
  6) Settings (timeout, max-redirects, cross-host policy, color)
  7) What this tool checks & known limitations
  8) Show --help (command-line usage)
  q) Quit
"""

LIMITATIONS_TEXT = """\
What Cookie Security Auditor checks (from HTTP Set-Cookie headers only):
  - Secure, HttpOnly, SameSite (Strict/Lax/None/missing/invalid)
  - Domain, Path, Expires, Max-Age, Partitioned, __Host-/__Secure- prefixes
  - Definite problems vs context-dependent recommendations, each explained
    with a practical fix and weighed into a 0-100 score (A-F grade)
  - Set-Cookie headers on redirect (30x) and error (4xx/5xx) responses
  - Cross-host redirects are flagged BEFORE being followed; the menu asks,
    --same-host-only refuses, and the default warns then continues
  - Response security headers (HSTS, CSP, ...) as informational context

Limitations of auditing cookies from HTTP responses alone:
  - Cookies set by JavaScript (document.cookie) never appear in HTTP
    headers and are invisible to this audit.
  - Receiving Secure/HttpOnly says nothing about whether the app actually
    needs the cookie or handles the session securely server-side.
  - SameSite presence does not prove the app is CSRF-safe end to end;
    presence-checks cannot verify browser-by-browser enforcement quirks.
  - Secure does not encrypt anything by itself; it only asks the browser
    not to send the cookie over plain HTTP.
  - A point-in-time header audit says nothing about cookies set on other
    paths, subdomains you were not sent to, or inside error flows not hit.
  - HSTS/CSP and friends are reported as informational context only.
  - Cookie *values* are never examined, stored, logged or exported — only
    names and attributes. This is by design.
  - Only the URL(s) you supply (and their own redirect chains) are ever
    contacted. This tool does not crawl, brute-force, or bypass any
    authentication or security control.
"""


def _prompt(text):
    """Read a line; returns None on EOF (Ctrl-D), else the stripped string."""
    try:
        return input(text).strip()
    except EOFError:
        print()
        return None


def _menu_single_url(state, as_json):
    url = _prompt("Target URL (http:// or https://): ")
    if url is None:
        return
    if not url:
        print("No URL entered.")
        return
    results = run_audits([url], state["timeout"], state["max_redirects"], 1,
                         state["headers"], cross_host="ask")
    if as_json:
        print(json.dumps(build_json_payload(results), indent=2))
    else:
        only = results[0]
        if "error" in only:
            print(c("red", "Error:"), only["error"])
        else:
            print_text_report(only)


def _menu_batch(state):
    path = _prompt("Path to URL file (one URL per line, # comments allowed): ")
    if path is None:
        return
    if not path:
        print("No file entered.")
        return
    threads_raw = _prompt("Worker threads [8]: ") or "8"
    try:
        threads = max(1, int(threads_raw))
    except ValueError:
        print("Invalid thread count, using 8.")
        threads = 8
    urls, error = read_url_file(path)
    if error:
        print(c("red", "Error:"), error)
        return
    policy = "block" if state["same_host_only"] else "warn-follow"
    results = run_audits(urls, state["timeout"], state["max_redirects"], threads,
                         state["headers"], cross_host=policy)
    for r in results:
        print_compact_result(r)
    print_aggregate(results)
    if state["export"]:
        fmt, err = write_output_file(state["export"], results)
        if err:
            print(c("red", "Error:"), err)
        else:
            print(c("grey", "Report written to {} ({})".format(state["export"], fmt)))


def _menu_export(state, ext):
    url = _prompt("Target URL to audit and export: ")
    if url is None:
        return
    if not url:
        print("No URL entered.")
        return
    default_name = "cookie-security-report.{}".format(ext)
    path = _prompt("Output file [{}]: ".format(default_name)) or default_name
    results = run_audits([url], state["timeout"], state["max_redirects"], 1,
                         state["headers"], cross_host="ask")
    fmt, error = write_output_file(path, results)
    if error:
        print(c("red", "Error:"), error)
    else:
        print(c("green", "Report written to {}".format(path)), c("grey", "({} format)".format(fmt)))


def _menu_settings(state):
    while True:
        print()
        print(c("bold", "Settings (this session only)"))
        print("  1) Timeout             : {} s".format(state["timeout"]))
        print("  2) Max redirects       : {}".format(state["max_redirects"]))
        print("  3) Cross-host redirect : {}".format(
            "blocked (--same-host-only)" if state["same_host_only"] else "warn, then ask (single audits) / warn then follow (batch)"))
        print("  4) Color               : {}".format(state["color"]))
        print("  5) Custom headers      : {}".format(
            ", ".join("{}=…".format(k) for k in state["headers"] or {}) or "none"))
        print("  b) Back to main menu")
        choice = _prompt("Change [1-5/b]: ")
        if choice is None:
            return
        choice = choice.lower()
        if choice == "1":
            raw = _prompt("Timeout in seconds (current {}): ".format(state["timeout"]))
            try:
                value = float(raw)
                if value <= 0:
                    raise ValueError
                state["timeout"] = value
            except ValueError:
                print("Invalid value, keeping {} s.".format(state["timeout"]))
        elif choice == "2":
            raw = _prompt("Max redirects (current {}): ".format(state["max_redirects"]))
            try:
                value = int(raw)
                if value < 0:
                    raise ValueError
                state["max_redirects"] = value
            except ValueError:
                print("Invalid value, keeping {}.".format(state["max_redirects"]))
        elif choice == "3":
            raw = _prompt("Block cross-host redirects entirely? [y/N]: ").lower()
            state["same_host_only"] = raw in ("y", "yes")
        elif choice == "4":
            raw = _prompt("Color mode (auto/on/off) [{}]: ".format(state["color"])).lower() or state["color"]
            if raw in ("auto", "on", "off"):
                state["color"] = raw
                _apply_menu_color(state)
            else:
                print("Choose auto, on or off.")
        elif choice == "5":
            raw = _prompt("Headers as 'Name: value; Name2: value2' (empty to clear): ")
            if not raw:
                state["headers"] = {}
            else:
                try:
                    parts = shlex.split(raw.replace(";", " ; "))
                    joined, current = [], []
                    for token in parts:
                        if token == ";":
                            if current:
                                joined.append(" ".join(current))
                            current = []
                        else:
                            current.append(token)
                    if current:
                        joined.append(" ".join(current))
                    parsed, error = parse_header_args(joined)
                    if error:
                        print(c("red", "Error:"), error)
                    else:
                        state["headers"] = parsed
                except ValueError as exc:
                    print(c("red", "Error:"), "could not parse headers: {}".format(exc))
        elif choice in ("b", "back", ""):
            return
        else:
            print("Enter 1-5 or b.")


def _apply_menu_color(state):
    if state["color"] == "on":
        set_color(True)
    elif state["color"] == "off":
        set_color(False)
    else:
        set_color(sys.stdout.isatty() and os.environ.get("NO_COLOR") is None)


def interactive_menu():
    state = {
        "timeout": 10.0,
        "max_redirects": 10,
        "same_host_only": False,
        "color": "auto",
        "headers": {},
        "export": None,
    }
    _apply_menu_color(state)
    print(BANNER)
    print()
    print(c("bold", "Interactive mode") + c("grey", " — authorized targets only. Ctrl-C or q quits."))

    while True:
        try:
            print()
            print(MENU_HELP_TEXT, end="")
            choice = _prompt("Select [1-8/q]: ")
            if choice is None:
                print("Goodbye. Stay safe and audit only what you are allowed to.")
                return 0
            choice = choice.lower()
            if choice in ("q", "quit", "exit"):
                print("Goodbye. Stay safe and audit only what you are allowed to.")
                return 0
            if choice == "1":
                _menu_single_url(state, as_json=False)
            elif choice == "2":
                _menu_single_url(state, as_json=True)
            elif choice == "3":
                _menu_batch(state)
            elif choice == "4":
                _menu_export(state, "html")
            elif choice == "5":
                _menu_export(state, "csv")
            elif choice == "6":
                _menu_settings(state)
            elif choice == "7":
                print()
                print(LIMITATIONS_TEXT)
            elif choice == "8":
                build_arg_parser().print_help()
            elif choice == "":
                continue
            else:
                print("Unknown option {!r}. Enter 1-8 or q.".format(choice))
        except KeyboardInterrupt:
            print()
            print("Interrupted — goodbye.")
            return 0
    # unreachable


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def build_arg_parser():
    parser = argparse.ArgumentParser(
        prog="cookie-auditor",
        description="Audit the Set-Cookie headers returned by a URL and report "
                    "whether each cookie sets Secure, HttpOnly and SameSite (plus "
                    "Domain, Path, Expires and Max-Age). Redirect responses are "
                    "followed and their Set-Cookie headers are audited too. "
                    "Cookie values are never shown, logged or stored. "
                    "For authorized testing only.",
        epilog="examples:\n"
               "  cookie-auditor https://example.com\n"
               "  cookie-auditor                     (interactive menu, when stdin is a terminal)\n"
               "  cookie-auditor -i                  (force interactive menu)\n"
               "  cookie-auditor --json https://example.com\n"
               "  cookie-auditor --header 'Authorization: Bearer XXX' https://example.com\n"
               "  cookie-auditor --header 'Cookie-Test: 1' --header 'Accept-Language: en' https://example.com\n"
               "  cookie-auditor --file urls.txt --threads 16 --output report.html\n"
               "  cookie-auditor --quiet --fail-on-findings https://example.com   (CI mode)\n"
               "  cookie-auditor --same-host-only https://example.com           (never follow cross-host redirects)\n"
               "  cookie-auditor --no-color https://example.com                 (disable ANSI colour)\n\n"
               "Exit codes: 0 = audit completed, 1 = audit failed (network/URL/output error),\n"
               "2 = usage error, 3 = findings present (only with --fail-on-findings).\n\n"
               "Interactive mode is used when no URL/--file is given and stdin is a terminal,\n"
               "or when -i/--interactive is passed.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("url", nargs="?",
                        help="the target URL to audit (http:// or https://). "
                             "A bare host is treated as https://")
    parser.add_argument("-i", "--interactive", action="store_true",
                        help="launch the interactive terminal menu")
    parser.add_argument("--file", metavar="FILE",
                        help="audit every URL listed in FILE (one per line; blank lines "
                             "and lines starting with # are ignored)")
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
    parser.add_argument("--header", action="append", default=[], metavar="'Name: VALUE'",
                        help="add/override a request header sent to the supplied URL "
                             "(repeatable). Example: --header 'Authorization: Bearer TOKEN'")
    parser.add_argument("--same-host-only", action="store_true",
                        help="never follow a redirect that points to a different host; "
                             "the 30x response itself is still audited")
    parser.add_argument("--no-color", action="store_true",
                        help="disable ANSI colour output (also honours the NO_COLOR env var)")
    parser.add_argument("--quiet", action="store_true",
                        help="suppress the banner and per-cookie details; print one "
                             "compact line per URL plus an aggregate summary")
    parser.add_argument("--fail-on-findings", action="store_true",
                        help="exit with code 3 when any cookie has issues or warnings "
                             "(useful in CI/CD pipelines)")
    parser.add_argument("--version", action="version", version="{} {}".format(__tool_name__, __version__))
    return parser


def _color_enabled(args):
    if args.no_color or os.environ.get("NO_COLOR") is not None:
        return False
    if args.json_output or args.quiet:
        return False
    return sys.stdout.isatty()


def main(argv=None):
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    # Interactive mode: explicit -i, or no target and a terminal attached.
    if args.interactive:
        if args.url or args.file:
            parser.error("provide either -i/--interactive or a URL/--file, not both")
        if not sys.stdin.isatty():
            parser.error("--interactive requires a terminal on stdin")
        return interactive_menu()

    if not args.url and not args.file:
        if sys.stdin.isatty():
            return interactive_menu()
        parser.error("no URL given (and stdin is not a terminal). "
                     "Run 'cookie-auditor --help' for usage, or 'cookie-auditor -i' for the menu")

    if args.url and args.file:
        parser.error("provide exactly one of a URL argument or --file FILE")
    if args.timeout <= 0:
        parser.error("--timeout must be greater than 0 seconds")
    if args.threads < 1:
        parser.error("--threads must be at least 1")
    if args.max_redirects < 0:
        parser.error("--max-redirects cannot be negative")

    extra_headers, error = parse_header_args(args.header)
    if error:
        parser.error(error)

    set_color(_color_enabled(args))

    # The banner is shown whenever the program starts. In JSON mode it goes
    # to stderr so stdout stays valid, machine-parseable JSON. Quiet mode
    # suppresses it entirely.
    if not args.quiet:
        banner_stream = sys.stderr if args.json_output else sys.stdout
        print(BANNER, file=banner_stream)

    cross_host = "block" if args.same_host_only else "warn-follow"

    # Gather the raw targets
    if args.file:
        raw_targets, error = read_url_file(args.file)
        if error:
            if args.json_output:
                print(json.dumps({"tool": __tool_name__, "version": __version__, "error": error}))
            else:
                print(c("red", "Error:"), error, file=sys.stderr)
            return 1
    else:
        raw_targets = [args.url]

    # Audit (in parallel for batch mode)
    results = run_audits(raw_targets, args.timeout, args.max_redirects, args.threads,
                         extra_headers, cross_host)
    batch = len(results) > 1
    hard_errors = [r for r in results if "error" in r]

    # Console output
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
