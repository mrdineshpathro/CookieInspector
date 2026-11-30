"""Set-Cookie parsing and audit analysis.

Cookie *values* are discarded at the first split: only names and attributes
ever reach findings, reports or logs. Malformed headers never raise — they
produce a flagged record instead.
"""
from __future__ import annotations

import re
import urllib.parse
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any, Dict, List, Optional, Tuple

from .meta import ONE_DAY_SECONDS
from .scoring import grade_for_score

SAMESITE_LABELS = {"strict": "Strict", "lax": "Lax", "none": "None"}

REF_SET_COOKIE = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie"
REF_SAMESITE = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie/SameSite"
REF_PREFIXES = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie#cookie_prefixes"
REF_RFC6265 = "https://datatracker.ietf.org/doc/html/rfc6265"
REF_OWASP_SESSION = "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html"
REF_CHIPS = "https://developer.chrome.com/docs/privacy-sandbox/chips"
REF_CSRF = "https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html"

_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")
# A comma after expires= marks an IMF-fixdate, not a cookie boundary.
_EXPIRES_SEGMENT_RE = re.compile(r"(?is)expires\s*=[^;]*")
_COMBINED_COOKIE_RE = re.compile(r"(?i),\s*[A-Za-z0-9!#$%&'*+.^_`|~-]+\s*=")

ALL_CHECKS = (
    "secure", "httponly", "samesite",
    "domain_scope", "path_scope", "lifetime",
    "prefixes", "partitioned", "combined_cookies",
)


def default_checks() -> Dict[str, bool]:
    return dict.fromkeys(ALL_CHECKS, True)


def _mask_expires_commas(header: str) -> str:
    return _EXPIRES_SEGMENT_RE.sub(lambda m: m.group(0).replace(",", "\x00"), header)


def _parse_expires(raw: Any) -> Tuple[Optional[datetime], str]:
    """Parse an Expires attribute into an aware UTC datetime (or a state flag)."""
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


def _new_finding(severity: str, level: str, title: str, detail: str, fix: str,
                 points: int = 0, reference: str = REF_SET_COOKIE, evidence: str = "",
                 browser_dependent: bool = False) -> Dict[str, Any]:
    return {
        "severity": severity,   # 'issue' (definite) | 'context' (context-dependent)
        "level": level,         # 'high' | 'medium' | 'low' | 'informational'
        "title": title,
        "detail": detail,
        "fix": fix,
        "points": points,
        "reference": reference,
        "evidence": evidence,
        # True when enforcement/behaviour varies between browsers or versions —
        # we report the standards position, not a guaranteed vulnerability.
        "browser_dependent": browser_dependent,
    }


def analyze_domain(domain: str, host: str) -> List[Dict[str, Any]]:
    """Analyse the Domain attribute against the host that set the cookie."""
    findings: List[Dict[str, Any]] = []
    if not host:
        return findings
    norm = domain.lstrip(".").rstrip(".").lower()
    if not norm:
        findings.append(_new_finding(
            "issue", "medium", "Empty Domain attribute",
            "The Domain attribute has no value; browsers reject the cookie.",
            "Remove the Domain attribute (host-only cookie) or set it to the registered domain.",
            15, REF_RFC6265, "Domain= (empty) vs host %s" % host))
        return findings
    if "." not in norm:
        findings.append(_new_finding(
            "issue", "medium", "Domain '%s' is a single label" % norm,
            "A Domain with no dot (e.g. a bare TLD like 'com') is rejected by modern browsers; "
            "public-suffix cookies are never allowed.",
            "Omit Domain (recommended) or use your registered domain.",
            15, REF_RFC6265, "Domain=%s" % norm))
        return findings
    if not _DOMAIN_RE.match(norm):
        findings.append(_new_finding(
            "issue", "medium", "Domain '%s' is not a valid DNS name" % norm,
            "The value contains characters that make the Domain attribute invalid; "
            "browsers will reject the cookie.",
            "Use a valid DNS name (or omit Domain for a host-only cookie).",
            15, REF_RFC6265, "Domain=%s" % norm))
        return findings
    covers = host == norm or host.endswith("." + norm)
    if not covers:
        findings.append(_new_finding(
            "issue", "high", "Domain '%s' does not cover host '%s'" % (norm, host),
            "A server may only set Domain to itself or a parent domain of its own host. "
            "Browsers reject the Set-Cookie, so this cookie will never be stored.",
            "Set Domain to %s (or omit Domain for a host-only cookie)." % host,
            15, REF_RFC6265, "Domain=%s vs host=%s" % (norm, host)))
        return findings
    if norm != host:
        findings.append(_new_finding(
            "context", "low", "Domain '%s' is broader than host '%s'" % (norm, host),
            "Every subdomain of %s will receive this cookie. Sometimes intended "
            "(SSO across subdomains), but it widens the blast radius of a stolen cookie." % norm,
            "Omit Domain so the cookie is host-only, unless cross-subdomain sharing is required.",
            5, REF_RFC6265, "Domain=%s vs host=%s" % (norm, host)))
    return findings


def analyze_path(path: Optional[str]) -> List[Dict[str, Any]]:
    if path is None:
        return [_new_finding(
            "context", "informational", "No Path attribute",
            "Per RFC 6265 the cookie is scoped to the request's directory. "
            "That is narrower than Path=/ but also rarely deliberate.",
            "Set Path=/ if the cookie is needed host-wide, or a narrow prefix such as /app.",
            0, REF_RFC6265, "Path missing")]
    if path == "/":
        return [_new_finding(
            "context", "informational", "Path=/ is the broadest path scope",
            "The cookie is sent with every request to this host. The norm for session cookies, "
            "flagged because broad path scopes matter for sensitive cookies.",
            "If the cookie is only needed for a subtree (e.g. /app), set Path=/app instead.",
            0, REF_RFC6265, "Path=/")]
    return []


def _malformed_record(source_url: str, source_status: Optional[int], exc_name: str) -> Dict[str, Any]:
    finding = _new_finding(
        "issue", "medium", "Malformed Set-Cookie header",
        "The header could not be parsed (%s). Browsers will reject the cookie." % exc_name,
        "Fix the server's Set-Cookie output to comply with RFC 6265.",
        100, REF_RFC6265, "unparseable header")
    return {
        "name": "(unparseable Set-Cookie header)",
        "source_url": source_url,
        "source_status": source_status,
        "secure": False, "httponly": False,
        "samesite": "missing", "samesite_detail": "unparseable header",
        "path": None, "domain": None, "host_only": True,
        "partitioned": False, "session_cookie": True,
        "expires_present": False, "expires_date": None, "max_age": None,
        "max_age_state": "absent", "prefix": None, "malformed": True,
        "score": 0, "grade": "F",
        "findings": [finding],
        "deductions": [{"label": "malformed header", "points": 100}],
        "warnings": [finding["title"]],
        "recommendations": [],
    }


def parse_set_cookie(header: str, source_url: str, source_status: Optional[int],
                     checks: Optional[Dict[str, bool]] = None,
                     long_lifetime_days: int = 365,
                     promote_context: bool = False) -> Dict[str, Any]:
    """Parse one Set-Cookie header into an audit record.

    Never raises. ``checks`` toggles whole check groups (see ALL_CHECKS);
    ``long_lifetime_days`` is the persistence threshold that is flagged;
    ``promote_context`` (strict profile) turns context findings with points
    into definite 'issue' findings. Cookie values are discarded here.
    """
    try:
        return _parse_set_cookie_inner(header, source_url, source_status,
                                        checks, long_lifetime_days, promote_context)
    except Exception as exc:  # never let a malformed header crash the audit
        # Note: exception text may embed the header, so only the class name is used.
        return _malformed_record(source_url, source_status, type(exc).__name__)


def _enabled(checks: Optional[Dict[str, bool]], name: str) -> bool:
    if checks is None:
        return True
    return bool(checks.get(name, True))


def _parse_set_cookie_inner(header: str, source_url: str, source_status: Optional[int],
                            checks: Optional[Dict[str, bool]],
                            long_lifetime_days: int,
                            promote_context: bool) -> Dict[str, Any]:
    segments = header.split(";")
    first = segments[0].strip()

    if "=" in first:
        name_raw = first.split("=", 1)[0].strip()
        has_name_value_pair = True
    else:
        name_raw = first.strip()
        has_name_value_pair = False
    empty_name = has_name_value_pair and not name_raw
    name = name_raw if name_raw else "(unnamed-cookie)"
    # Everything after the '=' in `first` is the cookie value — discarded.

    host = ""
    try:
        host = (urllib.parse.urlsplit(source_url).hostname or "").lower()
    except ValueError:
        host = ""

    attrs: Dict[str, Any] = {}
    attr_counts: Dict[str, int] = {}
    for raw in segments[1:]:
        item = raw.strip()
        if not item:
            continue
        if "=" in item:
            key, value = item.split("=", 1)
            key = key.strip().lower()
            attr_counts[key] = attr_counts.get(key, 0) + 1
            attrs[key] = value.strip()
        else:
            key = item.lower()
            attr_counts[key] = attr_counts.get(key, 0) + 1
            attrs[key] = True
    duplicate_attrs = sorted(k for k, n in attr_counts.items() if n > 1)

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
    max_age: Optional[int] = None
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

    findings: List[Dict[str, Any]] = []
    add = findings.append

    # --- structural problems (issue) ----------------------------------------
    if _enabled(checks, "combined_cookies") and not has_name_value_pair:
        add(_new_finding(
            "issue", "medium", "Set-Cookie header has no 'name=value' pair",
            "A Set-Cookie header must start with a cookie-name=value pair. Browsers ignore "
            "headers that do not — the cookie is never stored.",
            "Send 'name=value' as the first segment of the Set-Cookie header.",
            15, REF_RFC6265, "header does not start with 'name=value'"))
    if _enabled(checks, "combined_cookies") and empty_name:
        add(_new_finding(
            "issue", "medium", "Cookie name is empty",
            "The header sets a value with no cookie-name. Browser handling of empty-name "
            "cookies varies and most client code cannot read them back reliably.",
            "Give the cookie an explicit name: 'name=value; ...'.",
            15, REF_RFC6265, "empty cookie name"))
    if _enabled(checks, "combined_cookies") and duplicate_attrs:
        add(_new_finding(
            "issue", "low", "Duplicate attribute(s): {}".format(", ".join("'{}'".format(a) for a in duplicate_attrs)),
            "The same attribute appears more than once. Browsers resolve repeated attributes "
            "inconsistently, so the cookie may not behave as the server expects.",
            "Send each attribute at most once per Set-Cookie header.",
            5, REF_RFC6265,
            "duplicated: {}".format(", ".join(duplicate_attrs)),
            browser_dependent=True))

    both_lifetimes = expires_present and expires_state == "ok" and max_age is not None
    if _enabled(checks, "lifetime") and both_lifetimes:
        add(_new_finding(
            "context", "informational",
            "Both Max-Age and Expires are set — Max-Age wins",
            "RFC 6265 (§5.3) makes Max-Age take precedence when both attributes are present; "
            "conforming browsers ignore the Expires date. The two values may also contradict "
            "each other silently.",
            "Set only Max-Age (preferred) or only Expires, with a consistent lifetime.",
            0, REF_RFC6265,
            "Max-Age={}; Expires={}".format(max_age, expires_date),
            browser_dependent=True))
    if _enabled(checks, "path_scope") and path == "":
        add(_new_finding(
            "context", "low", "Path attribute is empty",
            "An empty Path= value is not a valid path; browsers commonly treat it as absent, "
            "which changes where the cookie is sent.",
            "Set an explicit Path, e.g. Path=/.",
            5, REF_RFC6265, "Path= (empty)"))

    # --- definite problems (issue) -----------------------------------------
    if _enabled(checks, "samesite") and samesite == "None" and not secure:
        add(_new_finding(
            "issue", "high", "SameSite=None without Secure",
            "Browsers reject (or ignore) SameSite=None cookies that are not also Secure, "
            "and the cookie would be sent cross-site over plain HTTP.",
            "Add the Secure attribute, or switch SameSite to Lax/Strict.",
            20, REF_SAMESITE, "SameSite=None; Secure absent",
            browser_dependent=True))
    if _enabled(checks, "samesite") and samesite == "invalid":
        add(_new_finding(
            "issue", "medium", "Invalid SameSite value ({})".format(samesite_detail or "unknown"),
            "Browsers do not recognise the value and treat the cookie as having no SameSite policy, "
            "leaving it unprotected from cross-site requests.",
            "Set SameSite to exactly one of: Strict, Lax or None (case-insensitive).",
            15, REF_SAMESITE, "SameSite={}".format(samesite_detail or "unknown"),
            browser_dependent=True))
    if _enabled(checks, "partitioned") and partitioned and not secure:
        add(_new_finding(
            "issue", "medium", "Partitioned (CHIPS) cookie without Secure",
            "Partitioned cookies must also set Secure; browsers ignore Partitioned otherwise.",
            "Add Secure alongside Partitioned.",
            10, REF_CHIPS, "Partitioned; Secure absent",
            browser_dependent=True))
    if _enabled(checks, "lifetime") and max_age_state == "invalid":
        add(_new_finding(
            "issue", "medium", "Max-Age is not a valid integer",
            "RFC 6265 requires Max-Age to be integer seconds. Browsers ignore the cookie, "
            "so it will never be stored.",
            "Set Max-Age to an integer number of seconds, e.g. Max-Age=3600.",
            5, REF_RFC6265, "Max-Age={}".format(str(max_age_raw)[:40])))
    elif _enabled(checks, "lifetime") and max_age_state == "negative":
        add(_new_finding(
            "issue", "medium", "Max-Age is negative ({} seconds)".format(max_age),
            "A negative Max-Age makes the cookie expire immediately; RFC 6265 forbids it.",
            "Use a positive integer, or omit Max-Age for a session cookie.",
            5, REF_RFC6265, "Max-Age={}".format(max_age)))
    if _enabled(checks, "lifetime") and expires_present and expires_state == "invalid":
        add(_new_finding(
            "issue", "medium", "Expires date cannot be parsed ({!r})".format(str(expires_raw)[:40]),
            "The Expires attribute is not a valid HTTP-date, so browsers reject or ignore the cookie.",
            "Use an IMF-fixdate such as: Expires=Wed, 21 Oct 2026 07:28:00 GMT.",
            5, REF_RFC6265, "Expires={}".format(str(expires_raw)[:40])))

    if _enabled(checks, "domain_scope") and domain:
        findings.extend(analyze_domain(domain, host))

    # __Host- / __Secure- prefix validation
    lowered = name.lower()
    prefix = None
    if lowered.startswith("__host-"):
        prefix = "__Host-"
    elif lowered.startswith("__secure-"):
        prefix = "__Secure-"

    if _enabled(checks, "prefixes") and prefix == "__Host-":
        if not secure:
            add(_new_finding(
                "issue", "high", "__Host- prefix requires Secure",
                "Browsers REJECT __Host- cookies that lack Secure, so this cookie is never stored.",
                "Add Secure to this cookie (and serve it over HTTPS).",
                10, REF_PREFIXES, "__Host- cookie without Secure", browser_dependent=True))
        if path != "/":
            add(_new_finding(
                "issue", "high", "__Host- prefix requires Path=/",
                "Browsers REJECT __Host- cookies whose Path is not / (got: {}).".format(
                    path if path else "no Path attribute"),
                "Set Path=/ on __Host- cookies.",
                10, REF_PREFIXES, "__Host- cookie with Path={}".format(path), browser_dependent=True))
        if domain:
            add(_new_finding(
                "issue", "high", "__Host- prefix forbids Domain",
                "Browsers REJECT __Host- cookies that set Domain; they are meant to be host-only.",
                "Remove the Domain attribute from this cookie.",
                10, REF_PREFIXES, "__Host- cookie with Domain={}".format(domain), browser_dependent=True))
    elif _enabled(checks, "prefixes") and prefix == "__Secure-":
        if not secure:
            add(_new_finding(
                "issue", "high", "__Secure- prefix requires Secure",
                "Browsers REJECT __Secure- cookies that lack Secure.",
                "Add Secure to this cookie (and serve it over HTTPS).",
                10, REF_PREFIXES, "__Secure- cookie without Secure", browser_dependent=True))

    # Non-compliant combined Set-Cookie headers (never auto-split: Expires contains commas)
    if _enabled(checks, "combined_cookies"):
        if _COMBINED_COOKIE_RE.search(_mask_expires_commas(header)):
            add(_new_finding(
                "issue", "medium", "Header may contain multiple combined cookies",
                "This Set-Cookie contains a comma-separated list that looks like 'name=value'. "
                "RFC 6265 forbids combining cookies in one header; some browsers drop them all.",
                "Send one Set-Cookie header per cookie from the server.",
                5, REF_RFC6265, "comma-separated list inside one header",
                browser_dependent=True))

    # --- context-dependent recommendations (context) ------------------------
    if _enabled(checks, "secure") and not secure:
        add(_new_finding(
            "context", "medium", "Secure attribute missing",
            "The cookie will be sent over plain HTTP too, exposing it to network eavesdroppers.",
            "Add the Secure attribute and serve the site over HTTPS.",
            20, REF_OWASP_SESSION, "Secure absent"))
    if _enabled(checks, "httponly") and not httponly:
        add(_new_finding(
            "context", "low", "HttpOnly attribute missing",
            "JavaScript can read this cookie; if it ever holds a session token, one XSS hands it over. "
            "(Cookies a page script must read, e.g. preferences, legitimately omit HttpOnly.)",
            "Add HttpOnly to any cookie JavaScript does not need to read.",
            10, REF_OWASP_SESSION, "HttpOnly absent"))
    if _enabled(checks, "samesite") and samesite == "missing":
        add(_new_finding(
            "context", "low", "SameSite attribute missing",
            "Modern browsers default to Lax, but older browsers and some embedded flows do not, "
            "so CSRF protection is left to chance.",
            "Add SameSite=Lax (or Strict for high-value cookies).",
            15, REF_CSRF, "SameSite absent", browser_dependent=True))

    # Lifetime analysis
    if _enabled(checks, "lifetime"):
        if session_cookie:
            add(_new_finding(
                "context", "informational", "Session cookie (no Expires/Max-Age)",
                "The cookie vanishes when the browser closes. Good hygiene for auth cookies; "
                "users re-login after a restart.",
                "Keep as-is for auth cookies; otherwise set an explicit Max-Age.",
                0, REF_OWASP_SESSION, "session cookie", browser_dependent=True))
        else:
            now = datetime.now(timezone.utc)
            lifetime_seconds = None
            if max_age is not None:
                lifetime_seconds = max_age
            elif expires_dt is not None:
                lifetime_seconds = (expires_dt - now).total_seconds()
                if lifetime_seconds < 0:
                    add(_new_finding(
                        "context", "informational", "Expires is already in the past ({})".format(expires_date),
                        "Browsers will not store a cookie whose Expires has passed; the cookie is effectively deleted.",
                        "Set a future Expires, or remove the attribute to delete the cookie deliberately.",
                        0, REF_RFC6265, "Expires={}".format(expires_date)))
            threshold = long_lifetime_days * ONE_DAY_SECONDS
            if lifetime_seconds is not None and lifetime_seconds > threshold:
                days = int(lifetime_seconds // ONE_DAY_SECONDS)
                add(_new_finding(
                    "context", "low", "Unusually long lifetime (~{} days, limit {} days)".format(days, long_lifetime_days),
                    "Cookies living more than {} days widen the window in which a stolen cookie remains usable.".format(long_lifetime_days),
                    "Shorten Max-Age/Expires, or use a session cookie.",
                    5, REF_OWASP_SESSION,
                    "Max-Age={}".format(max_age) if max_age is not None else "Expires={}".format(expires_date)))

    if _enabled(checks, "path_scope"):
        findings.extend(analyze_path(path))

    # Strict profile: context findings with points become definite issues
    if promote_context:
        for finding in findings:
            if finding["severity"] == "context" and finding["points"] > 0:
                finding["severity"] = "issue"

    deductions = [{"label": f["title"], "points": f["points"]} for f in findings if f["points"] > 0]
    score = max(0, 100 - sum(d["points"] for d in deductions))
    grade = grade_for_score(score)

    warnings = [f["title"] for f in findings if f["severity"] == "issue"]
    recommendations = [f["title"] for f in findings
                       if f["severity"] == "context" and f["points"] > 0]
    if not deductions:
        recommendations.append("No security issues found for this cookie.")

    return {
        "name": name,
        "source_url": source_url,
        "source_status": source_status,
        "secure": secure,
        "httponly": httponly,
        "samesite": samesite,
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


def cookie_has_issues(ck: Dict[str, Any]) -> bool:
    return bool(ck.get("deductions"))


def finding_levels(ck: Dict[str, Any]) -> List[str]:
    """All severity levels present on a cookie's findings with points > 0."""
    return [f["level"] for f in ck.get("findings", []) if f.get("points", 0) > 0]
