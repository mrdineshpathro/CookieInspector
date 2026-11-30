"""HTTP fetching, redirect recording, URL validation and the audit driver."""
from __future__ import annotations

import http.client
import re
import socket
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Dict, List, Optional, Tuple

from .meta import DEFAULT_HEADERS
from .parsing import parse_set_cookie
from .redact import redact
from .scoring import grade_for_score


class RateLimiter:
    """Simple thread-safe token limiter: at most ``rate_per_second`` operations start per second."""

    def __init__(self, rate_per_second: float = 0.0) -> None:
        self.interval = (1.0 / rate_per_second) if rate_per_second and rate_per_second > 0 else 0.0
        self._lock = threading.Lock()
        self._next_allowed = 0.0

    @property
    def enabled(self) -> bool:
        return self.interval > 0.0

    def wait(self) -> None:
        if not self.enabled:
            return
        with self._lock:
            now = time.monotonic()
            start = max(now, self._next_allowed)
            self._next_allowed = start + self.interval
            delay = start - now
        if delay > 0:
            time.sleep(delay)

_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")

SECURITY_HEADERS = (
    ("strict-transport-security", "HSTS — forces HTTPS for future visits"),
    ("content-security-policy", "CSP — mitigates XSS and data injection"),
    ("x-content-type-options", "should be 'nosniff'"),
    ("x-frame-options", "clickjacking protection"),
    ("referrer-policy", "controls how much referrer info is leaked"),
    ("permissions-policy", "restricts browser features for the page"),
)

# Audit option bag threaded into the cookie parser
AuditOptions = Dict[str, Any]  # keys: profile, checks, long_lifetime_days, promote_context


def origin_of(url: str) -> Tuple[str, str, int]:
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError:
        return ("", "", 0)
    port = parsed.port
    if port is None:
        port = 443 if (parsed.scheme or "").lower() == "https" else 80
    return ((parsed.scheme or "").lower(), (parsed.hostname or "").lower().rstrip("."), port)


def cross_host_reason(from_url: str, to_url: str) -> Optional[str]:
    s1, h1, p1 = origin_of(from_url)
    s2, h2, p2 = origin_of(to_url)
    if h1 != h2:
        return "cross-host"
    if s1 != s2:
        return "scheme-change"
    if p1 != p2:
        return "port-change"
    return None


class CookieRedirectRecorder(urllib.request.HTTPRedirectHandler):
    """Records Set-Cookie headers of 30x responses before following them.

    Cross-host hops are never followed silently: ``on_cross_host`` is called
    first (kind == 'cross-host'); it must return True to follow. Port/scheme
    changes on the same host are reported to the callback but always allowed.
    """

    def __init__(self, max_redirects: int = 10,
                 on_cross_host: Optional[Callable[[str, str, str], bool]] = None) -> None:
        super().__init__()
        self.max_redirects = max_redirects
        self.on_cross_host = on_cross_host
        self.redirects: List[Dict[str, Any]] = []
        self.stop_reason: Optional[str] = None

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if len(self.redirects) >= self.max_redirects:
            self.stop_reason = "stopped after {} redirect(s) (--max-redirects)".format(self.max_redirects)
            raise urllib.error.HTTPError(req.full_url, code, self.stop_reason, headers, fp)

        reason = cross_host_reason(req.full_url, newurl)
        if reason == "cross-host":
            follow = True
            if self.on_cross_host is not None:
                follow = bool(self.on_cross_host(req.full_url, newurl, reason))
            if not follow:
                self.stop_reason = (
                    "redirect not followed: it points to a different host "
                    "({} -> {})".format(redact(req.full_url), redact(newurl)))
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


def make_cross_host_policy(policy: str) -> Callable[[str, str, str], bool]:
    """'warn-follow' (default) | 'ask' (interactive) | 'block' (--same-host-only)."""
    def handler(from_url: str, to_url: str, kind: str) -> bool:
        if kind == "cross-host":
            print("WARNING: redirect points to a DIFFERENT host:\n"
                  "         {} -> {}\n"
                  "         Only the supplied URL's own redirect chain is contacted; "
                  "no other hosts are scanned.".format(redact(from_url), redact(to_url)),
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
        print("note: redirect changes {} for the same host: {} -> {}".format(
            kind, redact(from_url), redact(to_url)), file=sys.stderr)
        return True

    return handler


def normalize_target(raw_url: Optional[str]) -> Tuple[Optional[str], Optional[str]]:
    raw_url = (raw_url or "").strip()
    if not raw_url:
        return None, "no URL supplied"
    if any(ch.isspace() or ord(ch) < 32 for ch in raw_url):
        return None, "the URL contains whitespace or control characters"

    candidate = raw_url if "://" in raw_url else "https://" + raw_url
    try:
        parsed = urllib.parse.urlsplit(candidate)
    except ValueError as exc:
        return None, "could not parse URL: {}".format(exc)

    if parsed.scheme not in ("http", "https"):
        return None, "unsupported scheme {!r} (only http and https are supported)".format(parsed.scheme)
    if not parsed.netloc or not parsed.hostname:
        return None, "the URL has no host part"
    try:
        parsed.hostname.encode("idna")
    except (UnicodeError, ValueError):
        return None, "the host part of the URL is invalid"
    try:
        port = parsed.port  # raises ValueError for non-numeric / out-of-range ports
    except ValueError as exc:
        return None, "the port part of the URL is invalid ({})".format(exc)
    if port is not None and not (1 <= port <= 65535):
        return None, "the port part of the URL is out of range ({})".format(port)
    return urllib.parse.urlunsplit(parsed), None


def read_url_file(path: str) -> Tuple[Optional[List[str]], Optional[str]]:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            lines = handle.readlines()
    except OSError as exc:
        return None, "could not read URL file {}: {}".format(path, exc)
    urls = [line.strip() for line in lines
            if line.strip() and not line.strip().startswith("#")]
    if not urls:
        return None, "URL file {} contains no usable URLs".format(path)
    return urls, None


def parse_header_args(values: Optional[List[str]]) -> Tuple[Optional[Dict[str, str]], Optional[str]]:
    headers: Dict[str, str] = {}
    for raw in values or []:
        if ":" not in raw:
            return None, "header {!r} is missing a colon — expected 'Name: value'".format(redact(raw))
        name, value = raw.split(":", 1)
        name = name.strip()
        value = value.strip()
        if not _HEADER_NAME_RE.match(name):
            return None, "header name {!r} contains invalid characters".format(redact(name))
        if not value:
            return None, "header {!r} has an empty value".format(redact(name))
        headers[name] = value
    return headers, None


def build_headers(extra_headers: Optional[Dict[str, str]]) -> Dict[str, str]:
    merged = dict(DEFAULT_HEADERS)
    if extra_headers:
        for name, value in extra_headers.items():
            lowered = name.lower()
            for key in list(merged):
                if key.lower() == lowered:
                    del merged[key]
            merged[name] = value
    return merged


def audit_url(target_url: str, timeout: float, max_redirects: int = 10,
              extra_headers: Optional[Dict[str, str]] = None,
              cross_host: str = "block",
              audit_opts: Optional[AuditOptions] = None,
              max_body_bytes: int = 0) -> Dict[str, Any]:
    """Fetch *target_url* following its redirect chain; return the audit record.

    Never raises for expected failure modes; returns {"error": ...} instead.
    Only the supplied URL (and its own redirect chain) is contacted.
    """
    opts = audit_opts or {}
    checks = opts.get("checks")
    long_lifetime_days = int(opts.get("long_lifetime_days", 365))
    promote_context = bool(opts.get("promote_context", False))

    recorder = CookieRedirectRecorder(
        max_redirects=max_redirects,
        on_cross_host=make_cross_host_policy(cross_host),
    )
    opener = urllib.request.build_opener(recorder)  # no cookie jar: cookies never stored/re-sent

    request = urllib.request.Request(
        target_url,
        method="GET",
        headers=build_headers(extra_headers),
    )

    final_url = target_url
    final_status: Optional[int] = None
    final_set_cookie: List[str] = []
    response_headers: Dict[str, str] = {}
    http_error = None

    body_note = None

    def _drain_body(response) -> None:
        """Read at most max_body_bytes of the body and discard it; default: read nothing."""
        nonlocal body_note
        if max_body_bytes <= 0:
            body_note = ("response body not downloaded (this auditor never reads bodies; "
                         "pass --max-body-bytes N to drain up to N bytes)")
            return
        declared_raw = response.headers.get("Content-Length") if response.headers else None
        declared = None
        if declared_raw:
            try:
                declared = int(str(declared_raw).strip())
            except ValueError:
                declared = None
        if declared is not None and declared > max_body_bytes:
            body_note = "response body not read: declared Content-Length {} exceeds --max-body-bytes {}".format(declared, max_body_bytes)
            return
        try:
            chunk = response.read(max_body_bytes + 1)
        except Exception:
            body_note = "response body could not be read (network error); headers were still audited"
            return
        if len(chunk) > max_body_bytes:
            body_note = "response body truncated at {} byte(s) (--max-body-bytes); excess discarded".format(max_body_bytes)

    try:
        with opener.open(request, timeout=timeout) as response:
            final_url = response.geturl()
            final_status = response.status
            final_set_cookie = response.headers.get_all("Set-Cookie", []) or []
            response_headers = {k.lower(): v for k, v in response.headers.items()}
            _drain_body(response)
    except urllib.error.HTTPError as exc:
        http_error = exc
        final_url = exc.geturl() or target_url
        final_status = exc.code
        if exc.headers is not None:
            final_set_cookie = exc.headers.get_all("Set-Cookie", []) or []
            response_headers = {k.lower(): v for k, v in exc.headers.items()}
        _drain_body(exc)
    except urllib.error.URLError as exc:
        reason = exc.reason
        if isinstance(reason, socket.timeout):
            reason = "timed out after {} seconds".format(timeout)
        elif isinstance(reason, ssl.SSLError):
            reason = "TLS/SSL error: {}".format(reason)
        return {"target": target_url, "error": redact("could not connect to {}: {}".format(target_url, reason))}
    except (socket.timeout, TimeoutError):
        return {"target": target_url, "error": redact("request to {} timed out after {} seconds".format(target_url, timeout))}
    except ssl.SSLError as exc:
        return {"target": target_url, "error": redact("TLS/SSL error for {}: {}".format(target_url, exc))}
    except (http.client.HTTPException, ValueError, OSError) as exc:
        return {"target": target_url, "error": redact("failed to audit {}: {}".format(target_url, exc))}

    cookies = []
    for hop in recorder.redirects:
        for header in hop["set_cookie"]:
            cookies.append(parse_set_cookie(header, hop["url"], hop["status"],
                                            checks, long_lifetime_days, promote_context))
    for header in final_set_cookie:
        cookies.append(parse_set_cookie(header, final_url, final_status,
                                        checks, long_lifetime_days, promote_context))

    warning_count = sum(len(ck["warnings"]) for ck in cookies)
    issue_count = sum(1 for ck in cookies if ck.get("deductions"))
    avg_score = round(sum(ck["score"] for ck in cookies) / len(cookies)) if cookies else None

    security_headers = []
    for name, purpose in SECURITY_HEADERS:
        value = response_headers.get(name)
        if value is not None:
            security_headers.append({"name": name, "present": True,
                                     "value": redact(value)[:160], "purpose": purpose})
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
    if body_note:
        result["body_note"] = body_note
    if recorder.stop_reason:
        result["note"] = recorder.stop_reason
    elif http_error is not None:
        result["note"] = "server responded with HTTP {}; headers from this error response were still audited".format(http_error.code)
    return result


def audit_one(raw_target: str, timeout: float, max_redirects: int = 10,
              extra_headers: Optional[Dict[str, str]] = None,
              cross_host: str = "block",
              audit_opts: Optional[AuditOptions] = None,
              max_body_bytes: int = 0) -> Dict[str, Any]:
    url, error = normalize_target(raw_target)
    if error:
        return {"target": redact(str(raw_target)), "error": "invalid URL: {}".format(redact(error))}
    return audit_url(url, timeout, max_redirects, extra_headers, cross_host, audit_opts, max_body_bytes)


def run_audits(raw_targets: List[str], timeout: float, max_redirects: int, threads: int,
               extra_headers: Optional[Dict[str, str]] = None,
               cross_host: str = "block",
               audit_opts: Optional[AuditOptions] = None,
               rate_limit: float = 0.0,
               max_body_bytes: int = 0) -> List[Dict[str, Any]]:
    limiter = RateLimiter(rate_limit)

    def work(raw: str) -> Dict[str, Any]:
        limiter.wait()
        return audit_one(raw, timeout, max_redirects, extra_headers, cross_host, audit_opts, max_body_bytes)

    if len(raw_targets) > 1:
        with ThreadPoolExecutor(max_workers=threads) as pool:
            return list(pool.map(work, raw_targets))
    return [work(raw_targets[0])]


def aggregate_summary(results: List[Dict[str, Any]]) -> Dict[str, Any]:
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


def has_findings(results: List[Dict[str, Any]], fail_levels=("high", "medium", "low")) -> bool:
    """True when any audited URL has a finding with points > 0 at a fail level."""
    for r in results:
        if "error" in r:
            continue
        for ck in r["cookies"]:
            for f in ck.get("findings", []):
                if f.get("points", 0) > 0 and f.get("level") in fail_levels:
                    return True
    return False
