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
* Audits only the supplied URL. It does not scan other hosts, follow
  links, or attempt to bypass any security control.

For authorized security testing and education only. Run it against sites
you own or have explicit permission to audit.

GitHub: https://github.com/mrdineshpathro
"""

import argparse
import json
import socket
import ssl
import sys
import http.client
import urllib.error
import urllib.parse
import urllib.request

__version__ = "1.0.0"
__tool_name__ = "Cookie Security Auditor"
USER_AGENT = "CookieSecurityAuditor/{} (+https://github.com/mrdineshpathro)".format(__version__)

BANNER = """Cookie Security Auditor
GitHub: https://github.com/mrdineshpathro
Instagram: https://www.instagram.com/mr_dineshpatro
Support: https://buymeacoffee.com/mrdineshpatro"""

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


# ---------------------------------------------------------------------------
# Redirect recorder: captures Set-Cookie headers from every redirect hop
# ---------------------------------------------------------------------------

class CookieRedirectRecorder(urllib.request.HTTPRedirectHandler):
    """HTTPRedirectHandler that records Set-Cookie headers of redirect
    responses before they are followed, so cookies set on 30x responses
    are audited too. Also keeps a short history of the redirect chain."""

    def __init__(self):
        super().__init__()
        self.redirects = []  # list of {status, url, location, set_cookie:[...]}

    def redirect_request(self, req, fp, code, msg, headers, newurl):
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

    if secure and httponly and samesite in ("Strict", "Lax", "None") and not (
        samesite == "None" and not secure
    ):
        recommendations.append("No critical issues found for this cookie.")

    return {
        "name": name,
        "source_url": source_url,
        "source_status": source_status,
        "secure": secure,
        "httponly": httponly,
        "samesite": samesite,  # 'Strict' | 'Lax' | 'None' | 'missing' | 'invalid'
        "samesite_detail": samesite_detail,
        "warnings": warnings,
        "recommendations": recommendations,
    }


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


# ---------------------------------------------------------------------------
# The audit itself
# ---------------------------------------------------------------------------

def audit_url(target_url, timeout):
    """Fetch *target_url*, following redirects, and collect cookie findings.

    Returns a result dict. Raises no exceptions for expected failure modes;
    instead returns {"error": "..."} so both output modes can handle it.
    """
    recorder = CookieRedirectRecorder()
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
    http_error = None

    try:
        with opener.open(request, timeout=timeout) as response:
            final_url = response.geturl()
            final_status = response.status
            final_set_cookie = response.headers.get_all("Set-Cookie", []) or []
    except urllib.error.HTTPError as exc:
        # 4xx/5xx (and redirect-loop) responses: still audit any
        # Set-Cookie headers they carry.
        http_error = exc
        final_url = exc.geturl() or target_url
        final_status = exc.code
        if exc.headers is not None:
            final_set_cookie = exc.headers.get_all("Set-Cookie", []) or []
    except urllib.error.URLError as exc:
        reason = exc.reason
        if isinstance(reason, socket.timeout):
            reason = "timed out after {} seconds".format(timeout)
        elif isinstance(reason, ssl.SSLError):
            reason = "TLS/SSL error: {}".format(reason)
        return {"error": "could not connect to {}: {}".format(target_url, reason)}
    except (socket.timeout, TimeoutError):
        return {"error": "request to {} timed out after {} seconds".format(target_url, timeout)}
    except ssl.SSLError as exc:
        return {"error": "TLS/SSL error for {}: {}".format(target_url, exc)}
    except (http.client.HTTPException, ValueError, OSError) as exc:
        return {"error": "failed to audit {}: {}".format(target_url, exc)}

    cookies = []
    for hop in recorder.redirects:
        for header in hop["set_cookie"]:
            cookies.append(parse_set_cookie(header, hop["url"], hop["status"]))
    for header in final_set_cookie:
        cookies.append(parse_set_cookie(header, final_url, final_status))

    warning_count = sum(len(ck["warnings"]) for ck in cookies)
    issue_count = sum(
        1 for ck in cookies
        if (not ck["secure"]) or (not ck["httponly"])
        or ck["samesite"] in ("missing", "invalid")
        or (ck["samesite"] == "None" and not ck["secure"])
        or ck["warnings"]
    )

    result = {
        "target": target_url,
        "final_url": final_url,
        "http_status": final_status,
        "redirects": [
            {"status": hop["status"], "url": hop["url"], "location": hop["location"]}
            for hop in recorder.redirects
        ],
        "cookies": cookies,
        "summary": {
            "total_cookies": len(cookies),
            "cookies_with_issues": issue_count,
            "cookies_clean": len(cookies) - issue_count,
            "warnings": warning_count,
        },
    }
    if http_error is not None:
        result["note"] = "server responded with HTTP {}; headers from this error response were still audited".format(http_error.code)
    return result


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

def _bool_mark(flag):
    return c("green", "present") if flag else c("red", "MISSING")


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
        print(c("bold", "[{}] {}".format(i, ck["name"])) + c("grey", "  (source: {}, HTTP {})".format(source, ck["source_status"])))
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
          "{} cookie(s) audited, {} clean, {} with issues, {} warning(s).".format(
              s["total_cookies"], s["cookies_clean"], s["cookies_with_issues"], s["warnings"]))


def print_json_report(result):
    report = {
        "tool": __tool_name__,
        "version": __version__,
        "target": result["target"],
        "final_url": result["final_url"],
        "http_status": result["http_status"],
        "redirects": result["redirects"],
        "cookies": [
            {
                "name": ck["name"],
                "source_url": ck["source_url"],
                "source_status": ck["source_status"],
                "secure": "present" if ck["secure"] else "missing",
                "httponly": "present" if ck["httponly"] else "missing",
                "samesite": ck["samesite"],
                "samesite_detail": ck["samesite_detail"],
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
    print(json.dumps(report, indent=2))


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
        epilog="example: cookie-auditor https://example.com\n"
               "         cookie-auditor --json https://example.com\n"
               "Exit codes: 0 = audit completed, 1 = audit failed (network/URL error), 2 = usage error.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("url", help="the target URL to audit (http:// or https://). "
                                    "A bare host is treated as https://")
    parser.add_argument("--timeout", type=float, default=10.0, metavar="SECONDS",
                        help="network timeout in seconds (default: 10.0)")
    parser.add_argument("--json", action="store_true", dest="json_output",
                        help="emit the audit report as JSON instead of text "
                             "(banner goes to stderr in this mode)")
    parser.add_argument("--version", action="version", version="{} {}".format(__tool_name__, __version__))
    return parser


def main(argv=None):
    global _USE_COLOR

    parser = build_arg_parser()
    args = parser.parse_args(argv)

    _USE_COLOR = (not args.json_output) and sys.stdout.isatty()

    # The banner is shown whenever the program starts. In JSON mode it goes
    # to stderr so stdout stays valid, machine-parseable JSON.
    banner_stream = sys.stderr if args.json_output else sys.stdout
    print(BANNER, file=banner_stream)

    if args.timeout <= 0:
        message = "--timeout must be greater than 0 seconds"
        if args.json_output:
            print(json.dumps({"error": message}))
        else:
            print(c("red", "Error:"), message, file=sys.stderr)
        return 1

    target_url, error = normalize_target(args.url)
    if error:
        message = "invalid URL: {}".format(error)
        if args.json_output:
            print(json.dumps({"error": message, "target": args.url}))
        else:
            print(c("red", "Error:"), message, file=sys.stderr)
        return 1

    result = audit_url(target_url, args.timeout)

    if "error" in result:
        if args.json_output:
            print(json.dumps({"error": result["error"], "target": target_url}))
        else:
            print(c("red", "Error:"), result["error"], file=sys.stderr)
        return 1

    if args.json_output:
        print_json_report(result)
    else:
        print_text_report(result)
    return 0


if __name__ == "__main__":
    sys.exit(main())
