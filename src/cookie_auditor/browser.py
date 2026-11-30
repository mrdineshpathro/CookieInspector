"""Optional Playwright-based browser audit.

What it does (passively; nothing is clicked or submitted):
  1. Fetches the URL over HTTP first (same protections as the normal audit).
  2. Loads the page in headless Chromium and waits for JS to run.
  3. Reads the browser's own cookie store (name + attributes, NEVER values)
     and the names visible to JavaScript via document.cookie.
  4. Compares server-set cookies with what the browser actually stored,
     and shows which cookies are readable by page JavaScript.

JavaScript can NOT read HttpOnly cookies — that is the point of the flag.
This module demonstrates that distinction without ever displaying values.
The only network traffic is to the supplied URL (plus its own redirect chain).
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from .httpclient import audit_url
from .redact import redact

_INSTALL_HELP = (
    "Playwright is not installed. Browser mode is optional.\n"
    "Install it with:\n"
    "    pip install playwright\n"
    "    python -m playwright install chromium\n"
    "or:  pip install 'cookie-security-auditor[browser]' && python -m playwright install chromium"
)


def playwright_available() -> bool:
    try:
        import playwright  # noqa: F401
        return True
    except Exception:
        return False


def safe_browser_cookie(raw: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Keep only non-secret attributes of a browser cookie. Drops value always."""
    name = raw.get("name")
    if not name or not isinstance(name, str):
        return None
    expires = raw.get("expires")
    if isinstance(expires, (int, float)) and expires and expires > 0:
        import datetime

        persistent = True
        expires_str = datetime.datetime.fromtimestamp(expires, datetime.timezone.utc).strftime("%Y-%m-%d")
    else:
        persistent = False
        expires_str = None
    return {
        "name": name,
        "path": raw.get("path", "/"),
        "domain": raw.get("domain", ""),
        "http_only": bool(raw.get("httpOnly")),
        "secure": bool(raw.get("secure")),
        "same_site": (raw.get("sameSite") or "None"),
        "persistent": persistent,
        "expires": expires_str,
    }


def compare_browser_cookies(server_records: List[Dict[str, Any]],
                            browser_cookies: List[Dict[str, Any]],
                            js_visible_names: List[str]) -> Dict[str, Any]:
    """Pure comparison of server Set-Cookie vs browser reality. Unit-tested directly."""
    server_names = sorted({ck.get("name") for ck in server_records if ck.get("name")})
    browser_names = sorted({ck.get("name") for ck in browser_cookies if ck.get("name")})
    js_visible = sorted(set(js_visible_names))

    set_but_missing = [n for n in server_names if n not in browser_names]
    browser_only = [n for n in browser_names if n not in server_names]
    js_readable = [n for n in browser_names if n in js_visible]
    js_hidden = [n for n in browser_names if n not in js_visible]

    notes: List[str] = []
    if set_but_missing:
        notes.append("Set by the server but NOT stored by the browser: " + ", ".join(set_but_missing)
                     + " (common causes: Secure cookie over plain HTTP, domain/path mismatch, or blocked by the browser).")
    if browser_only:
        notes.append("Stored by the browser but NOT present in any Set-Cookie header: " + ", ".join(browser_only)
                     + " (typically set by JavaScript, which the HTTP audit cannot see).")
    if js_hidden:
        notes.append("Not readable by page JavaScript (HttpOnly) — this is the protection working: "
                     + ", ".join(js_hidden))
    if js_readable:
        notes.append("Readable by page JavaScript (not HttpOnly): " + ", ".join(js_readable)
                     + " — any XSS payload could steal these.")
    if not browser_names:
        notes.append("The browser stored no cookies at all for this page.")

    return {
        "server_set": server_names,
        "browser_observed": browser_names,
        "js_visible": js_visible,
        "set_but_missing_in_browser": set_but_missing,
        "browser_only_not_in_headers": browser_only,
        "js_readable": js_readable,
        "js_hidden_httponly": js_hidden,
        "notes": notes,
    }


def run_browser_audit(target_url: str, timeout: float, max_redirects: int = 10,
                      extra_headers: Optional[Dict[str, str]] = None,
                      cross_host: str = "block",
                      audit_opts: Optional[Dict[str, Any]] = None,
                      max_body_bytes: int = 0) -> Dict[str, Any]:
    """HTTP audit + optional browser comparison. Never raises."""
    result = audit_url(target_url, timeout, max_redirects, extra_headers,
                       cross_host, audit_opts, max_body_bytes)

    if "error" in result:
        result["browser"] = {"available": playwright_available(), "navigated": False,
                             "reason": "HTTP audit failed; browser step skipped"}
        return result

    if not playwright_available():
        result["browser"] = {"available": False, "navigated": False,
                             "reason": "playwright-not-installed",
                             "install": _INSTALL_HELP}
        return result

    if cross_host == "block" and result.get("cross_host_redirects"):
        result["browser"] = {"available": True, "navigated": False,
                             "reason": "refused to navigate: the redirect chain leaves this host "
                                       "(--same-host-only)"}
        return result

    try:
        from playwright.sync_api import sync_playwright
    except Exception as exc:
        result["browser"] = {"available": False, "navigated": False,
                             "reason": redact("could not import playwright: {}".format(exc)),
                             "install": _INSTALL_HELP}
        return result

    browser_cookies: List[Dict[str, Any]] = []
    js_visible_names: List[str] = []
    final_url = target_url
    navigation_error: Optional[str] = None

    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            try:
                context = browser.new_context(ignore_https_errors=False)
                page = context.new_page()
                page.goto(target_url, timeout=max(timeout, 5.0) * 1000, wait_until="domcontentloaded")
                # give JS a brief moment to set cookies (bounded)
                page.wait_for_timeout(1000)
                final_url = page.url
                for raw in context.cookies():
                    item = safe_browser_cookie(raw)
                    if item:
                        browser_cookies.append(item)
                try:
                    doc_cookie = page.evaluate("() => document.cookie")
                except Exception:
                    doc_cookie = ""
                # document.cookie yields "name=value; name2=value2" — keep ONLY names, drop values.
                js_visible_names = [part.split("=", 1)[0].strip()
                                    for part in (doc_cookie or "").split(";") if part.split("=", 1)[0].strip()]
            finally:
                browser.close()
    except Exception as exc:
        first_line = str(exc).splitlines()[0] if str(exc).strip() else type(exc).__name__
        navigation_error = redact("browser navigation failed: {}".format(first_line[:300]))
        result["browser"] = {"available": True, "navigated": False,
                             "reason": navigation_error,
                             "hint": "run: python -m playwright install chromium"}
        return result

    comparison = compare_browser_cookies(result["cookies"], browser_cookies, js_visible_names)
    comparison.update({
        "available": True,
        "navigated": True,
        "final_url": redact(final_url),
        "browser_cookies": browser_cookies,
        "http_only_explanation": (
            "Page JavaScript cannot read HttpOnly cookies — the browser hides them from "
            "document.cookie by design. 'js_hidden_httponly' lists exactly those cookies; "
            "they can only be attached by the browser itself on matching requests."),
    })
    result["browser"] = comparison
    return result
