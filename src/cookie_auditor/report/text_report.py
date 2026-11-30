"""Plain-text report builder (ANSI colour optional; never prints values)."""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from ..redact import redact

_ANSI = {
    "red": "31", "green": "32", "yellow": "33", "cyan": "36",
    "grey": "90", "bold": "1", "magenta": "35",
}
_LEVEL_COLOR = {"high": "red", "medium": "yellow", "low": "cyan", "informational": "grey"}


def _mk_c(use_color: bool):
    def c(color: str, text: str) -> str:
        if not use_color:
            return str(text)
        return "\033[{}m{}\033[0m".format(_ANSI.get(color, "0"), text)
    return c


def render_text(results: List[Dict[str, Any]], use_color: bool = False,
                comparison: Optional[Dict[str, Any]] = None) -> str:
    out: List[str] = []
    c = _mk_c(use_color)

    def emit(line: str = "") -> None:
        out.append(line)

    def render_result(result: Dict[str, Any]) -> None:
        if "error" in result:
            emit()
            emit("{} {} — {}".format(c("red", "[ERROR]"),
                                     redact(str(result.get("target", "?"))),
                                     redact(str(result["error"]))))
            return

        emit()
        emit(c("bold", "Audit report"))
        emit(c("grey", "─" * 60))
        emit("Target      : {}".format(redact(result["target"])))
        emit("Final URL   : {}".format(redact(result.get("final_url", result["target"]))))
        emit("HTTP status : {}".format(result.get("http_status")))

        redirects = result.get("redirects", [])
        if not redirects:
            emit("Redirects   : none")
        else:
            emit("Redirects   : {} hop(s)".format(len(redirects)))
            for i, hop in enumerate(redirects, 1):
                marker = hop.get("kind", "same-host")
                suffix = c("yellow", "  [CROSS-HOST]") if marker == "cross-host" else ""
                emit("              {}. HTTP {} {} -> {}{}".format(
                    i, hop["status"], redact(hop["url"]), redact(hop["location"]), suffix))

        if result.get("note"):
            emit(c("yellow", "Note        : {}".format(redact(str(result["note"])))))
        if result.get("body_note"):
            emit(c("grey", "Note        : {}".format(redact(str(result["body_note"])))))

        policy = result.get("policy")
        if policy:
            emit()
            emit(c("bold", "Policy-as-code") + c("grey", "  ({})".format(redact(str(policy.get("source", ""))))))
            psum = policy.get("summary", {})
            emit("    Violations: {} across {} cookie(s)   suppressed: {}   expired exceptions: {}".format(
                psum.get("total_violations", 0), psum.get("cookies_with_violations", 0),
                psum.get("suppressed", 0), psum.get("expired_exceptions", 0)))
            for v in policy.get("violations", []):
                level = v.get("severity", "high")
                badge = c(_LEVEL_COLOR.get(level, "grey"), "[{}]".format(level.upper()))
                emit("      ! {} [{}] {} — {} (expected {}, got {})".format(
                    badge, redact(str(v.get("rule", ""))), redact(str(v.get("cookie", ""))),
                    redact(str(v.get("requirement", ""))), redact(str(v.get("expected", ""))), redact(str(v.get("actual", "")))))
            for s in policy.get("suppressed", []):
                emit(c("grey", "      ~ [{}] {} — suppressed until {} ({})".format(
                    redact(str(s.get("rule", ""))), redact(str(s.get("cookie", ""))),
                    s.get("expires", "?"), redact(str(s.get("reason", ""))))))
            for e in policy.get("expired_exceptions", []):
                emit(c("yellow", "      ! [{}] {} — exception EXPIRED on {} ({}) — re-review required".format(
                    redact(str(e.get("rule", ""))), redact(str(e.get("cookie", ""))),
                    e.get("expires", "?"), redact(str(e.get("reason", ""))))))

        headers = result.get("security_headers") or []
        if headers:
            emit()
            emit(c("bold", "Response security headers")
                 + c("grey", "  (final response — informational, not scored)"))
            for item in headers:
                if item["present"]:
                    emit("    {} {:<30} {}".format(
                        c("green", "✓"), item["name"],
                        c("grey", "present — " + str(item.get("value", "")))))
                else:
                    emit("    {} {:<30} {}".format(
                        c("yellow", "✗"), item["name"],
                        c("yellow", "missing — ") + c("grey", str(item.get("purpose", "")))))

        browser = result.get("browser")
        if browser:
            emit()
            emit(c("bold", "Browser comparison (Playwright)"))
            if not browser.get("available"):
                emit(c("yellow", "    Browser mode unavailable: {}".format(redact(str(browser.get("reason", ""))))))
                if browser.get("install"):
                    for line in str(browser["install"]).splitlines():
                        emit("    " + line)
            elif not browser.get("navigated"):
                emit(c("yellow", "    Not navigated: {}".format(redact(str(browser.get("reason", ""))))))
                if browser.get("hint"):
                    emit("    hint: {}".format(browser["hint"]))
            else:
                emit(c("grey", "    final URL: {}".format(redact(str(browser.get("final_url", ""))))))
                for key, label in (("server_set", "Set by server"),
                                   ("browser_observed", "Observed in browser"),
                                   ("js_visible", "Visible to page JS"),
                                   ("js_hidden_httponly", "JS cannot read (HttpOnly)"),
                                   ("js_readable", "JS can read (not HttpOnly)"),
                                   ("set_but_missing_in_browser", "Set but NOT stored"),
                                   ("browser_only_not_in_headers", "Browser-only (JS-set)")):
                    values = browser.get(key) or []
                    emit("    {:<28} {}".format(label + ":", ", ".join(values) if values else "(none)"))
                for note in browser.get("notes", []):
                    emit("    note: " + note)
                emit(c("grey", "    " + str(browser.get("http_only_explanation", ""))))

        emit()
        cookies = result.get("cookies", [])
        if not cookies:
            emit(c("cyan", "No Set-Cookie headers were found in the response(s) from this server."))
            emit()
            emit("Cookies set via JavaScript (document.cookie) appear only with --browser-mode.")
        else:
            emit(c("bold", "Found {} Set-Cookie header(s)".format(len(cookies))))
            emit(c("grey", "Cookie values are never displayed or stored."))
            emit()
            for i, ck in enumerate(cookies, 1):
                render_cookie(i, ck, result)

        s = result.get("summary") or {}
        emit(c("grey", "─" * 60))
        policy_note = ""
        if result.get("policy"):
            policy_note = "  Policy: {} violation(s), {} suppressed.".format(
                result["policy"].get("summary", {}).get("total_violations", 0),
                result["policy"].get("summary", {}).get("suppressed", 0))
        emit(c("bold", "Summary:") + " {} cookie(s) audited, {} clean, {} with issues, {} definite warning(s). "
               "Overall score: {}/100 (grade {}).{}".format(
                   s.get("total_cookies"), s.get("cookies_clean"), s.get("cookies_with_issues"),
                   s.get("warnings"), s.get("average_score"), s.get("overall_grade"), policy_note))

    def render_cookie(i: int, ck: Dict[str, Any], result: Dict[str, Any]) -> None:
        emit(c("grey", "─" * 60))
        is_final = ck.get("source_url") == result.get("final_url") and ck.get("source_status") == result.get("http_status")
        source = "final response" if is_final else "redirect response"
        emit(c("bold", "[{}] {}".format(i, ck.get("name")))
             + c("grey", "  (source: {} @ {}, HTTP {})".format(
                 source, redact(str(ck.get("source_url"))), ck.get("source_status")))
             + "   " + c("bold", "Score: {}/100  Grade: {}".format(ck.get("score"), ck.get("grade"))))
        emit("    Secure:   {}".format(
            c("green", "present") if ck.get("secure") else c("red", "MISSING")))
        emit("    HttpOnly: {}".format(
            c("green", "present") if ck.get("httponly") else c("red", "MISSING")))
        samesite = ck.get("samesite")
        if samesite in ("Strict", "Lax"):
            emit("    SameSite: {}".format(c("green", samesite)))
        elif samesite == "None":
            emit("    SameSite: {}".format(c("yellow", "None")))
        elif samesite == "missing":
            emit("    SameSite: {}".format(c("yellow", "missing")))
        else:
            detail = " ({})".format(ck.get("samesite_detail")) if ck.get("samesite_detail") else ""
            emit("    SameSite: {}{}".format(c("red", "INVALID"), c("grey", detail)))

        path_text = ck.get("path") if ck.get("path") else c("grey", "(not set — request directory)")
        if ck.get("host_only"):
            domain_text = c("green", "host-only (omitted)")
        else:
            domain_text = c("yellow", "Domain={} (shared with subdomains)".format(ck.get("domain")))
        if ck.get("session_cookie"):
            lifetime_text = "session (no Expires/Max-Age)"
        else:
            bits = []
            if ck.get("expires_present"):
                bits.append("Expires={}".format(ck.get("expires_date") or "unparseable"))
            if ck.get("max_age") is not None:
                bits.append("Max-Age={}".format(ck.get("max_age")))
            elif ck.get("max_age_state") == "invalid":
                bits.append("Max-Age=INVALID (unparseable)")
            elif ck.get("max_age_state") == "negative":
                bits.append("Max-Age=negative (expires immediately)")
            lifetime_text = "persistent ({})".format(", ".join(bits) or "attribute set")
        emit("    Path: {}    Domain: {}".format(path_text, domain_text))
        emit("    Lifetime: {}    Partitioned: {}    Prefix: {}".format(
            lifetime_text,
            "yes" if ck.get("partitioned") else "no",
            ck.get("prefix") if ck.get("prefix") else "none"))
        emit()

        deductions = ck.get("deductions", [])
        if deductions:
            emit("    Score deductions: " + ", ".join(
                "{} (-{})".format(d["label"], d["points"]) for d in deductions))
        else:
            emit("    Score deductions: none")

        findings = ck.get("findings", [])
        issues = [f for f in findings if f.get("severity") == "issue"]
        context = [f for f in findings if f.get("severity") == "context" and f.get("points", 0) > 0]
        notes = [f for f in findings if f.get("severity") == "context" and f.get("points", 0) == 0]

        def finding_lines(title: str, items: List[Dict[str, Any]], mark: str, color: str) -> None:
            if not items:
                return
            emit("    {}:".format(title))
            for f in items:
                level = f.get("level", "informational")
                badge = c(_LEVEL_COLOR.get(level, "grey"), "[{}]".format(level.upper()))
                bd = c("grey", "  (browser-dependent: varies by browser/version)") if f.get("browser_dependent") else ""
                emit("      {} {} {}{}".format(c(color, mark), badge, f.get("title"), bd))
                emit("          Why: {}".format(f.get("detail")))
                emit("          Fix: {}".format(f.get("fix")))
                if f.get("reference"):
                    emit("          Ref: {}".format(f.get("reference")))

        finding_lines("Issues (definite problems)", issues, "!", "red")
        finding_lines("Context-dependent recommendations", context, "~", "yellow")
        if notes:
            emit("    Notes:")
            for f in notes:
                emit("      - [{}] {} — {}".format(
                    f.get("level", "informational").upper(), f.get("title"), f.get("detail")))
        emit()

    if len(results) > 1:
        for r in results:
            render_result(r)
        from ..httpclient import aggregate_summary

        agg = aggregate_summary(results)
        emit()
        emit(c("grey", "─" * 60))
        emit("{} {} URL(s) audited, {} failed — {} cookie(s), {} with issues, {} warning(s).".format(
            c("bold", "Batch summary:"), agg["urls_audited"], agg["urls_failed"],
            agg["total_cookies"], agg["cookies_with_issues"], agg["warnings"])
            + (" — average score {}/100 (grade {})".format(agg["average_score"], agg["overall_grade"])
               if agg["average_score"] is not None else "")
            + (", {} cross-host redirect(s)".format(agg["cross_host_redirects"])
               if agg["cross_host_redirects"] else ""))
    else:
        for r in results:
            render_result(r)

    if comparison:
        emit()
        emit(c("bold", "Comparison vs baseline"))
        emit(c("grey", "─" * 60))
        emit("  Baseline : {} (report v{})".format(
            redact(str(comparison.get("baseline_target", ""))),
            comparison.get("baseline_version", "?")))
        prev_s, cur_s, delta = comparison.get("previous_score"), comparison.get("current_score"), comparison.get("score_delta")
        delta_text = "(never both present)" if delta is None else ("+" if delta >= 0 else "") + str(delta)
        emit("  Score    : {} -> {} ({})".format(prev_s, cur_s, delta_text))
        for entry in comparison.get("per_cookie", []):
            sign = "+" if entry["delta"] >= 0 else ""
            emit("    {:<24} {:>3} -> {:>3}  ({}{})  {} [{} -> {}]".format(
                entry["name"], entry["old_score"], entry["new_score"], sign, entry["delta"],
                entry["status"], entry["old_grade"], entry["new_grade"]))
        if comparison.get("added_cookies"):
            emit("  New cookies       : {}".format(", ".join(comparison["added_cookies"])))
        if comparison.get("removed_cookies"):
            emit("  Cookies gone      : {}".format(", ".join(comparison["removed_cookies"])))
        for item in comparison.get("fixed_findings", []):
            if item.get("points", 0) > 0:
                emit(c("green", "  FIXED     {} — {}".format(item["cookie"], item["title"])))
            else:
                emit(c("grey", "  note gone {} — {}".format(item["cookie"], item["title"])))
        for item in comparison.get("new_findings", []):
            if item.get("points", 0) > 0:
                emit(c("red", "  REGRESSED {} — {}".format(item["cookie"], item["title"])))
            else:
                emit(c("grey", "  new note  {} — {}".format(item["cookie"], item["title"])))
        if comparison.get("identical"):
            emit("  No change since baseline.")

    return "\n".join(out) + "\n"
