"""Standalone HTML report — no external assets, no values, no scripts."""
from __future__ import annotations

import html
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from ..httpclient import aggregate_summary
from ..meta import __version__
from ..redact import redact

INLINE_LOGO_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256" width="72" height="72" aria-hidden="true">'
    '<rect width="256" height="256" rx="48" fill="#101827"/>'
    '<path d="M128 24 207 55v61c0 51-31 90-79 116-48-26-79-65-79-116V55z" fill="#1f3a5f" stroke="#38bdf8" stroke-width="7"/>'
    '<path d="M92 128l24 24 48-52" fill="none" stroke="#4ade80" stroke-width="14" '
    'stroke-linecap="round" stroke-linejoin="round"/>'
    '</svg>'
)


def _esc(text: Any) -> str:
    return html.escape(str(text), quote=True)


def _score_class(score: float) -> str:
    if score >= 75:
        return "good"
    if score >= 50:
        return "warn"
    return "bad"


def _level_badge(level: str) -> str:
    cls = {"high": "bad", "medium": "warn", "low": "info", "informational": "note"}.get(level, "note")
    return '<span class="badge lvl-{}">{}</span>'.format(cls, _esc(str(level).upper()))


def _favicon() -> str:
    return "<link rel=\"icon\" href=\"data:image/svg+xml,{}\">".format(
        "%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 256 256'%3E%3Crect width='256' height='256' rx='48' fill='%23101827'/%3E%3Cpath d='M128 24 207 55v61c0 51-31 90-79 116-48-26-79-65-79-116V55z' fill='%231f3a5f' stroke='%2338bdf8' stroke-width='7'/%3E%3C/svg%3E")


def _security_headers_html(result: Dict[str, Any]) -> str:
    headers = result.get("security_headers") or []
    if not headers:
        return ""
    rows = []
    for item in headers:
        if item["present"]:
            rows.append('<tr><td class="ok">✓ present</td><th>{}</th><td class="muted">{}</td></tr>'.format(
                _esc(item["name"]), _esc(item.get("value", ""))))
        else:
            rows.append('<tr><td class="miss">✗ missing</td><th>{}</th><td class="muted">{}</td></tr>'.format(
                _esc(item["name"]), _esc(item.get("purpose", ""))))
    return ('<div class="panel"><h3>Response security headers '
            '<span class="muted">(final response — informational, not scored)</span></h3>'
            '<table class="headers">{}</table></div>').format("".join(rows))


def _browser_html(result: Dict[str, Any]) -> str:
    browser = result.get("browser")
    if not browser:
        return ""
    parts = ['<div class="panel browser"><h3>Browser comparison (Playwright)</h3>']
    if not browser.get("available"):
        parts.append('<p class="warn-text">Browser mode unavailable: {}</p>'.format(
            _esc(redact(str(browser.get("reason", ""))))))
        if browser.get("install"):
            parts.append("<pre>{}</pre>".format(_esc(browser["install"])))
    elif not browser.get("navigated"):
        parts.append('<p class="warn-text">Not navigated: {}</p>'.format(
            _esc(redact(str(browser.get("reason", ""))))))
        if browser.get("hint"):
            parts.append('<pre>{}</pre>'.format(_esc(browser["hint"])))
    else:
        parts.append('<p class="muted">Final URL after navigation: {}</p>'.format(
            _esc(redact(str(browser.get("final_url", ""))))))
        labels = [("server_set", "Set by server"), ("browser_observed", "Observed in browser"),
                  ("js_visible", "Visible to page JS"),
                  ("js_hidden_httponly", "JS cannot read (HttpOnly)"),
                  ("js_readable", "JS can read (not HttpOnly)"),
                  ("set_but_missing_in_browser", "Set but NOT stored"),
                  ("browser_only_not_in_headers", "Browser-only (set by JS)")]
        rows = []
        for key, label in labels:
            values = browser.get(key) or []
            rows.append("<tr><th>{}</th><td>{}</td></tr>".format(
                _esc(label), _esc(", ".join(values) if values else "(none)")))
        parts.append('<table class="headers">{}</table>'.format("".join(rows)))
        for note in browser.get("notes", []):
            parts.append('<p class="muted">note: {}</p>'.format(_esc(note)))
        parts.append('<p class="muted">{}</p>'.format(_esc(browser.get("http_only_explanation", ""))))

    browser_cookies = browser.get("browser_cookies") or []
    if browser_cookies:
        rows = []
        for ck in browser_cookies:
            rows.append(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>".format(
                    _esc(ck.get("name")),
                    "yes" if ck.get("http_only") else "no",
                    "yes" if ck.get("secure") else "no",
                    _esc(ck.get("same_site", "")),
                    "yes" if ck.get("persistent") else "session",
                    _esc(ck.get("path", ""))))
        parts.append('<h4>Cookies stored in the browser (attributes only — values never read)</h4>'
                     '<table class="headers"><tr><th>Name</th><th>HttpOnly</th><th>Secure</th>'
                     '<th>SameSite</th><th>Lifetime</th><th>Path</th></tr>{}</table>'.format("".join(rows)))
    parts.append("</div>")
    return "".join(parts)


def _findings_html(ck: Dict[str, Any]) -> str:
    findings = ck.get("findings", [])
    issues = [f for f in findings if f.get("severity") == "issue"]
    context = [f for f in findings if f.get("severity") == "context" and f.get("points", 0) > 0]
    notes = [f for f in findings if f.get("severity") == "context" and f.get("points", 0) == 0]

    blocks = []

    def render_finding(f: Dict[str, Any]) -> str:
        level = f.get("level", "informational")
        ref = f.get("reference")
        ref_html = ' <a class="doclink" href="{}" rel="noopener noreferrer">Docs ↗</a>'.format(_esc(ref)) if ref else ""
        bd_note = ' <span class="bd-note">browser-dependent</span>' if f.get("browser_dependent") else ""
        return ('<li>{badge} <strong>{title}</strong>{bd} <span class="why">(-{points} pts)</span><br>'
                '<span class="why"><strong>Why:</strong> {detail}</span><br>'
                '<span class="fix"><strong>Fix:</strong> {fix}</span>{ref}</li>').format(
            bd=bd_note,
            badge=_level_badge(level), title=_esc(f.get("title", "")),
            points=_esc(f.get("points", 0)), detail=_esc(f.get("detail", "")),
            fix=_esc(f.get("fix", "")), ref=ref_html)

    if issues:
        blocks.append('<div class="findings-block"><h4>Issues (definite problems)</h4><ul class="findings">{}</ul></div>'.format(
            "".join(render_finding(f) for f in issues)))
    if context:
        blocks.append('<div class="findings-block"><h4>Context-dependent recommendations '
                      '(apply when relevant — not all are scored failures)</h4>'
                      '<ul class="findings">{}</ul></div>'.format(
            "".join(render_finding(f) for f in context)))
    if notes:
        blocks.append('<div class="findings-block"><h4>Notes</h4><ul class="notes">{}</ul></div>'.format(
            "".join('<li>{badge} {title} — <span class="why">{detail}</span></li>'.format(
                badge=_level_badge(f.get("level", "informational")),
                title=_esc(f.get("title", "")), detail=_esc(f.get("detail", ""))) for f in notes)))
    return "".join(blocks)


def _cookie_card_html(i: int, ck: Dict[str, Any], result: Dict[str, Any]) -> str:
    score = ck.get("score", 0)
    score_cls = _score_class(score)
    is_final = ck.get("source_url") == result.get("final_url") and ck.get("source_status") == result.get("http_status")
    source = "final response" if is_final else "redirect response"

    samesite = ck.get("samesite")
    if samesite in ("Strict", "Lax"):
        ss_html = '<span class="badge good">{}</span>'.format(_esc(samesite))
    elif samesite == "None":
        ss_html = '<span class="badge warn">None</span>'
    elif samesite == "missing":
        ss_html = '<span class="badge warn">missing</span>'
    else:
        ss_html = '<span class="badge bad">INVALID</span>'

    attr_rows = [
        ("Secure", '<span class="badge {}">{}</span>'.format("good" if ck.get("secure") else "bad",
                                                              "present" if ck.get("secure") else "MISSING")),
        ("HttpOnly", '<span class="badge {}">{}</span>'.format("good" if ck.get("httponly") else "bad",
                                                                 "present" if ck.get("httponly") else "MISSING")),
        ("SameSite", ss_html),
        ("Path", _esc(ck.get("path") or "(not set)")),
        ("Domain", _esc(ck.get("domain") or "host-only")),
        ("Partitioned", "yes" if ck.get("partitioned") else "no"),
        ("Prefix", _esc(ck.get("prefix") or "none")),
        ("Lifetime", _lifetime_html(ck)),
    ]
    attrs = "".join('<div class="attr"><span class="attr-label">{}</span>'
                    '<span class="attr-value">{}</span></div>'.format(label, value)
                    for label, value in attr_rows)

    deductions = ", ".join("{} (-{})".format(d["label"], d["points"])
                           for d in ck.get("deductions", [])) or "none"

    return """<div class="cookie">
  <div class="cookie-head">
    <h3>[{i}] {name}</h3>
    <div class="score {score_cls}"><span class="score-num">{score}</span><span class="score-max">/100</span>
      <span class="grade">Grade {grade}</span></div>
  </div>
  <p class="cookie-meta">source: {source} @ {src_url} — HTTP {src_status}</p>
  <div class="attr-grid">{attrs}</div>
  <p class="deductions">Score deductions: {deductions}</p>
  {findings_html}
</div>""".format(
        i=i, name=_esc(ck.get("name")), score_cls=score_cls, score=_esc(score),
        grade=_esc(ck.get("grade")), source=_esc(source),
        src_url=_esc(redact(str(ck.get("source_url")))), src_status=_esc(ck.get("source_status")),
        attrs=attrs, deductions=_esc(deductions), findings_html=_findings_html(ck))


def _lifetime_html(ck: Dict[str, Any]) -> str:
    if ck.get("session_cookie"):
        return "session"
    bits = []
    if ck.get("expires_present"):
        bits.append("Expires={}".format(ck.get("expires_date") or "unparseable"))
    if ck.get("max_age") is not None:
        bits.append("Max-Age={}".format(ck.get("max_age")))
    return "persistent ({})".format(", ".join(bits) or "attribute set")


def _redirects_html(result: Dict[str, Any]) -> str:
    redirects = result.get("redirects", [])
    if not redirects:
        return '<p class="meta-line">Redirects: none</p>'
    rows = []
    for i, hop in enumerate(redirects, 1):
        cross = ' <span class="badge bad">CROSS-HOST</span>' if hop.get("kind") == "cross-host" else ""
        rows.append("<tr><td>{}</td><td>{}</td><td>{} → {}{}</td></tr>".format(
            i, _esc(hop["status"]), _esc(redact(hop["url"])), _esc(redact(hop["location"])), cross))
    return ('<div class="panel"><h3>Redirect chain</h3><table class="headers">'
            '<tr><th>#</th><th>HTTP</th><th>From → To</th></tr>{}</table></div>').format("".join(rows))


def _http_status_html(result: Dict[str, Any]) -> str:
    note = ""
    if result.get("note"):
        note = '<p class="warn-text">Note: {}</p>'.format(_esc(redact(str(result["note"]))))
    if result.get("body_note"):
        note += '<p class="muted">{}</p>'.format(_esc(redact(str(result["body_note"]))))
    return ('<p class="meta-line">Final URL: <code>{}</code> — HTTP status <strong>{}</strong></p>{}').format(
        _esc(redact(result.get("final_url", result["target"]))),
        _esc(result.get("http_status")), note)


def _policy_html(result: Dict[str, Any]) -> str:
    policy = result.get("policy")
    if not policy:
        return ""
    summary = policy.get("summary", {})
    parts = ['<div class="panel policy"><h3>Policy-as-code '
             '<span class="muted">({})</span></h3>'.format(_esc(redact(str(policy.get("source", ""))))),
             '<p><strong>{}</strong> violation(s) across {} cookie(s) · <strong>{}</strong> suppressed by '
             'documented exceptions · <strong>{}</strong> expired exception(s)</p>'.format(
                 _esc(summary.get("total_violations", 0)),
                 _esc(summary.get("cookies_with_violations", 0)),
                 _esc(summary.get("suppressed", 0)),
                 _esc(summary.get("expired_exceptions", 0)))]
    violations = policy.get("violations", [])
    if violations:
        rows = []
        for v in violations:
            rows.append("<tr><td>{}</td><td>{}</td><td>{}</td><td>{} → {}</td><td>{}</td></tr>".format(
                _esc(v.get("rule", "")), _esc(v.get("cookie", "")), _esc(v.get("requirement", "")),
                _esc(v.get("actual", "")), _esc(v.get("expected", "")), _esc(str(v.get("severity", "")).upper())))
        parts.append('<table class="headers"><tr><th>Rule</th><th>Cookie</th><th>Requirement</th>'
                     '<th>Actual → Expected</th><th>Severity</th></tr>{}</table>'.format("".join(rows)))
    suppressed = policy.get("suppressed", [])
    if suppressed:
        items = "".join('<li>{} — {} <span class="muted">(until {}: {})</span></li>'.format(
            _esc(s.get("cookie", "")), _esc(s.get("rule", "")),
            _esc(s.get("expires", "")), _esc(s.get("reason", ""))) for s in suppressed)
        parts.append('<h4>Suppressed by documented exceptions</h4><ul class="notes">{}</ul>'.format(items))
    expired = policy.get("expired_exceptions", [])
    if expired:
        items = "".join('<li>{} — {} <span class="muted">(EXPIRED {}: {})</span></li>'.format(
            _esc(e.get("cookie", "")), _esc(e.get("rule", "")),
            _esc(e.get("expires", "")), _esc(e.get("reason", ""))) for e in expired)
        parts.append('<h4 class="warn-text">Expired exceptions — re-review required</h4>'
                     '<ul class="notes">{}</ul>'.format(items))
    parts.append("</div>")
    return "".join(parts)


def _comparison_html(comparison: Dict[str, Any]) -> str:
    parts = ['<div class="panel comparison"><h2>Comparison vs baseline</h2>']
    parts.append('<p class="muted">Baseline: {} (report v{})</p>'.format(
        _esc(redact(str(comparison.get("baseline_target", "")))), _esc(comparison.get("baseline_version", "?"))))
    prev_s, cur_s = comparison.get("previous_score"), comparison.get("current_score")
    delta = comparison.get("score_delta")
    if prev_s is not None or cur_s is not None:
        delta_text = "" if delta is None else ("+" if delta >= 0 else "") + str(delta) + " points"
        parts.append("<p>Average score: <strong>{} → {}</strong> {}</p>".format(
            _esc(prev_s), _esc(cur_s), _esc(delta_text)))
    rows = []
    for entry in comparison.get("per_cookie", []):
        status_cls = {"improved": "good", "regressed": "bad", "unchanged": "note"}.get(entry["status"], "note")
        sign = "+" if entry["delta"] >= 0 else ""
        rows.append("<tr><td>{}</td><td>{}</td><td>{} → {} ({}{})</td>"
                    '<td><span class="badge {}">{}</span></td></tr>'.format(
                        _esc(entry["name"]), _esc(entry["old_grade"]),
                        _esc(entry["old_score"]), _esc(entry["new_score"]), sign, _esc(entry["delta"]),
                        status_cls, _esc(entry["status"].upper())))
    if rows:
        parts.append('<table class="headers"><tr><th>Cookie</th><th>Grade</th><th>Score</th><th>Status</th></tr>{}</table>'.format("".join(rows)))
    if comparison.get("added_cookies"):
        parts.append("<p><strong>New cookies:</strong> {}</p>".format(_esc(", ".join(comparison["added_cookies"]))))
    if comparison.get("removed_cookies"):
        parts.append("<p><strong>Cookies gone:</strong> {}</p>".format(_esc(", ".join(comparison["removed_cookies"]))))
    fixed_scored = [i for i in comparison.get("fixed_findings", []) if i.get("points", 0) > 0]
    fixed_notes = [i for i in comparison.get("fixed_findings", []) if i.get("points", 0) == 0]
    new_scored = [i for i in comparison.get("new_findings", []) if i.get("points", 0) > 0]
    new_notes = [i for i in comparison.get("new_findings", []) if i.get("points", 0) == 0]
    if fixed_scored:
        items = "".join("<li>{} — {} ✓ fixed</li>".format(_esc(i["cookie"]), _esc(i["title"])) for i in fixed_scored)
        parts.append('<h4>Fixed findings</h4><ul class="notes">{}</ul>'.format(items))
    if new_scored:
        items = "".join("<li>{} — {} ✗ new</li>".format(_esc(i["cookie"]), _esc(i["title"])) for i in new_scored)
        parts.append('<h4>New findings (regressions)</h4><ul class="notes">{}</ul>'.format(items))
    if fixed_notes or new_notes:
        items = "".join("<li>{} — {} (note)</li>".format(_esc(i["cookie"]), _esc(i["title"])) for i in (new_notes + fixed_notes))
        parts.append('<h4>Informational notes changed</h4><ul class="notes">{}</ul>'.format(items))
    if comparison.get("identical"):
        parts.append('<p class="muted">No change since baseline.</p>')
    parts.append("</div>")
    return "".join(parts)


def render_html(results: List[Dict[str, Any]],
                comparison: Optional[Dict[str, Any]] = None) -> str:
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    sections = []
    if len(results) > 1:
        agg = aggregate_summary(results)
        score_text = (" — average score {}/100 (grade {})".format(agg["average_score"], agg["overall_grade"])
                      if agg["average_score"] is not None else "")
        cross_text = (", {} cross-host redirect(s)".format(agg["cross_host_redirects"])
                      if agg["cross_host_redirects"] else "")
        sections.append(
            '<div class="panel aggregate"><h2>Batch summary</h2><p>{} URL(s) audited, '
            '{} failed — {} cookie(s), {} with issues, {} warning(s){}{}.</p></div>'.format(
                agg["urls_audited"], agg["urls_failed"], agg["total_cookies"],
                agg["cookies_with_issues"], agg["warnings"], score_text, cross_text))

    for result in results:
        if "error" in result:
            sections.append('<div class="panel error"><h2>{}</h2><p>ERROR: {}</p></div>'.format(
                _esc(redact(str(result.get("target", "?")))), _esc(redact(str(result["error"])))))
            continue
        parts = ['<section class="result"><h1>{}</h1>'.format(_esc(redact(result["target"])))]
        parts.append(_http_status_html(result))
        parts.append(_redirects_html(result))
        parts.append(_security_headers_html(result))
        parts.append(_policy_html(result))
        parts.append(_browser_html(result))
        if not result.get("cookies"):
            parts.append('<div class="panel"><h3>No cookies</h3><p>No Set-Cookie headers were '
                         'found in the response(s). Cookies set via JavaScript '
                         '(document.cookie) require <code>--browser-mode</code>.</p></div>')
        else:
            parts.append('<p class="muted">Found {} Set-Cookie header(s). '
                         'Cookie values are never displayed or stored.</p>'.format(len(result["cookies"])))
            for i, ck in enumerate(result["cookies"], 1):
                parts.append(_cookie_card_html(i, ck, result))
        parts.append('</section>')
        sections.append("\n".join(parts))

    if comparison is not None:
        sections.append(_comparison_html(comparison))

    body = "\n".join(sections)
    return _HTML_TEMPLATE.format(
        favicon=_favicon(),
        logo=INLINE_LOGO_SVG,
        generated=_esc(generated),
        body=body,
        version=_esc(__version__),
    )


_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
{favicon}
<title>Cookie Security Auditor — Report</title>
<style>
  :root {{ color-scheme: dark; }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: 'Segoe UI', system-ui, -apple-system, sans-serif;
         background: #0b1220; color: #dbe4f0; line-height: 1.5; }}
  header.masthead {{ display: flex; align-items: center; gap: 1.25rem; padding: 1.25rem 2rem;
         background: #101827; border-bottom: 2px solid #38bdf8; }}
  header.masthead h1 {{ margin: 0; font-size: 1.5rem; color: #f8fafc; }}
  header.masthead p {{ margin: .15rem 0 0; color: #7dd3fc; font-size: .82rem; }}
  main {{ max-width: 1080px; margin: 0 auto; padding: 1.5rem; }}
  h1 {{ color: #f1f5f9; word-break: break-all; }}
  .panel {{ background: #111c2e; border: 1px solid #1f3a5f; border-radius: 10px;
           padding: 1rem 1.25rem; margin: 1rem 0; }}
  .panel h2, .panel h3 {{ margin: .1rem 0 .6rem; color: #e2e8f0; }}
  .meta-line {{ color: #9fb3cc; word-break: break-all; }}
  .meta-line code {{ background: #0e1728; padding: .1rem .4rem; border-radius: 4px; }}
  .headers {{ width: 100%; border-collapse: collapse; font-size: .9rem; }}
  .headers th, .headers td {{ text-align: left; padding: .35rem .5rem; border-bottom: 1px solid #1f3a5f; vertical-align: top; }}
  .headers th {{ color: #7dd3fc; }}
  .headers tr:last-child th, .headers tr:last-child td {{ border-bottom: none; }}
  .headers .ok {{ color: #4ade80; }}
  .headers .miss {{ color: #facc15; }}
  .muted {{ color: #8aa0b8; font-size: .85rem; }}
  .warn-text {{ color: #facc15; }}
  .cookie {{ background: #131f33; border: 1px solid #24405f; border-radius: 10px;
            margin: 1rem 0; padding: 1rem 1.25rem; }}
  .cookie-head {{ display: flex; justify-content: space-between; align-items: center; gap: 1rem; flex-wrap: wrap; }}
  .cookie-head h3 {{ margin: 0; color: #f1f5f9; word-break: break-all; }}
  .cookie-meta {{ color: #8aa0b8; font-size: .78rem; margin: .3rem 0 .75rem; word-break: break-all; }}
  .score {{ display: flex; align-items: baseline; gap: .3rem; padding: .25rem .75rem;
           border-radius: 8px; border: 1px solid; }}
  .score.good {{ color: #4ade80; border-color: #4ade80; }}
  .score.warn {{ color: #facc15; border-color: #facc15; }}
  .score.bad {{ color: #f87171; border-color: #f87171; }}
  .score-num {{ font-size: 1.4rem; font-weight: 700; }}
  .score-max {{ font-size: .8rem; opacity: .8; }}
  .grade {{ font-weight: 700; margin-left: .4rem; }}
  .attr-grid {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(210px, 1fr)); gap: .4rem; }}
  .attr {{ background: #0e1728; border-radius: 6px; padding: .35rem .6rem; }}
  .attr-label {{ display: block; font-size: .68rem; text-transform: uppercase; color: #7dd3fc; letter-spacing: .05em; }}
  .attr-value {{ color: #e2e8f0; word-break: break-word; }}
  .badge {{ display: inline-block; padding: .05rem .5rem; border-radius: 999px; font-size: .72rem; font-weight: 600; }}
  .badge.good {{ background: #052e16; color: #4ade80; border: 1px solid #16a34a; }}
  .badge.warn {{ background: #2f2103; color: #facc15; border: 1px solid #ca8a04; }}
  .badge.bad {{ background: #2f0b0b; color: #f87171; border: 1px solid #dc2626; }}
  .badge.info {{ background: #0b2a3f; color: #38bdf8; border: 1px solid #0284c7; }}
  .badge.note {{ background: #1e293b; color: #9fb3cc; border: 1px solid #475569; }}
  .badge.lvl-bad {{ background: #2f0b0b; color: #f87171; border: 1px solid #dc2626; }}
  .badge.lvl-warn {{ background: #2f2103; color: #facc15; border: 1px solid #ca8a04; }}
  .badge.lvl-info {{ background: #0b2a3f; color: #38bdf8; border: 1px solid #0284c7; }}
  .badge.lvl-note {{ background: #1e293b; color: #9fb3cc; border: 1px solid #475569; }}
  .deductions {{ color: #c4b5fd; font-size: .85rem; }}
  .findings-block h4 {{ margin: .8rem 0 .2rem; color: #cbd5e1; font-size: .78rem; text-transform: uppercase; letter-spacing: .06em; }}
  ul.findings {{ margin: 0; padding-left: 1.2rem; }}
  ul.findings li {{ margin: .5rem 0; }}
  .why {{ color: #9fb3cc; font-size: .83rem; }}
  .fix {{ color: #86efac; font-size: .83rem; }}
  .doclink {{ color: #7dd3fc; font-size: .78rem; white-space: nowrap; }}
  .bd-note {{ display: inline-block; background: #1e293b; color: #93c5fd; border: 1px solid #3b82f6;
             border-radius: 999px; font-size: .68rem; padding: .02rem .45rem; vertical-align: middle; }}
  ul.notes {{ margin: 0; padding-left: 1.2rem; }}
  ul.notes li {{ color: #9fb3cc; font-size: .83rem; margin: .3rem 0; }}
  pre {{ background: #0e1728; border-radius: 6px; padding: .6rem .8rem; overflow-x: auto; font-size: .8rem; }}
  footer {{ padding: 1.25rem 2rem 2.5rem; color: #64748b; font-size: .8rem; border-top: 1px solid #1f3a5f; }}
  footer a {{ color: #38bdf8; }}
  .error {{ border-color: #dc2626; }}
  @media print {{ body {{ background: #fff; color: #111; }} .panel, .cookie {{ background: #fff; border-color: #ccc; }}
    header.masthead {{ background: #fff; border-color: #333; }} header.masthead h1 {{ color: #111; }} }}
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
"""
