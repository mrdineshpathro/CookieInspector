"""Trend reports: compare sanitized JSON reports over time.

Input reports are produced by ``cookie-auditor --json <url>``. They never
contain cookie values, so trend reports are safe to archive and share.

Classification of findings across the ordered report series:
  new        — present in the latest report, absent from every earlier one
  resolved   — present in at least one earlier report, absent from the latest
  recurring  — present in the latest report AND in at least one earlier one
"""
from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple

from .compare import CompareError, load_report
from .meta import __tool_name__, __version__
from .redact import redact
from .scoring import grade_for_score

TREND_MIN_REPORTS = 2


def load_trend_reports(paths: List[str]) -> List[Tuple[str, Dict[str, Any]]]:
    """Load and validate single-target JSON reports, in chronological order."""
    if len(paths) < TREND_MIN_REPORTS:
        raise CompareError("--trend requires at least {} reports, got {}".format(
            TREND_MIN_REPORTS, len(paths)))
    loaded: List[Tuple[str, Dict[str, Any]]] = []
    for path in paths:
        loaded.append((path, load_report(path)))
    targets = {redact(str(report.get("target", ""))) for _, report in loaded}
    if len(targets) > 1:
        # Allowed, but worth surfacing: the caller prints a warning. We keep
        # the paths order as given rather than guessing at a chronology.
        pass
    return loaded


def _finding_index(report: Dict[str, Any]) -> List[Dict[str, Any]]:
    findings = []
    for ck in report.get("cookies", []):
        name = str(ck.get("name", ""))
        for f in ck.get("findings", []):
            points = int(f.get("points", 0) or 0)
            if points <= 0:
                continue
            findings.append({
                "cookie": name,
                "title": str(f.get("title", "")),
                "level": f.get("level", "informational"),
                "points": points,
            })
    return findings


def _cookie_set(report: Dict[str, Any]) -> set:
    return {str(ck.get("name", "")) for ck in report.get("cookies", []) if ck.get("name")}


def compute_trend(reports: List[Tuple[str, Dict[str, Any]]]) -> Dict[str, Any]:
    """Compute a trend summary over the ordered series of reports."""
    series = []
    for path, report in reports:
        score = report.get("summary", {}).get("average_score")
        grade = report.get("summary", {}).get("overall_grade")
        if grade is None and score is not None:
            grade = grade_for_score(score)
        series.append({
            "path": path,
            "target": redact(str(report.get("target", ""))),
            "version": report.get("version"),
            "total_cookies": report.get("summary", {}).get("total_cookies", 0),
            "cookies_with_issues": report.get("summary", {}).get("cookies_with_issues", 0),
            "warnings": report.get("summary", {}).get("warnings", 0),
            "average_score": score,
            "overall_grade": grade,
        })

    # Finding presence across the series
    tracked: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for index, (_, report) in enumerate(reports):
        for finding in _finding_index(report):
            key = (finding["cookie"], finding["title"])
            rec = tracked.setdefault(key, {
                "cookie": finding["cookie"],
                "title": redact(finding["title"]),
                "level": finding["level"],
                "points": finding["points"],
                "reports": [],
            })
            if index not in rec["reports"]:
                rec["reports"].append(index)
            # keep the highest-severity sighting
            order = {"high": 3, "medium": 2, "low": 1, "informational": 0}
            if order.get(finding["level"], 0) > order.get(rec["level"], 0):
                rec["level"] = finding["level"]
                rec["points"] = finding["points"]

    last = len(series) - 1
    new_findings: List[Dict[str, Any]] = []
    resolved_findings: List[Dict[str, Any]] = []
    recurring_findings: List[Dict[str, Any]] = []
    for rec in tracked.values():
        in_last = last in rec["reports"]
        earlier = [i for i in rec["reports"] if i != last]
        if in_last and earlier:
            recurring_findings.append({**rec, "seen_in": len(rec["reports"])})
        elif in_last:
            new_findings.append(rec)
        elif earlier:
            resolved_findings.append(rec)

    for group in (new_findings, resolved_findings, recurring_findings):
        group.sort(key=lambda f: (f["cookie"], f["title"]))

    first_cookies = _cookie_set(reports[0][1])
    last_cookies = _cookie_set(reports[-1][1])
    first_score = series[0]["average_score"]
    last_score = series[-1]["average_score"]
    delta = (last_score - first_score) if (first_score is not None and last_score is not None) else None

    return {
        "tool": __tool_name__,
        "version": __version__,
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "report_count": len(series),
        "targets": [s["target"] for s in series],
        "paths": [s["path"] for s in series],
        "score_series": [
            {"report": s["path"], "target": s["target"], "average_score": s["average_score"],
             "overall_grade": s["overall_grade"], "total_cookies": s["total_cookies"],
             "cookies_with_issues": s["cookies_with_issues"], "warnings": s["warnings"]}
            for s in series
        ],
        "score_delta": delta,
        "new_findings": new_findings,
        "resolved_findings": resolved_findings,
        "recurring_findings": recurring_findings,
        "cookies_added": sorted(last_cookies - first_cookies),
        "cookies_removed": sorted(first_cookies - last_cookies),
        "summary": {
            "new": len(new_findings),
            "resolved": len(resolved_findings),
            "recurring": len(recurring_findings),
            "cookies_added": len(last_cookies - first_cookies),
            "cookies_removed": len(first_cookies - last_cookies),
            "score_delta": delta,
        },
        "identical": (not new_findings and not resolved_findings
                      and not (last_cookies - first_cookies) and not (first_cookies - last_cookies)
                      and (delta == 0 or delta is None)),
    }


def render_trend_text(trend: Dict[str, Any]) -> str:
    lines = []
    emit = lines.append
    emit("Cookie Security Auditor — trend over {} report(s)".format(trend["report_count"]))
    emit("-" * 60)
    for i, point in enumerate(trend["score_series"], 1):
        emit("  {}. {:<40} score {:>4} grade {:<2} cookies {:>3} ({:>2} with issues)".format(
            i, point["target"], point["average_score"], point["overall_grade"],
            point["total_cookies"], point["cookies_with_issues"]))
    delta = trend["score_delta"]
    if delta is not None:
        emit("  Score delta (first -> last): {}{}".format("+" if delta >= 0 else "", delta))
    emit("")

    def block(title: str, items: List[Dict[str, Any]], marker: str) -> None:
        emit("{} ({}):".format(title, len(items)))
        if not items:
            emit("  (none)")
            return
        for f in items:
            extra = " — seen in {} report(s)".format(f["seen_in"]) if f.get("seen_in") else ""
            emit("  {} [{:<13}] {:<24} {}{}".format(marker, f["level"].upper(), f["cookie"], f["title"][:80], extra))

    block("New findings (in latest report only)", trend["new_findings"], "+")
    block("Resolved findings (gone since earlier reports)", trend["resolved_findings"], "✓")
    block("Recurring findings (still present after >= 1 earlier report)", trend["recurring_findings"], "~")
    if trend["cookies_added"]:
        emit("Cookies added since first report: {}".format(", ".join(trend["cookies_added"])))
    if trend["cookies_removed"]:
        emit("Cookies removed since first report: {}".format(", ".join(trend["cookies_removed"])))
    if trend["identical"]:
        emit("No change across the report series.")
    emit("")
    emit("Reports: " + " -> ".join(trend["paths"]))
    return "\n".join(lines) + "\n"


def render_trend_json(trend: Dict[str, Any]) -> str:
    return json.dumps(trend, indent=2)


def _esc(text: Any) -> str:
    return html.escape(str(text), quote=True)


def render_trend_html(trend: Dict[str, Any]) -> str:
    generated = trend.get("generated", "")
    series_rows = []
    for point in trend["score_series"]:
        score = point["average_score"]
        width = score if isinstance(score, (int, float)) else 0
        cls = "good" if (score or 0) >= 75 else ("warn" if (score or 0) >= 50 else "bad")
        series_rows.append(
            '<tr><td class="muted">{path}</td><td>{target}</td>'
            '<td><div class="bar"><div class="fill {cls}" style="width:{width}%"></div></div></td>'
            '<td class="num">{score}</td><td class="num">{grade}</td><td class="num">{cookies} ({issues})</td></tr>'
            .format(path=_esc(point["report"]), target=_esc(point["target"]),
                    cls=cls, width=width, score=_esc(score), grade=_esc(point["overall_grade"]),
                    cookies=_esc(point["total_cookies"]), issues=_esc(point["cookies_with_issues"])))

    def finding_rows(items: List[Dict[str, Any]], empty: str) -> str:
        if not items:
            return '<tr><td class="muted" colspan="4">{}</td></tr>'.format(empty)
        rows = []
        for f in items:
            level = str(f.get("level", "informational")).lower()
            rows.append('<tr><td><span class="badge lvl-{level}">{level_upper}</span></td>'
                        '<td>{cookie}</td><td>{title}</td><td class="num">{points}</td></tr>'.format(
                            level=_esc(level), level_upper=_esc(level.upper()),
                            cookie=_esc(f["cookie"]), title=_esc(f["title"]), points=_esc(f["points"])))
        return "".join(rows)

    delta = trend["score_delta"]
    delta_text = ("+" if (delta or 0) >= 0 else "") + (str(delta) if delta is not None else "n/a")
    identical_note = '<p class="muted">No change across the report series.</p>' if trend["identical"] else ""

    return _TREND_TEMPLATE.format(
        generated=_esc(generated),
        version=_esc(__version__),
        report_count=_esc(trend["report_count"]),
        delta=_esc(delta_text),
        series_rows="".join(series_rows),
        new_rows=finding_rows(trend["new_findings"], "No new findings."),
        resolved_rows=finding_rows(trend["resolved_findings"], "No resolved findings."),
        recurring_rows=finding_rows(trend["recurring_findings"], "No recurring findings."),
        new_count=_esc(trend["summary"]["new"]),
        resolved_count=_esc(trend["summary"]["resolved"]),
        recurring_count=_esc(trend["summary"]["recurring"]),
        added=_esc(", ".join(trend["cookies_added"]) or "(none)"),
        removed=_esc(", ".join(trend["cookies_removed"]) or "(none)"),
        identical_note=identical_note,
        reports_list=_esc(" → ".join(trend["paths"])),
    )


_TREND_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Cookie Security Auditor — Trend Dashboard</title>
<style>
  :root {{ color-scheme: dark; }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: 'Segoe UI', system-ui, -apple-system, sans-serif;
         background: #0b1220; color: #dbe4f0; line-height: 1.5; }}
  header.masthead {{ padding: 1.25rem 2rem; background: #101827; border-bottom: 2px solid #38bdf8; }}
  header.masthead h1 {{ margin: 0; font-size: 1.5rem; color: #f8fafc; }}
  header.masthead p {{ margin: .15rem 0 0; color: #7dd3fc; font-size: .82rem; word-break: break-all; }}
  main {{ max-width: 1080px; margin: 0 auto; padding: 1.5rem; }}
  .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: .75rem; margin: 1rem 0; }}
  .kpi {{ background: #131f33; border: 1px solid #24405f; border-radius: 10px; padding: .75rem 1rem; text-align: center; }}
  .kpi .num {{ font-size: 1.6rem; font-weight: 700; }}
  .kpi.new .num {{ color: #f87171; }}
  .kpi.resolved .num {{ color: #4ade80; }}
  .kpi.recurring .num {{ color: #facc15; }}
  .kpi.delta .num {{ color: #7dd3fc; }}
  .panel {{ background: #111c2e; border: 1px solid #1f3a5f; border-radius: 10px; padding: 1rem 1.25rem; margin: 1rem 0; }}
  .panel h2 {{ margin: .1rem 0 .6rem; color: #e2e8f0; font-size: 1.1rem; }}
  table {{ width: 100%; border-collapse: collapse; font-size: .88rem; }}
  th, td {{ text-align: left; padding: .35rem .5rem; border-bottom: 1px solid #1f3a5f; vertical-align: middle; }}
  th {{ color: #7dd3fc; }}
  .muted {{ color: #8aa0b8; font-size: .82rem; word-break: break-all; }}
  .num {{ text-align: right; font-variant-numeric: tabular-nums; }}
  .bar {{ background: #0e1728; border-radius: 4px; height: 12px; overflow: hidden; min-width: 120px; }}
  .fill {{ height: 100%; }}
  .fill.good {{ background: #22c55e; }}
  .fill.warn {{ background: #eab308; }}
  .fill.bad {{ background: #ef4444; }}
  .badge {{ display: inline-block; padding: .05rem .5rem; border-radius: 999px; font-size: .7rem; font-weight: 700; }}
  .badge.lvl-high {{ background: #2f0b0b; color: #f87171; border: 1px solid #dc2626; }}
  .badge.lvl-medium {{ background: #2f2103; color: #facc15; border: 1px solid #ca8a04; }}
  .badge.lvl-low {{ background: #0b2a3f; color: #38bdf8; border: 1px solid #0284c7; }}
  .badge.lvl-informational {{ background: #1e293b; color: #9fb3cc; border: 1px solid #475569; }}
  footer {{ padding: 1.25rem 2rem 2.5rem; color: #64748b; font-size: .8rem; border-top: 1px solid #1f3a5f; }}
  footer a {{ color: #38bdf8; }}
</style>
</head>
<body>
<header class="masthead">
  <h1>Cookie Security Auditor — Trend Dashboard</h1>
  <p>Generated {generated} · {report_count} sanitized reports compared · Cookie values are never included</p>
</header>
<main>
  <div class="kpis">
    <div class="kpi new"><div class="num">{new_count}</div><div>New findings</div></div>
    <div class="kpi resolved"><div class="num">{resolved_count}</div><div>Resolved findings</div></div>
    <div class="kpi recurring"><div class="num">{recurring_count}</div><div>Recurring findings</div></div>
    <div class="kpi delta"><div class="num">{delta}</div><div>Score delta</div></div>
  </div>
  {identical_note}
  <div class="panel">
    <h2>Score over time</h2>
    <table>
      <tr><th>Report</th><th>Target</th><th>Score</th><th>/100</th><th>Grade</th><th>Cookies (issues)</th></tr>
      {series_rows}
    </table>
  </div>
  <div class="panel">
    <h2>New findings (in latest report only)</h2>
    <table><tr><th>Level</th><th>Cookie</th><th>Finding</th><th>Pts</th></tr>{new_rows}</table>
  </div>
  <div class="panel">
    <h2>Resolved findings (gone since earlier reports)</h2>
    <table><tr><th>Level</th><th>Cookie</th><th>Finding</th><th>Pts</th></tr>{resolved_rows}</table>
  </div>
  <div class="panel">
    <h2>Recurring findings (still present)</h2>
    <table><tr><th>Level</th><th>Cookie</th><th>Finding</th><th>Pts</th></tr>{recurring_rows}</table>
  </div>
  <div class="panel">
    <h2>Cookie inventory changes</h2>
    <p><strong>Added:</strong> {added}</p>
    <p><strong>Removed:</strong> {removed}</p>
  </div>
</main>
<footer>
  Cookie Security Auditor v{version} — trend of sanitized reports: {reports_list}<br>
  For authorized security testing only. <a href="https://github.com/mrdineshpathro">GitHub</a> ·
  <a href="https://www.instagram.com/mr_dineshpatro">Instagram</a> ·
  <a href="https://buymeacoffee.com/mrdineshpathro">Support on Buy Me a Coffee</a>
</footer>
</body>
</html>
"""
