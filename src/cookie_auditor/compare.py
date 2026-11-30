"""Compare a fresh audit against a previously saved JSON report.

Saved reports contain no cookie values (they never do), so comparisons are
safe to store and share. Cookies are matched by name; findings are matched
by (cookie name, title).
"""
from __future__ import annotations

import json
from typing import Any, Dict, List

from .meta import __tool_name__
from .redact import redact
from .scoring import grade_for_score


class CompareError(ValueError):
    """Raised when a baseline report cannot be loaded or understood."""


def load_report(path: str) -> Dict[str, Any]:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except FileNotFoundError:
        raise CompareError("baseline report not found: {}".format(path)) from None
    except json.JSONDecodeError as exc:
        raise CompareError("baseline report {} is not valid JSON: {}".format(path, exc)) from exc
    except OSError as exc:
        raise CompareError("could not read baseline report {}: {}".format(path, exc)) from exc

    if not isinstance(data, dict):
        raise CompareError("baseline report must be a JSON object")
    # Accept only reports produced by this tool.
    if data.get("tool") != __tool_name__ and "cookies" not in data:
        raise CompareError(
            "baseline report does not look like a Cookie Security Auditor JSON report "
            "(missing 'tool' marker and 'cookies' array). Generate one with: "
            "cookie-auditor --json <url> > baseline.json")
    cookies = data.get("cookies")
    if cookies is None and "results" in data:  # batch report: compare first? No — require single-target
        raise CompareError(
            "baseline report is a batch report ('results'); comparisons work on single-target "
            "reports. Pass a single URL's --json output as the baseline.")
    if not isinstance(cookies, list):
        raise CompareError("baseline report has no 'cookies' array")
    for ck in cookies:
        if not isinstance(ck, dict) or "name" not in ck or "score" not in ck:
            raise CompareError("baseline report contains a cookie entry without 'name'/'score' — regenerate it")
    data.setdefault("cookies", [])
    return data


def _finding_map(ck: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    out = {}
    for f in ck.get("findings", []):
        title = str(f.get("title", ""))
        if title:
            out[title] = f
    return out


def compare_reports(baseline: Dict[str, Any], current: Dict[str, Any]) -> Dict[str, Any]:
    """Diff two build_json_report() payloads. Returns a comparison dict."""
    old_cookies = {ck["name"]: ck for ck in baseline.get("cookies", [])}
    new_cookies = {ck["name"]: ck for ck in current.get("cookies", [])}

    added_cookies = sorted(set(new_cookies) - set(old_cookies))
    removed_cookies = sorted(set(old_cookies) - set(new_cookies))

    per_cookie: List[Dict[str, Any]] = []
    improved: List[str] = []
    regressed: List[str] = []
    fixed_findings: List[Dict[str, str]] = []
    new_findings: List[Dict[str, str]] = []

    for name in sorted(set(old_cookies) & set(new_cookies)):
        old_ck, new_ck = old_cookies[name], new_cookies[name]
        old_score = int(old_ck.get("score", 0))
        new_score = int(new_ck.get("score", 0))
        delta = new_score - old_score
        old_grade = old_ck.get("grade") or grade_for_score(old_score)
        new_grade = new_ck.get("grade") or grade_for_score(new_score)
        status = "unchanged"
        if delta > 0:
            status = "improved"
            improved.append(name)
        elif delta < 0:
            status = "regressed"
            regressed.append(name)

        old_map, new_map = _finding_map(old_ck), _finding_map(new_ck)
        for title in sorted(set(old_map) - set(new_map)):
            fixed_findings.append({"cookie": name, "title": redact(title),
                                   "level": old_map[title].get("level", "informational"),
                                   "points": old_map[title].get("points", 0)})
        for title in sorted(set(new_map) - set(old_map)):
            new_findings.append({"cookie": name, "title": redact(title),
                                 "level": new_map[title].get("level", "informational"),
                                 "points": new_map[title].get("points", 0)})

        per_cookie.append({
            "name": name,
            "old_score": old_score,
            "new_score": new_score,
            "delta": delta,
            "old_grade": old_grade,
            "new_grade": new_grade,
            "status": status,
        })

    old_avg = baseline.get("summary", {}).get("average_score")
    new_avg = current.get("summary", {}).get("average_score")

    scored_new = [f for f in new_findings if f.get("points", 0) > 0]
    scored_fixed = [f for f in fixed_findings if f.get("points", 0) > 0]
    return {
        "baseline_tool": baseline.get("tool", __tool_name__),
        "baseline_version": baseline.get("version"),
        "baseline_target": redact(baseline.get("target", "")),
        "current_target": redact(current.get("target", "")),
        "previous_score": old_avg,
        "current_score": new_avg,
        "score_delta": (new_avg - old_avg) if (new_avg is not None and old_avg is not None) else None,
        "scored_new_findings": len(scored_new),
        "scored_fixed_findings": len(scored_fixed),
        "per_cookie": per_cookie,
        "improved": improved,
        "regressed": regressed,
        "added_cookies": added_cookies,
        "removed_cookies": removed_cookies,
        "fixed_findings": fixed_findings,
        "new_findings": new_findings,
        "identical": (not added_cookies and not removed_cookies and not fixed_findings
                      and not new_findings and all(c["status"] == "unchanged" for c in per_cookie)),
    }


def comparison_verdict(comparison: Dict[str, Any]) -> str:
    if comparison["identical"]:
        return "no change"
    parts = []
    if comparison["improved"]:
        parts.append("{} improved".format(len(comparison["improved"])))
    if comparison["regressed"]:
        parts.append("{} regressed".format(len(comparison["regressed"])))
    scored_fixed = [f for f in comparison["fixed_findings"] if f.get("points", 0) > 0]
    if scored_fixed:
        parts.append("{} finding(s) fixed".format(len(scored_fixed)))
    scored_new = [f for f in comparison["new_findings"] if f.get("points", 0) > 0]
    if scored_new:
        parts.append("{} new finding(s)".format(len(scored_new)))
    if comparison["added_cookies"]:
        parts.append("{} new cookie(s)".format(len(comparison["added_cookies"])))
    if comparison["removed_cookies"]:
        parts.append("{} cookie(s) gone".format(len(comparison["removed_cookies"])))
    return ", ".join(parts) or "changed"
