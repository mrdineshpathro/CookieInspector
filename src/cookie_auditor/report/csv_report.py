"""CSV export (sanitized; formula-injection safe; never contains values)."""
from __future__ import annotations

import csv
import io
from typing import Any, Dict, List

from ..redact import redact

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _cell(value: Any) -> str:
    text = redact(str(value)) if value is not None else ""
    if text.startswith(_FORMULA_PREFIXES):
        text = "'" + text  # spreadsheet formula-injection guard
    return text


def render_csv(results: List[Dict[str, Any]]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow([
        "target", "source_url", "source_status", "cookie_name",
        "secure", "httponly", "samesite", "samesite_detail",
        "path", "domain", "host_only", "session_cookie", "expires_date", "max_age",
        "partitioned", "prefix", "score", "grade",
        "issue_findings", "context_recommendations", "deductions",
        "highest_level", "policy_violations",
    ])
    for result in results:
        if "error" in result:
            writer.writerow([_cell(result.get("target", "")), "", "", "", "", "", "", "", "", "", "", "",
                             "", "", "", "", "", "", "", "", "", "",
                             "ERROR: " + _cell(result["error"])])
            continue
        policy_violations = {}
        for v in (result.get("policy") or {}).get("violations", []):
            policy_violations[v.get("cookie")] = policy_violations.get(v.get("cookie"), 0) + 1
        for ck in result["cookies"]:
            issues = [f["title"] for f in ck.get("findings", []) if f.get("severity") == "issue"]
            context = [f["title"] for f in ck.get("findings", [])
                       if f.get("severity") == "context" and f.get("points", 0) > 0]
            deductions = "; ".join("{}: -{}".format(d["label"], d["points"])
                                   for d in ck.get("deductions", []))
            levels = [f.get("level") for f in ck.get("findings", []) if f.get("points", 0) > 0]
            highest = ""
            for level in ("high", "medium", "low", "informational"):
                if level in levels:
                    highest = level
                    break
            writer.writerow([
                _cell(result["target"]),
                _cell(ck.get("source_url", "")),
                _cell(ck.get("source_status", "")),
                _cell(ck.get("name", "")),
                "present" if ck.get("secure") else "missing",
                "present" if ck.get("httponly") else "missing",
                _cell(ck.get("samesite", "")),
                _cell(ck.get("samesite_detail", "")),
                _cell(ck.get("path", "")),
                _cell(ck.get("domain", "") or ""),
                "yes" if ck.get("host_only") else "no",
                "yes" if ck.get("session_cookie") else "no",
                _cell(ck.get("expires_date") or ""),
                _cell(ck.get("max_age") if ck.get("max_age") is not None else ""),
                "yes" if ck.get("partitioned") else "no",
                _cell(ck.get("prefix") or ""),
                _cell(ck.get("score", "")),
                _cell(ck.get("grade", "")),
                _cell("; ".join(issues)),
                _cell("; ".join(context)),
                _cell(deductions),
                _cell(highest),
                _cell(policy_violations.get(ck.get("name"), 0) if policy_violations else 0),
            ])
    return buffer.getvalue()
