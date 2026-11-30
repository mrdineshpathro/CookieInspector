"""JSON export (sanitized — never contains cookie values)."""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from ..httpclient import aggregate_summary
from ..meta import __tool_name__, __version__
from ..redact import redact


def build_json_cookie(ck: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "name": redact(str(ck.get("name", "")))[:120],
        "source_url": redact(str(ck.get("source_url", "")))[:500],
        "source_status": ck.get("source_status"),
        "secure": "present" if ck.get("secure") else "missing",
        "httponly": "present" if ck.get("httponly") else "missing",
        "samesite": ck.get("samesite"),
        "samesite_detail": ck.get("samesite_detail"),
        "path": ck.get("path"),
        "domain": ck.get("domain"),
        "host_only": ck.get("host_only"),
        "partitioned": ck.get("partitioned"),
        "session_cookie": ck.get("session_cookie"),
        "expires_present": ck.get("expires_present"),
        "expires_date": ck.get("expires_date"),
        "max_age": ck.get("max_age"),
        "prefix": ck.get("prefix"),
        "malformed": ck.get("malformed", False),
        "score": ck.get("score"),
        "grade": ck.get("grade"),
        "deductions": ck.get("deductions", []),
        "findings": ck.get("findings", []),
        "warnings": ck.get("warnings", []),
        "recommendations": ck.get("recommendations", []),
    }


def build_json_report(result: Dict[str, Any],
                      comparison: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    report = {
        "tool": __tool_name__,
        "version": __version__,
        "target": redact(result["target"]),
        "final_url": redact(result.get("final_url", result["target"])),
        "http_status": result.get("http_status"),
        "redirects": [{**hop, "url": redact(hop["url"]), "location": redact(hop["location"])}
                      for hop in result.get("redirects", [])],
        "cross_host_redirects": [{**hop, "url": redact(hop["url"]), "location": redact(hop["location"])}
                                 for hop in result.get("cross_host_redirects", [])],
        "security_headers": result.get("security_headers", []),
        "cookies": [build_json_cookie(ck) for ck in result.get("cookies", [])],
        "summary": result.get("summary", {}),
    }
    if result.get("note"):
        report["note"] = redact(str(result["note"]))
    if result.get("body_note"):
        report["body_note"] = redact(str(result["body_note"]))
    if result.get("policy") is not None:
        report["policy"] = result["policy"]
    if comparison is not None:
        report["comparison"] = comparison
    if result.get("browser") is not None:
        report["browser"] = result["browser"]
    if not result.get("cookies"):
        report["message"] = "No Set-Cookie headers were found in the response(s) from this server."
    return report


def build_json_payload(results: List[Dict[str, Any]],
                       comparison: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    if len(results) == 1:
        only = results[0]
        if "error" in only:
            payload = {"tool": __tool_name__, "version": __version__,
                       "error": redact(str(only["error"])), "target": redact(str(only.get("target", "")))}
            if comparison is not None:
                payload["comparison"] = comparison
            return payload
        return build_json_report(only, comparison)

    reports = []
    for r in results:
        if "error" in r:
            reports.append({"target": redact(str(r.get("target", ""))), "error": redact(str(r["error"]))})
        else:
            reports.append(build_json_report(r))
    return {
        "tool": __tool_name__,
        "version": __version__,
        "batch": True,
        "results": reports,
        "aggregate": aggregate_summary(results),
    }
