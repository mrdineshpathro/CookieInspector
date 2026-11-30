"""Cookie Security Auditor — public package API."""
from .browser import (
    compare_browser_cookies,
    playwright_available,
    run_browser_audit,
    safe_browser_cookie,
)
from .cli import main
from .compare import (
    CompareError,
    compare_reports,
    comparison_verdict,
    load_report,
)
from .httpclient import (
    SECURITY_HEADERS,
    CookieRedirectRecorder,
    RateLimiter,
    aggregate_summary,
    audit_one,
    audit_url,
    build_headers,
    cross_host_reason,
    has_findings,
    make_cross_host_policy,
    normalize_target,
    origin_of,
    parse_header_args,
    read_url_file,
    run_audits,
)
from .meta import (
    BANNER,
    DEFAULT_HEADERS,
    GRADE_BANDS,
    ONE_DAY_SECONDS,
    ONE_YEAR_SECONDS,
    __tool_name__,
    __version__,
)
from .parsing import (
    ALL_CHECKS,
    SAMESITE_LABELS,
    cookie_has_issues,
    default_checks,
    finding_levels,
    parse_set_cookie,
)
from .policy import (
    PolicyError,
    evaluate_policy,
    example_policy_json,
    load_policy,
    parse_policy,
)
from .profiles import (
    PROFILES,
    ConfigError,
    example_config,
    load_config,
    resolve_options,
)
from .redact import redact, redact_url
from .report import (
    build_json_cookie,
    build_json_payload,
    build_json_report,
    render_csv,
    render_html,
    render_text,
)
from .scoring import grade_for_score
from .trend import (
    compute_trend,
    load_trend_reports,
    render_trend_html,
    render_trend_json,
    render_trend_text,
)

__all__ = [
    "BANNER", "DEFAULT_HEADERS", "GRADE_BANDS", "ONE_DAY_SECONDS", "ONE_YEAR_SECONDS",
    "__tool_name__", "__version__",
    "redact", "redact_url", "grade_for_score",
    "ALL_CHECKS", "SAMESITE_LABELS", "cookie_has_issues", "default_checks",
    "finding_levels", "parse_set_cookie",
    "CookieRedirectRecorder", "SECURITY_HEADERS", "aggregate_summary", "audit_one",
    "audit_url", "build_headers", "cross_host_reason", "has_findings",
    "make_cross_host_policy", "normalize_target", "origin_of", "parse_header_args",
    "read_url_file", "run_audits",
    "compare_browser_cookies", "playwright_available", "run_browser_audit", "safe_browser_cookie",
    "RateLimiter",
    "PolicyError", "evaluate_policy", "example_policy_json", "load_policy", "parse_policy",
    "compute_trend", "load_trend_reports", "render_trend_html", "render_trend_json", "render_trend_text",
    "PROFILES", "ConfigError", "example_config", "load_config", "resolve_options",
    "CompareError", "compare_reports", "comparison_verdict", "load_report",
    "build_json_cookie", "build_json_payload", "build_json_report",
    "render_csv", "render_html", "render_text",
    "main",
]
