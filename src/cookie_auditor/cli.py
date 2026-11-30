"""Command-line interface for Cookie Security Auditor."""
from __future__ import annotations

import argparse
import json
import os
import shlex
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .browser import run_browser_audit
from .compare import CompareError, compare_reports, comparison_verdict, load_report
from .httpclient import (
    aggregate_summary,
    has_findings,
    parse_header_args,
    read_url_file,
    run_audits,
)
from .meta import BANNER, __tool_name__, __version__
from .policy import PolicyError, evaluate_policy, example_policy_json, load_policy
from .profiles import PROFILES, ConfigError, example_config, resolve_options
from .redact import redact
from .report import (
    build_json_payload,
    build_json_report,
    render_csv,
    render_html,
    render_text,
)
from .trend import compute_trend, load_trend_reports, render_trend_html, render_trend_json, render_trend_text

LIMITATIONS_TEXT = """\
What Cookie Security Auditor checks (from HTTP Set-Cookie headers only):
  - Secure, HttpOnly, SameSite (Strict/Lax/None/missing/invalid)
  - Domain, Path, Expires, Max-Age, Partitioned, __Host-/__Secure- prefixes
  - Definite problems vs context-dependent recommendations, each explained
    with a practical fix, a severity level (High/Medium/Low/Informational),
    and weighed into a 0-100 score (A-F grade)
  - Set-Cookie headers on redirect (30x) and error (4xx/5xx) responses
  - Cross-host redirects are flagged BEFORE being followed; the default
    warns then follows, --ask-redirects asks first, --same-host-only refuses
  - Response security headers (HSTS, CSP, ...) as informational context,
    which the 'basic' profile skips
  - Optional browser mode (--browser-mode) loads the page in headless
    Chromium and compares the browser's cookie store with the HTTP headers

Important browser-mode facts:
  - JavaScript CANNOT read HttpOnly cookies. document.cookie hides them by
    design. Browser mode reports exactly which cookies are JS-visible and
    which are not - values are never read, displayed or exported either way.
  - Cookies set by JavaScript (document.cookie) are invisible to the HTTP
    audit; use --browser-mode to see them.

Limitations of auditing cookies from HTTP responses alone:
  - Receiving Secure/HttpOnly says nothing about whether the app actually
    needs the cookie or handles the session securely server-side.
  - SameSite presence does not prove the app is CSRF-safe end to end.
  - Secure does not encrypt anything by itself; it only asks the browser
    not to send the cookie over plain HTTP.
  - A point-in-time header audit says nothing about cookies set on other
    paths, subdomains, or inside error flows not hit.
  - HSTS/CSP and friends are reported as informational context only.
  - Cookie *values* and credentials (Authorization headers, tokens in URLs)
    are never examined, stored, logged or exported - only names and
    attributes. This is by design.
  - Only the URL(s) you supply (and their own redirect chains) are ever
    contacted. This tool does not crawl, brute-force, or bypass any
    authentication or security control.
"""

MENU_HELP_TEXT = """\
Interactive menu — enter the number of an option, or 'q' to quit.

  1) Audit a URL (full text report)
  2) Audit a URL (JSON output)
  3) Audit URLs from a file (batch, concurrent)
  4) Browser-mode audit of a URL (headless Chromium; needs Playwright)
  5) Export a report for a URL (.html/.csv/.json/.txt)
  6) Compare an audit against a saved baseline report
  7) Settings (profile, timeout, max-redirects, cross-host policy, color, headers)
  8) What this tool checks & known limitations
  9) Show --help (command-line usage)
  q) Quit
"""

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2
EXIT_FINDINGS = 3
EXIT_POLICY = 4

FAIL_ORDER = ["informational", "low", "medium", "high"]


def levels_at_or_above(level: str) -> Tuple[str, ...]:
    return tuple(FAIL_ORDER[FAIL_ORDER.index(level):])


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cookie-auditor",
        description="Audit the Set-Cookie headers returned by a URL and report "
                    "whether each cookie sets Secure, HttpOnly and SameSite (plus "
                    "Domain, Path, Expires and Max-Age). Redirect responses are "
                    "followed and their Set-Cookie headers are audited too. "
                    "Cookie values are never shown, logged or stored. "
                    "For authorized testing only.",
        epilog="For authorized security testing only — audit systems you own or are\n"
               "explicitly authorized to test. This tool never crawls or discovers URLs.\n\n"
               "examples:\n"
               "  cookie-auditor https://example.com\n"
               "  cookie-auditor                     (interactive menu, when stdin is a terminal)\n"
               "  cookie-auditor -i                  (force interactive menu)\n"
               "  cookie-auditor --profile strict https://example.com\n"
               "  cookie-auditor --browser-mode https://example.com   (needs Playwright)\n"
               "  cookie-auditor --json https://example.com > baseline.json\n"
               "  cookie-auditor --compare baseline.json https://example.com\n"
               "  cookie-auditor --trend week1.json week2.json week3.json --output trend.html\n"
               "  cookie-auditor --ci --fail-on-level medium https://staging.example.com\n"
               "  cookie-auditor --policy policy.yaml https://example.com\n"
               "  cookie-auditor --config auditor.json https://example.com\n"
               "  cookie-auditor --example-config > auditor.json\n"
               "  cookie-auditor --example-policy > policy.yaml\n"
               "  cookie-auditor --header 'Authorization: Bearer XXX' https://example.com\n"
               "  cookie-auditor --file urls.txt --threads 16 --rate-limit 2 --output report.html\n"
               "  cookie-auditor --ci --policy policy.yaml https://staging.example.com  (CI gate)\n"
               "  cookie-auditor --allow-cross-host-redirects https://example.com  (follow, with warning)\n"
               "  cookie-auditor --no-color https://example.com                 (disable ANSI colour)\n\n"
               "Exit codes: 0 = audit completed and gates passed,\n"
               "1 = audit failed (network/URL/output/baseline error),\n"
               "2 = usage error (bad flag, unreadable config/policy),\n"
               "3 = findings at or above --fail-on-level threshold,\n"
               "4 = policy violations (only with --policy, unless --no-fail-on-policy).\n\n"
               "Interactive mode is used when no URL/--file is given and stdin is a terminal,\n"
               "or when -i/--interactive is passed. --ci never prompts and never enters the menu.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("url", nargs="?",
                        help="the target URL to audit (http:// or https://). "
                             "A bare host is treated as https://")
    parser.add_argument("-i", "--interactive", action="store_true",
                        help="launch the interactive terminal menu")
    parser.add_argument("--file", metavar="FILE",
                        help="audit every URL listed in FILE (one per line; blank lines "
                             "and lines starting with # are ignored)")
    parser.add_argument("--threads", type=int, default=None, metavar="N",
                        help="concurrent workers for --file batch mode (default: 8)")
    parser.add_argument("--max-redirects", type=int, default=None, metavar="N",
                        help="maximum number of redirects to follow (default: 10; "
                             "0 audits the redirect response without following it)")
    parser.add_argument("--timeout", type=float, default=None, metavar="SECONDS",
                        help="network timeout in seconds (default: 10.0)")
    parser.add_argument("--profile", choices=sorted(PROFILES), default=None,
                        help="audit profile: basic (fast triage), standard (default), "
                             "strict (all checks, context findings count, 30-day lifetime cap)")
    parser.add_argument("--config", metavar="FILE",
                        help="JSON configuration file (profile, checks, thresholds, output prefs). "
                             "See --example-config. CLI flags override the config file.")
    parser.add_argument("--example-config", action="store_true",
                        help="print a documented example configuration to stdout and exit")
    parser.add_argument("--show-config", action="store_true",
                        help="print the effective configuration (redacted) and exit")
    parser.add_argument("--browser-mode", action="store_true",
                        help="also load the page in headless Chromium (needs Playwright) and "
                             "compare the browser's cookies with the HTTP headers")
    parser.add_argument("--ask-redirects", action="store_true",
                        help="ask before following a cross-host redirect "
                             "(incompatible with --ci; default: refuse cross-host redirects)")
    parser.add_argument("--allow-cross-host-redirects", action="store_true",
                        help="follow cross-host redirects after printing a warning "
                             "(the pre-v1.4 default; NOT recommended)")
    parser.add_argument("--compare", metavar="BASELINE.json",
                        help="compare this audit against a previously saved --json report; "
                             "highlights added/removed/improved/regressed cookies and findings")
    parser.add_argument("--json", action="store_true", dest="json_output",
                        help="emit the audit report as JSON instead of text "
                             "(banner goes to stderr in this mode)")
    parser.add_argument("--output", metavar="PATH",
                        help="also write the report to PATH; format is inferred from the "
                             "extension: .html, .csv, .json or anything else for plain text")
    parser.add_argument("--header", action="append", default=[], metavar="'Name: VALUE'",
                        help="add/override a request header sent to the supplied URL "
                             "(repeatable). Example: --header 'Authorization: Bearer TOKEN'")
    parser.add_argument("--same-host-only", action="store_true",
                        help="never follow a redirect to a different host; the 30x response "
                             "itself is still audited (this is the default since v1.4.0)")
    parser.add_argument("--ci", action="store_true",
                        help="CI/CD mode: never prompts, never opens the menu, cross-host "
                             "redirects refused, GitHub Actions annotations when GITHUB_ACTIONS "
                             "is set, and findings at/above --fail-on-level fail the build")
    parser.add_argument("--fail-on-level", choices=FAIL_ORDER, default=None,
                        help="severity threshold that causes exit code 3: one of "
                             "high, medium, low, informational. The threshold is inclusive, "
                             "so 'low' fails on any scored finding. Default: 'low' with "
                             "--ci/--fail-on-findings, otherwise gate disabled")
    parser.add_argument("--no-color", action="store_true",
                        help="disable ANSI colour output (also honours the NO_COLOR env var)")
    parser.add_argument("--quiet", action="store_true",
                        help="suppress the banner and per-cookie details; print one "
                             "compact line per URL plus an aggregate summary")
    parser.add_argument("--fail-on-findings", action="store_true",
                        help="alias for --fail-on-level low (exit 3 on any scored finding)")
    parser.add_argument("--policy", metavar="POLICY",
                        help="policy-as-code file (.json, or .yaml/.yml with PyYAML). "
                             "Violations are reported and cause exit code 4 unless "
                             "--no-fail-on-policy is passed")
    parser.add_argument("--no-fail-on-policy", action="store_true",
                        help="report policy violations without failing (exit stays 0)")
    parser.add_argument("--example-policy", action="store_true",
                        help="print an example policy (JSON) to stdout and exit")
    parser.add_argument("--rate-limit", type=float, default=0.0, metavar="REQ_PER_SEC",
                        help="batch mode: maximum requests started per second across all "
                             "workers (0 = unlimited, default: 0)")
    parser.add_argument("--max-body-bytes", type=int, default=0, metavar="N",
                        help="give up reading the response body after N bytes (default: 0 — "
                             "bodies are never downloaded at all)")
    parser.add_argument("--trend", nargs="+", metavar="REPORT.json",
                        help="compare two or more saved --json reports over time; "
                             "prints a trend summary. Use --output for an HTML dashboard "
                             "or JSON summary")
    parser.add_argument("--version", action="version", version="{} {}".format(__tool_name__, __version__))
    return parser


def write_output_file(path: str, results: List[Dict[str, Any]],
                      comparison: Optional[Dict[str, Any]] = None) -> Tuple[Optional[str], Optional[str]]:
    ext = os.path.splitext(path)[1].lower()
    single = len(results) == 1
    effective_comparison = comparison if (comparison and single) else None
    if ext == ".html":
        content = render_html(results, effective_comparison)
    elif ext == ".csv":
        content = render_csv(results)
    elif ext == ".json":
        content = json.dumps(build_json_payload(results, effective_comparison), indent=2)
    else:  # .txt / .md / unknown extensions get the plain text report
        content = render_text(results, use_color=False, comparison=effective_comparison)
    try:
        with open(path, "w", encoding="utf-8", newline="") as handle:
            handle.write(content)
    except OSError as exc:
        return None, "could not write output file {}: {}".format(path, exc)
    return ext.lstrip(".") or "txt", None


def _apply_header_visibility(results: List[Dict[str, Any]], audit_opts: Dict[str, Any]) -> None:
    """Profile 'basic' disables security-header reporting — drop the key entirely."""
    if audit_opts.get("security_headers", True):
        return
    for r in results:
        if isinstance(r, dict):
            r["security_headers"] = []


def _render_compact(results: List[Dict[str, Any]]) -> str:

    lines = []
    for r in results:
        if "error" in r:
            lines.append("[ERROR] {} — {}".format(redact(str(r.get("target", "?"))), redact(str(r["error"]))))
            continue
        s = r["summary"]
        grade = s["overall_grade"] or "N/A"
        status = "[OK]" if s["cookies_with_issues"] == 0 and s["warnings"] == 0 else "[ISSUES]"
        cross = len(r.get("cross_host_redirects", []))
        cross_note = " — {} cross-host redirect(s)!".format(cross) if cross else ""
        policy_note = ""
        if r.get("policy"):
            psum = r["policy"].get("summary", {})
            policy_note = " — policy: {} violation(s), {} suppressed".format(
                psum.get("total_violations", 0), psum.get("suppressed", 0))
        lines.append("{} {} — HTTP {} — {} cookie(s), {} with issues, {} warning(s) — grade {}{}{}".format(
            status, redact(str(r["target"])), r.get("http_status"),
            s["total_cookies"], s["cookies_with_issues"], s["warnings"], grade, cross_note, policy_note))
    if len(results) > 1:
        agg = aggregate_summary(results)
        lines.append("Batch summary: {} URL(s) audited, {} failed — {} cookie(s), {} with issues, {} warning(s){}.".format(
            agg["urls_audited"], agg["urls_failed"], agg["total_cookies"],
            agg["cookies_with_issues"], agg["warnings"],
            " — average score {}/100 (grade {})".format(agg["average_score"], agg["overall_grade"])
            if agg["average_score"] is not None else ""))
    return "\n".join(lines) + "\n"


def _print_comparison_quiet(comparison: Dict[str, Any]) -> None:
    delta = comparison.get("score_delta")
    delta_text = "" if delta is None else (" (+" if delta >= 0 else " (") + str(delta) + ")"
    print("Comparison vs baseline {}: {}{}".format(
        redact(str(comparison.get("baseline_target", "?"))),
        comparison_verdict(comparison), delta_text))


def _compute_comparison(results: List[Dict[str, Any]], baseline_path: str) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    if len(results) != 1:
        return None, "--compare works on a single target URL (not on --file batches)"
    only = results[0]
    if "error" in only:
        return None, "cannot compare: the audit itself failed ({})".format(redact(str(only["error"])))
    try:
        baseline = load_report(baseline_path)
    except CompareError as exc:
        return None, str(exc)
    current = build_json_report(only)
    baseline_target = redact(str(baseline.get("target", "")))
    current_target = redact(str(current.get("target", "")))
    if baseline_target and current_target and baseline_target != current_target:
        print("warning: baseline report is for {} but this audit is for {} — "
              "comparing anyway (cookie names may not line up).".format(
                  baseline_target, current_target), file=sys.stderr)
    comparison = compare_reports(baseline, current)
    return comparison, None


def _resolve_runtime(args: argparse.Namespace, parser: argparse.ArgumentParser) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    try:
        runtime, audit_opts = resolve_options(args.profile, args.config)
    except ConfigError as exc:
        parser.error(str(exc))

    # CLI flags override config/profile defaults when explicitly passed.
    if args.timeout is not None:
        if args.timeout <= 0:
            parser.error("--timeout must be greater than 0 seconds")
        runtime["timeout"] = args.timeout
    if args.max_redirects is not None:
        if args.max_redirects < 0:
            parser.error("--max-redirects cannot be negative")
        runtime["max_redirects"] = args.max_redirects
    if args.threads is not None:
        if args.threads < 1:
            parser.error("--threads must be at least 1")
        runtime["threads"] = args.threads
    if args.same_host_only:
        runtime["same_host_only"] = True
    if args.no_color:
        runtime["color"] = False
    return runtime, audit_opts


def _color_enabled(runtime: Dict[str, Any], args: argparse.Namespace) -> bool:
    env_no_color = os.environ.get("NO_COLOR") is not None
    if env_no_color or args.no_color:
        return False
    configured = runtime.get("color")
    if configured is not None:
        return bool(configured) and sys.stdout.isatty() and not args.json_output and not args.quiet
    if args.json_output or args.quiet:
        return False
    return sys.stdout.isatty()


def _print_banner(args: argparse.Namespace) -> None:
    if args.quiet:
        return
    stream = sys.stderr if args.json_output else sys.stdout
    print(BANNER, file=stream)


def _effective_config_view(runtime: Dict[str, Any], audit_opts: Dict[str, Any],
                           extra_headers: Optional[Dict[str, str]]) -> Dict[str, Any]:
    view = {
        "profile": runtime["profile"],
        "profile_description": runtime.get("profile_description", ""),
        "timeout": runtime["timeout"],
        "max_redirects": runtime["max_redirects"],
        "threads": runtime["threads"],
        "same_host_only": runtime["same_host_only"],
        "color": runtime.get("color"),
        "fail_levels": runtime["fail_levels"],
        "long_lifetime_days": audit_opts["long_lifetime_days"],
        "promote_context": audit_opts["promote_context"],
        "security_headers": audit_opts["security_headers"],
        "checks": audit_opts["checks"],
        "headers_set": sorted((extra_headers or {}).keys()),  # names only — never values
    }
    return view


def _is_ci(args: argparse.Namespace) -> bool:
    """Non-interactive contract: --ci was passed, or we are inside GitHub Actions."""
    return bool(getattr(args, "ci", False)) or os.environ.get("GITHUB_ACTIONS") == "true"


def _github_actions() -> bool:
    return os.environ.get("GITHUB_ACTIONS") == "true"


def _gh_annotate(level: str, message: str, file: str = "", line: int = 0) -> None:
    """Emit a GitHub Actions workflow command (only when running in GHA)."""
    if os.environ.get("GITHUB_ACTIONS") != "true":
        return
    escaped = message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    props = []
    if file:
        props.append("file={}".format(file.replace(",", "%2C")))
    if line:
        props.append("line={}".format(line))
    if props:
        print("::{} {}::{}".format(level, ",".join(props), escaped), file=sys.stderr)
    else:
        print("::{}::{}".format(level, escaped), file=sys.stderr)


def _emit_ci_annotations(results: List[Dict[str, Any]]) -> None:
    """Print ::warning/::error annotations for findings in GitHub Actions."""
    if os.environ.get("GITHUB_ACTIONS") != "true":
        return
    for r in results:
        target = redact(str(r.get("target", "")))
        if "error" in r:
            _gh_annotate("error", "Audit failed for {}: {}".format(target, redact(str(r["error"]))))
            continue
        for ck in r.get("cookies", []):
            name = redact(str(ck.get("name", "")))
            for f in ck.get("findings", []):
                if int(f.get("points", 0) or 0) <= 0:
                    continue
                level = f.get("level", "low")
                gh_level = {"high": "error", "medium": "warning", "low": "warning",
                            "informational": "notice"}.get(level, "warning")
                _gh_annotate(gh_level, "[{}] {} ({}): {}".format(level.upper(), target, name, f.get("title", "")))


def _fail_levels(args: argparse.Namespace, runtime: Dict[str, Any]) -> Optional[Tuple[str, ...]]:
    """Resolve the effective fail threshold, or None if the gate is disabled."""
    if getattr(args, "fail_on_level", None):
        return levels_at_or_above(args.fail_on_level)
    if getattr(args, "fail_on_findings", False):
        return tuple(runtime.get("fail_levels") or ("high", "medium", "low"))
    if getattr(args, "ci", False):
        return ("high", "medium", "low")
    # Merely running inside GitHub Actions must NOT arm the findings gate —
    # only an explicit --ci/--fail-on-level/--fail-on-findings may do that.
    return None


def _apply_policy(results: List[Dict[str, Any]], policy: Dict[str, Any],
                  source: str) -> Dict[str, int]:
    """Evaluate the policy against each successful result; attach the outcome."""
    totals = {"violations": 0, "suppressed": 0, "expired": 0, "cookies_with_violations": 0}
    for result in results:
        if "error" in result:
            continue
        outcome = evaluate_policy(result.get("cookies", []), policy)
        outcome["source"] = source
        result["policy"] = outcome
        totals["violations"] += outcome["summary"]["total_violations"]
        totals["suppressed"] += outcome["summary"]["suppressed"]
        totals["expired"] += outcome["summary"]["expired_exceptions"]
        totals["cookies_with_violations"] += outcome["summary"]["cookies_with_violations"]
    return totals


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    # Zero-audit modes first.
    if args.example_policy:
        print(example_policy_json())
        return EXIT_OK
    if args.example_config:
        print(example_config())
        return EXIT_OK
    if args.show_config:
        try:
            runtime, audit_opts = resolve_options(args.profile, args.config)
        except ConfigError as exc:
            parser.error(str(exc))
        extra_headers, error = parse_header_args(args.header)
        if error:
            parser.error(error)
        print(json.dumps(_effective_config_view(runtime, audit_opts, extra_headers), indent=2))
        return EXIT_OK

    # Trend mode: compare saved reports, then exit.
    if args.trend:
        if args.url or args.file:
            parser.error("--trend works on saved reports; do not pass a URL or --file with it")
        if args.compare or args.policy:
            parser.error("--trend cannot be combined with --compare or --policy")
        try:
            reports = load_trend_reports(args.trend)
        except CompareError as exc:
            parser.error(str(exc))
        trend = compute_trend(reports)
        if args.output:
            ext = args.output.lower().rsplit(".", 1)[-1] if "." in args.output else ""
            if ext == "html":
                Path(args.output).write_text(render_trend_html(trend), encoding="utf-8")
                fmt = "HTML"
            elif ext == "json":
                Path(args.output).write_text(render_trend_json(trend), encoding="utf-8")
                fmt = "JSON"
            else:
                Path(args.output).write_text(render_trend_text(trend), encoding="utf-8")
                fmt = "text"
            print("Trend dashboard written to {} ({} format)".format(args.output, fmt), file=sys.stderr)
        if args.json_output:
            print(render_trend_json(trend))
        elif args.quiet:
            print("Trend: {} report(s), {} new, {} resolved, {} recurring.".format(
                trend["report_count"], trend["summary"]["new"],
                trend["summary"]["resolved"], trend["summary"]["recurring"]))
        else:
            print(render_trend_text(trend))
        return EXIT_OK

    # Interactive mode: explicit -i, or no target and a terminal attached.
    if args.interactive:
        if args.url or args.file:
            parser.error("provide either -i/--interactive or a URL/--file, not both")
        if not sys.stdin.isatty():
            parser.error("--interactive requires a terminal on stdin")
        return interactive_menu()

    if not args.url and not args.file:
        if _is_ci(args):
            parser.error("--ci mode requires an explicit URL or --file FILE (no prompting)")
        if sys.stdin.isatty():
            return interactive_menu()
        parser.error("no URL given (and stdin is not a terminal). "
                     "Run 'cookie-auditor --help' for usage, or 'cookie-auditor -i' for the menu")

    if args.url and args.file:
        parser.error("provide exactly one of a URL argument or --file FILE")
    if args.compare and args.file:
        parser.error("--compare works on a single URL; it cannot be combined with --file")
    if args.ci and args.ask_redirects:
        parser.error("--ci cannot ask questions; use --same-host-only or "
                     "--allow-cross-host-redirects instead of --ask-redirects")
    if args.ci and args.interactive:
        parser.error("--ci cannot open the interactive menu")
    if args.rate_limit < 0:
        parser.error("--rate-limit cannot be negative (0 = unlimited)")
    if args.max_body_bytes < 0:
        parser.error("--max-body-bytes cannot be negative (0 = do not read the body)")
    if args.fail_on_level == "informational":
        # fine — inclusive gate, everything fails
        pass

    runtime, audit_opts = _resolve_runtime(args, parser)

    extra_headers, error = parse_header_args(args.header)
    if error:
        parser.error(error)

    timeout = runtime["timeout"]
    max_redirects = runtime["max_redirects"]
    threads = runtime["threads"]
    if args.allow_cross_host_redirects:
        cross_host = "warn-follow"
    elif args.ask_redirects:
        cross_host = "ask"
    else:
        cross_host = "block"  # v1.4 default: redirects restricted to the supplied host

    # Load the policy (fail fast on a bad policy, matching config behaviour).
    policy = None
    if args.policy:
        try:
            policy = load_policy(args.policy)
        except PolicyError as exc:
            parser.error(str(exc))

    use_color = _color_enabled(runtime, args)
    _print_banner(args)

    # Gather the raw targets
    if args.file:
        raw_targets, error = read_url_file(args.file)
        if error:
            if args.json_output:
                print(json.dumps({"tool": __tool_name__, "version": __version__, "error": redact(error)}))
            else:
                print("Error: {}".format(redact(error)), file=sys.stderr)
            return EXIT_ERROR
    else:
        raw_targets = [args.url]

    # Audit (in parallel for batch mode; browser mode only for a single URL)
    if args.browser_mode:
        if len(raw_targets) != 1:
            parser.error("--browser-mode audits exactly one URL (not --file batches)")
        from .httpclient import normalize_target

        url, error = normalize_target(raw_targets[0])
        if error:
            results = [{"target": redact(str(raw_targets[0])), "error": "invalid URL: {}".format(redact(error))}]
        else:
            results = [run_browser_audit(url, timeout, max_redirects, extra_headers,
                                         cross_host, audit_opts,
                                         max_body_bytes=args.max_body_bytes)]
    else:
        results = run_audits(raw_targets, timeout, max_redirects, threads,
                             extra_headers, cross_host, audit_opts,
                             rate_limit=args.rate_limit,
                             max_body_bytes=args.max_body_bytes)

    _apply_header_visibility(results, audit_opts)

    # Evaluate the policy before rendering so all report formats include it.
    policy_totals = None
    if policy is not None:
        policy_totals = _apply_policy(results, policy, args.policy)

    batch = len(results) > 1
    hard_errors = [r for r in results if "error" in r]
    _emit_ci_annotations(results)

    # Optional baseline comparison
    comparison = None
    if args.compare:
        comparison, comp_error = _compute_comparison(results, args.compare)
        if comp_error:
            if args.json_output:
                print(json.dumps({"tool": __tool_name__, "version": __version__,
                                  "error": redact(comp_error)}))
            else:
                print("Error: {}".format(redact(comp_error)), file=sys.stderr)
            return EXIT_ERROR

    # Console output
    if args.json_output:
        print(json.dumps(build_json_payload(results, comparison), indent=2))
    elif args.quiet:
        print(_render_compact(results), end="")
    else:
        if not batch and "error" in results[0]:
            print("Error: {}".format(redact(str(results[0]["error"]))), file=sys.stderr)
        else:
            print(render_text(results, use_color=use_color, comparison=comparison), end="")

    # File output
    if args.output:
        fmt, error = write_output_file(args.output, results, comparison)
        if error:
            if args.json_output:
                print(json.dumps({"error": redact(error)}), file=sys.stderr)
            else:
                print("Error: {}".format(redact(error)), file=sys.stderr)
            return EXIT_ERROR
        print("Report written to {} ({} format)".format(args.output, fmt), file=sys.stderr)

    if args.quiet and comparison is not None:
        _print_comparison_quiet(comparison)

    # Exit code  (0 ok · 1 audit failure · 2 usage · 3 findings ≥ threshold · 4 policy)
    if hard_errors:
        return EXIT_ERROR
    fail_levels = _fail_levels(args, runtime)
    if fail_levels and has_findings(results, fail_levels):
        if not args.json_output:
            print("Findings at or above the {} threshold present -- exiting with code 3.".format(
                "/".join(fail_levels)), file=sys.stderr)
        return EXIT_FINDINGS
    if policy_totals and policy_totals["violations"] and not args.no_fail_on_policy:
        if not args.json_output:
            print("Policy violations: {} -- exiting with code 4 (--no-fail-on-policy to report only).".format(
                policy_totals["violations"]), file=sys.stderr)
        return EXIT_POLICY
    return EXIT_OK


# ---------------------------------------------------------------------------
# Interactive terminal menu
# ---------------------------------------------------------------------------

def _prompt(text: str) -> Optional[str]:
    """Read a line; returns None on EOF (Ctrl-D), else the stripped string."""
    try:
        return input(text).strip()
    except EOFError:
        print()
        return None


def _menu_color() -> bool:
    return sys.stdout.isatty() and os.environ.get("NO_COLOR") is None


def _menu_audit_opts(state: Dict[str, Any]) -> Dict[str, Any]:
    base = PROFILES[state["profile"]]
    return {
        "profile": state["profile"],
        "checks": dict(base["checks"]),
        "long_lifetime_days": base["long_lifetime_days"],
        "promote_context": base["promote_context"],
        "security_headers": base["security_headers"],
    }


def _apply_header_visibility_menu(results: List[Dict[str, Any]], state: Dict[str, Any]) -> None:
    _apply_header_visibility(results, _menu_audit_opts(state))


def _menu_single_url(state: Dict[str, Any], as_json: bool) -> None:
    url = _prompt("Target URL (http:// or https://): ")
    if url is None or not url:
        return
    cross_host = "block" if state["same_host_only"] else "ask"
    opts = _menu_audit_opts(state)
    if state["browser_mode"]:
        from .httpclient import normalize_target

        normalized, error = normalize_target(url)
        if error:
            print("Invalid URL: {}".format(redact(error)))
            return
        results = [run_browser_audit(normalized, state["timeout"], state["max_redirects"],
                                     state["headers"], cross_host, opts)]
    else:
        results = run_audits([url], state["timeout"], state["max_redirects"], 1,
                             state["headers"], cross_host, opts)
    _apply_header_visibility_menu(results, state)
    if as_json:
        print(json.dumps(build_json_payload(results), indent=2))
    else:
        print(render_text(results, use_color=_menu_color()), end="")


def _menu_batch(state: Dict[str, Any]) -> None:
    path = _prompt("Path to URL file (one URL per line, # comments allowed): ")
    if path is None or not path:
        return
    threads_raw = _prompt("Worker threads [8]: ") or "8"
    try:
        threads = max(1, int(threads_raw))
    except ValueError:
        print("Invalid thread count, using 8.")
        threads = 8
    urls, error = read_url_file(path)
    if error:
        print("Error: {}".format(redact(error)))
        return
    cross_host = "block" if state["same_host_only"] else "warn-follow"
    opts = _menu_audit_opts(state)
    results = run_audits(urls, state["timeout"], state["max_redirects"], threads,
                         state["headers"], cross_host, opts)
    _apply_header_visibility_menu(results, state)
    print(_render_compact(results), end="")


def _menu_export(state: Dict[str, Any]) -> None:
    url = _prompt("Target URL to audit and export: ")
    if url is None or not url:
        return
    fmt_raw = (_prompt("Format [html/csv/json/txt] (default html): ") or "html").lower()
    fmt_map = {"html": "cookie-security-report.html", "csv": "cookie-security-report.csv",
               "json": "cookie-security-report.json", "txt": "cookie-security-report.txt",
               "text": "cookie-security-report.txt"}
    default_name = fmt_map.get(fmt_raw, "cookie-security-report.html")
    path = _prompt("Output file [{}]: ".format(default_name)) or default_name
    cross_host = "block" if state["same_host_only"] else "ask"
    results = run_audits([url], state["timeout"], state["max_redirects"], 1,
                         state["headers"], cross_host, _menu_audit_opts(state))
    _apply_header_visibility_menu(results, state)
    written, error = write_output_file(path, results)
    if error:
        print("Error: {}".format(redact(error)))
    else:
        print("Report written to {} ({} format)".format(path, written))


def _menu_compare(state: Dict[str, Any]) -> None:
    url = _prompt("Target URL to audit: ")
    if url is None or not url:
        return
    baseline = _prompt("Baseline JSON report to compare against: ")
    if baseline is None or not baseline:
        return
    cross_host = "block" if state["same_host_only"] else "ask"
    results = run_audits([url], state["timeout"], state["max_redirects"], 1,
                         state["headers"], cross_host, _menu_audit_opts(state))
    comparison, comp_error = _compute_comparison(results, baseline)
    if comp_error:
        print("Error: {}".format(redact(comp_error)))
        return
    _apply_header_visibility_menu(results, state)
    print(render_text(results, use_color=_menu_color(), comparison=comparison), end="")


def _menu_settings(state: Dict[str, Any]) -> None:
    while True:
        print()
        print("Settings (this session only)")
        print("  1) Profile             : {}".format(state["profile"]))
        print("  2) Timeout             : {} s".format(state["timeout"]))
        print("  3) Max redirects       : {}".format(state["max_redirects"]))
        print("  4) Cross-host redirect : {}".format(
            "blocked (--same-host-only)" if state["same_host_only"] else "ask before following"))
        print("  5) Browser mode        : {}".format(
            "on (headless Chromium)" if state["browser_mode"] else "off"))
        print("  6) Custom headers      : {}".format(
            ", ".join("{}=…".format(k) for k in state["headers"]) or "none"))
        print("  b) Back to main menu")
        choice = _prompt("Change [1-6/b]: ")
        if choice is None:
            return
        choice = choice.lower()
        if choice == "1":
            raw = (_prompt("Profile (basic/standard/strict) [{}]: ".format(state["profile"]))
                   or state["profile"]).lower()
            if raw in PROFILES:
                state["profile"] = raw
                print("Profile set to '{}' — {}".format(raw, PROFILES[raw]["description"]))
            else:
                print("Choose one of: basic, standard, strict.")
        elif choice == "2":
            raw = _prompt("Timeout in seconds (current {}): ".format(state["timeout"]))
            try:
                value = float(raw)
                if value <= 0:
                    raise ValueError
                state["timeout"] = value
            except (TypeError, ValueError):
                print("Invalid value, keeping {} s.".format(state["timeout"]))
        elif choice == "3":
            raw = _prompt("Max redirects (current {}): ".format(state["max_redirects"]))
            try:
                value = int(raw)
                if value < 0:
                    raise ValueError
                state["max_redirects"] = value
            except (TypeError, ValueError):
                print("Invalid value, keeping {}.".format(state["max_redirects"]))
        elif choice == "4":
            raw = _prompt("Block cross-host redirects entirely? [y/N]: ").lower()
            state["same_host_only"] = raw in ("y", "yes")
        elif choice == "5":
            raw = _prompt("Enable browser mode (headless Chromium)? [y/N]: ").lower()
            state["browser_mode"] = raw in ("y", "yes")
        elif choice == "6":
            raw = _prompt("Headers as 'Name: value; Name2: value2' (empty to clear): ")
            if not raw:
                state["headers"] = {}
            else:
                try:
                    parts = shlex.split(raw.replace(";", " ; "))
                    joined, current = [], []
                    for token in parts:
                        if token == ";":
                            if current:
                                joined.append(" ".join(current))
                            current = []
                        else:
                            current.append(token)
                    if current:
                        joined.append(" ".join(current))
                    parsed, error = parse_header_args(joined)
                    if error:
                        print("Error: {}".format(redact(error)))
                    else:
                        state["headers"] = parsed
                except ValueError as exc:
                    print("Error: {}".format(redact(str(exc))))
        elif choice in ("b", "back", ""):
            return
        else:
            print("Enter 1-6 or b.")


def interactive_menu() -> int:
    state: Dict[str, Any] = {
        "profile": "standard",
        "timeout": 10.0,
        "max_redirects": 10,
        "same_host_only": False,
        "browser_mode": False,
        "headers": {},
    }
    print(BANNER)
    print()
    print("Interactive mode" + " — authorized targets only. Ctrl-C or q quits.")

    while True:
        try:
            print()
            print(MENU_HELP_TEXT, end="")
            choice = _prompt("Select [1-9/q]: ")
            if choice is None:
                print("Goodbye. Stay safe and audit only what you are allowed to.")
                return EXIT_OK
            choice = choice.lower()
            if choice in ("q", "quit", "exit"):
                print("Goodbye. Stay safe and audit only what you are allowed to.")
                return EXIT_OK
            if choice == "1":
                _menu_single_url(state, as_json=False)
            elif choice == "2":
                _menu_single_url(state, as_json=True)
            elif choice == "3":
                _menu_batch(state)
            elif choice == "4":
                saved = state["browser_mode"]
                state["browser_mode"] = True
                _menu_single_url(state, as_json=False)
                state["browser_mode"] = saved
            elif choice == "5":
                _menu_export(state)
            elif choice == "6":
                _menu_compare(state)
            elif choice == "7":
                _menu_settings(state)
            elif choice == "8":
                print()
                print(LIMITATIONS_TEXT)
            elif choice == "9":
                build_arg_parser().print_help()
            elif choice == "":
                continue
            else:
                print("Unknown option {!r}. Enter 1-9 or q.".format(choice))
        except KeyboardInterrupt:
            print()
            print("Interrupted — goodbye.")
            return EXIT_OK
    # unreachable


if __name__ == "__main__":
    sys.exit(main())
