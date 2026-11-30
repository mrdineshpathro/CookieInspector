![Cookie Security Auditor logo](logo.svg)

# Cookie Security Auditor

A Python 3 command-line tool for **Kali Linux** that audits the `Set-Cookie`
headers returned by a website and reports, for every cookie, whether it sets
the `Secure`, `HttpOnly` and `SameSite` attributes — plus `Domain`, `Path`,
`Expires`, `Max-Age`, prefix rules and lifetime analysis, an explainable
0–100 score with an A–F grade, severity-levelled findings with concrete
fixes, configuration profiles, baseline report comparison and an optional
headless-browser audit mode.

> **v1.3.0** — modular package layout, `basic`/`standard`/`strict` profiles,
> JSON configuration file, baseline comparison (`--compare`), Playwright
> browser mode (`--browser-mode`), High/Medium/Low/Informational severity
> levels, GitHub Actions CI, and expanded redaction of credentials everywhere.

```text
Cookie Security Auditor
GitHub: https://github.com/mrdineshpathro
Instagram: https://www.instagram.com/mr_dineshpatro
Support: https://buymeacoffee.com/mrdineshpathro
```

> **Authorized use only.** This tool is for auditing websites you own or have
> explicit permission to test. Auditing third-party sites without permission
> may violate computer-misuse laws. The auditor contacts only the URL(s) you
> supply (and their own redirect chains) — it does not crawl, scan other
> hosts, or attempt to bypass authentication or any security control.
> **Cross-host redirects are flagged *before* they are followed** (see
> [Cross-host redirects](#cross-host-redirects)).

## Features

**Interface**
- Target URL as an argument, or an **interactive terminal menu** — run with no
  arguments (stdin a terminal) or `-i`/`--interactive`
- Color-coded terminal output; disable with `--no-color` or the `NO_COLOR`
  environment variable
- `--quiet` one-line-per-URL mode for logs and scripts
- `--version`, `--timeout`, **`--header 'Name: value'`** (repeatable) for
  custom request headers such as `Authorization`
- Offline unit + integration test suite (`python3 -m unittest discover -s tests`)

**CI/CD & automation (v1.4.0)**
- **`--ci`** — never prompts, never opens the menu, refuses cross-host
  redirects by default, emits GitHub Actions `::error/::warning/::notice`
  annotations for every scored finding when `GITHUB_ACTIONS=true`, and fails
  the build (exit code `3`) on findings at or above `--fail-on-level`
- **`--fail-on-level {high,medium,low,informational}`** — inclusive severity
  threshold for the exit-3 gate (`--fail-on-findings` = `--fail-on-level low`)
- **Policy-as-code** (`--policy`) — reusable JSON/YAML policy enforcing your
  own cookie rules with **documented, expiring exceptions**; violations exit
  with code `4`
- **Trend reports** (`--trend`) — compare 2+ saved reports over time; renders
  a self-contained HTML dashboard with new/resolved/recurring findings
- **Batch mode** gains **`--rate-limit N`** (max requests started per second,
  applies across all workers) and **`--max-body-bytes N`** (cap on response
  body draining; default `0` = bodies are never downloaded)
- **Exit code `4`** — policy violations (distinct from findings, so pipelines
  can tell "bad cookie posture" from "policy regression")

**Audit depth**
- Inspects **every** `Set-Cookie` header, including headers on **redirect
  (30x)** and **error (4xx/5xx)** responses
- **Comma-safe parsing** — never splits on commas, so `Expires=Wed, 21 Oct
  2037 07:28:00 GMT` is parsed correctly; headers that illegally combine
  multiple cookies are *detected and flagged* (never auto-split)
- Checks **Secure, HttpOnly, SameSite** (`Strict`/`Lax`/`None`/`missing`/`invalid`)
- Checks **Domain** (host-only vs `Domain=`), **Path**, **Expires**, **Max-Age**,
  **Partitioned** (CHIPS), and **`__Host-` / `__Secure-` prefix rules**
- Warns about: `SameSite=None` without `Secure`, potentially broad `Domain`
  scope, broad/unspecified `Path`, unusually long lifetimes (> 1 year by
  default; > 30 days in the `strict` profile), `Domain` that does not cover
  the setting host, single-label domains, negative/invalid `Max-Age`,
  unparseable `Expires`, `Partitioned` without `Secure`, non-compliant
  combined `Set-Cookie` headers
- Every finding carries:
  - a **severity level** — `High`, `Medium`, `Low` or `Informational`
  - a **definite (`issue`) vs application-context (`context`)** classification
  - **why** it matters, a practical **fix**, and a **reference link**
    (MDN / OWASP / RFC 6265 / CHIPS)
  - the evidence observed (e.g. `__Host- cookie with Path=/app`)
- Findings are split into **Issues (definite problems)**,
  **context-dependent recommendations** and **Notes** (see
  [Which findings depend on application context](#which-findings-depend-on-application-context))
- Every cookie gets a **0–100 score with an A–F grade** and an itemised
  deduction list
- Informational **response security headers** section (HSTS, CSP,
  X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy)

**Profiles & configuration** (new in v1.3.0)
- **`--profile basic|standard|strict`** — from fast triage to paranoid
- **`--config auditor.json`** — JSON config file: profile, per-check toggles,
  long-lifetime threshold, output colours, fail levels
- Precedence: **CLI flag > config file > profile > built-in default**
- `--example-config` prints a documented starting point; `--show-config`
  prints the effective configuration (header *names* only, never values)

**Browser mode** (new in v1.3.0)
- **`--browser-mode`** loads the page in **headless Chromium** (optional
  Playwright dependency) and compares the browser's cookie store with the
  HTTP `Set-Cookie` headers — values are never read
- Reports which cookies page JavaScript **can** and **cannot** read
  (HttpOnly cookies are invisible to `document.cookie` by design)
- Detects cookies set by JavaScript that the HTTP audit cannot see
- Passive: nothing is clicked, filled in or submitted

**Baseline comparison** (new in v1.3.0)
- **`--compare baseline.json`** diffs a fresh audit against a saved `--json`
  report: added/removed cookies, per-cookie score deltas, improved vs
  regressed, fixed vs new findings
- Saved reports never contain values, so baselines are safe to commit

**Outputs**
- Text (default, colour-aware), JSON (`--json`), CSV, HTML and plain text via
  `--output PATH` (format inferred from extension)
- Batch mode: `--file urls.txt` with `--threads N` and an aggregate summary
- CI mode: `--fail-on-findings` exits with code `3` (fail levels configurable)

**Safety**
- Cookie **values are never displayed, logged, saved or re-sent** — the value
  segment is discarded at parse time; no cookie jar is used
- **Credentials are redacted everywhere** — cookie values, `Authorization`
  headers, JWTs, session tokens and credential query-parameters are masked
  in all logs, errors and reports
- Only the supplied URL(s) and their redirect chains are contacted
- TLS certificate validation is always on and cannot be disabled
- Redirects that cross to a **different host** are flagged *before* being
  followed — warn-then-follow by default, **`--ask-redirects`** asks first,
  **`--same-host-only`** refuses outright
- Timeouts and a redirect limit on every request; malformed cookies never crash
  the audit

## Requirements

- **Kali Linux** (any recent release) or any Linux/macOS/WSL with Python 3
- **Python 3.8+**
- **No external packages** for the core audit — the tool uses only the Python
  3 standard library. `requirements.txt` is included and intentionally
  dependency-free.
- **Optional**: [Playwright](https://playwright.dev/python/) for `--browser-mode`
  (see [Browser mode](#browser-mode---browser-mode))

## Installation on Kali Linux

```bash
# 1. Update and make sure Python 3 and git are installed
sudo apt update
sudo apt install -y python3 python3-venv git

# 2. Clone the repository
git clone https://github.com/mrdineshpathro/CookieInspector.git
cd CookieInspector

# 3a. Run straight from the repo (no installation needed)
python3 cookie_auditor.py https://example.com

# 3b. ...or install it as the `cookie-auditor` command (recommended)
pip3 install .
cookie-auditor https://example.com

# 4. Optional: browser mode support
pip3 install '.[browser]'
python3 -m playwright install chromium
```

You can also install with pipx (`pipx install .`). Do not copy
`cookie_auditor.py` around by itself — it is a thin shim that locates the
`src/` package relative to itself, so run it from this checkout or install
the package.

## Usage

```bash
# Interactive menu (no URL given, stdin is a terminal):
python3 cookie_auditor.py
# or force it:
python3 cookie_auditor.py -i

# Command line:
python3 cookie_auditor.py https://example.com
```

### Interactive menu

```text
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
```

### Command-line options

| Option | Description |
|---|---|
| `url` | Target URL (`http://` or `https://`). A bare host is treated as `https://` |
| `-i`, `--interactive` | Launch the interactive terminal menu |
| `--file FILE` | Audit every URL listed in `FILE` (one per line; `#` comments allowed) |
| `--threads N` | Concurrent workers for batch mode (default: 8) |
| `--max-redirects N` | Maximum redirect hops to follow (default: 10; `0` audits the 30x only) |
| `--timeout SECONDS` | Network timeout in seconds (default: 10.0) |
| `--profile {basic,standard,strict}` | Audit profile (default: `standard`) |
| `--config FILE` | JSON configuration file (see `--example-config`) |
| `--example-config` | Print a documented example configuration and exit |
| `--show-config` | Print the *effective* configuration (secrets never shown) and exit |
| `--browser-mode` | Also load the page in headless Chromium and compare browser vs HTTP view |
| `--compare BASELINE.json` | Diff this audit against a saved `--json` report |
| `--ask-redirects` | Ask before following a cross-host redirect (not with `--ci`) |
| `--allow-cross-host-redirects` | Follow cross-host redirects after a warning (the pre-v1.4 default; not recommended) |
| `--same-host-only` | Never follow a cross-host redirect; audit the 30x response only (**this is the default since v1.4.0**) |
| `--ci` | CI mode: no prompts, no menu; cross-host redirects refused; GitHub Actions annotations; exit 3 on findings ≥ `--fail-on-level` (default `low`) |
| `--fail-on-level LEVEL` | Exit `3` when a finding at LEVEL or above is present (default: `low` with `--ci`/`--fail-on-findings`) |
| `--policy FILE` | Evaluate a policy-as-code file (`.json`, or `.yaml`/`.yml` with PyYAML); violations exit `4` |
| `--no-fail-on-policy` | Report policy violations without failing the build |
| `--example-policy` | Print an example policy (JSON) and exit |
| `--rate-limit N` | Batch: max requests started per second across all workers (default: unlimited) |
| `--max-body-bytes N` | Stop draining the response body after N bytes (default `0`: bodies are never read) |
| `--trend REPORT...` | Compare 2+ saved `--json` reports; prints a trend summary (use `--output trend.html` for the dashboard) |
| `--json` | Emit the report as JSON (banner goes to stderr) |
| `--output PATH` | Also write the report to `PATH` (`.html`, `.csv`, `.json`, else plain text) |
| `--header 'Name: VALUE'` | Add/override a request header (repeatable; **values never printed**) |
| `--quiet` | Suppress banner and per-cookie details (one line per URL) |
| `--fail-on-findings` | Alias for `--fail-on-level low` (exit `3` on any scored finding) |
| `--no-color` | Disable ANSI colour (also honours `NO_COLOR`) |
| `--version` | Print version and exit |

### Example commands

```bash
# Interactive menu
cookie-auditor

# Basic audit (full coloured report)
cookie-auditor https://example.com

# Strict profile (context recommendations count as failures; 30-day lifetime cap)
cookie-auditor --profile strict https://example.com

# JSON for scripting / CI
cookie-auditor --json https://example.com > baseline.json

# Compare against last week's saved baseline
cookie-auditor --compare baseline.json https://example.com

# Headless-browser audit (needs Playwright; see Browser mode)
cookie-auditor --browser-mode https://example.com

# Custom configuration file
cookie-auditor --example-config > auditor.json   # then edit
cookie-auditor --config auditor.json https://example.com

# Authenticated area you are authorized to test
cookie-auditor --header 'Authorization: Bearer YOUR_TOKEN' https://example.com/account

# Multiple custom headers
cookie-auditor --header 'Authorization: Bearer YOUR_TOKEN' \
               --header 'X-CSRF-Token: abc123' \
               https://example.com/dashboard

# Self-contained HTML report to share with your team
cookie-auditor --output audit-report.html https://example.com

# CSV for spreadsheets / compliance evidence
cookie-auditor --output audit-report.csv https://example.com

# Batch audit of in-scope URLs with 16 workers
cookie-auditor --file urls.txt --threads 16 --output batch-report.html

# One-line-per-URL summary
cookie-auditor --quiet https://example.com

# CI gate: exit 3 if any cookie is misconfigured (findings ≥ low)
cookie-auditor --ci https://staging.example.com

# CI gate on pull requests, medium threshold only
cookie-auditor --ci --fail-on-level medium https://staging.example.com

# CI gate with a policy-as-code file (exit 4 on violation)
cookie-auditor --ci --policy .github/cookie-policy.yaml https://staging.example.com

# Policy in warn-only mode (report, never fail)
cookie-auditor --policy cookie-policy.json --no-fail-on-policy https://example.com

# Batch with a shared rate limit, writing an HTML report
cookie-auditor --file in-scope-urls.txt --threads 16 --rate-limit 2 --output batch.html

# Trend over time (HTML dashboard)
cookie-auditor --trend week1.json week2.json week3.json --output trend.html

# Never follow redirects to another host (this is the default since v1.4.0)
cookie-auditor --same-host-only https://example.com

# Ask first (interactive only)
cookie-auditor --ask-redirects https://example.com

# No colour for logs
cookie-auditor --no-color https://example.com | tee audit.log
```

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Audit completed; all gates passed |
| `1` | Audit failed (invalid URL, network error, output error, unreadable baseline) |
| `2` | Usage error (bad flag, unreadable/invalid config or policy file, bad header syntax) |
| `3` | Findings at or above `--fail-on-level` are present |
| `4` | Policy violations (only with `--policy`; suppress the gate with `--no-fail-on-policy`) |

**Gate semantics.** `--fail-on-level` is *inclusive*:
`informational` fails on any scored finding; `low` (the default for
`--ci`/`--fail-on-findings`) fails on any non-informational finding;
`medium` and `high` only fail on those severities or worse. Exit codes `3` and
`4` are distinct so your pipeline can react differently to "cookie hygiene"
versus "policy regression". Templates for GitHub Actions are in
[`examples/ci-workflow.yml`](examples/ci-workflow.yml); a ready-to-adapt policy
is in [`examples/policy.yaml`](examples/policy.yaml).

## CI/CD mode (`--ci`)

`--ci` is designed for build pipelines on **your own staging environments**:

- never prompts, never opens the interactive menu — if no URL/`--file` is
  given it exits with code `2`
- cross-host redirects are **refused** (the 30x response is audited; add
  `--allow-cross-host-redirects` if you genuinely need to follow one)
- when `GITHUB_ACTIONS=true`, every scored finding is also printed as a
  workflow command (`::error` for high, `::warning` for medium/low,
  `::notice` for informational) so findings annotate the run page
- the findings gate is always armed with the `--fail-on-level` threshold
  (default `low`) — a plain `--ci` fails on any scored finding
- policy violations fail with code `4` (unless `--no-fail-on-policy`)

GitHub Actions example: [`examples/ci-workflow.yml`](examples/ci-workflow.yml).

## Policy-as-code (`--policy`)

A policy is a small JSON or YAML file that codifies **your** cookie rules —
checked on every run, in every environment, without tribal knowledge.

```bash
python3 -c "from cookie_auditor.policy import example_policy_json; print(example_policy_json())" > policy.json
cookie-auditor --policy policy.json https://staging.example.com
# or YAML (needs PyYAML: pip install 'cookie-security-auditor[policy]')
cookie-auditor --policy examples/policy.yaml https://staging.example.com
```

```yaml
version: 1
description: Staging/CI gate — session cookies must be hardened.
rules:
  - name: session cookies must be hardened
    match: ["session*", "*_session", "sess*"]   # fnmatch globs; omit to match every cookie
    require:
      secure: true
      httponly: true
      samesite: [Lax, Strict]
      max_age_seconds: 86400    # 0 = session-only cookies
    severity: high
exceptions:
  - cookie: prefs
    rule: session cookies must be hardened
    reason: Tracked in TICKET-1234; removal planned for the auth rewrite
    expires: 2026-12-31        # ISO date, REQUIRED — see below
```

**Rules** match cookie names (`match`, fnmatch) and require any of:
`secure`, `httponly`, `host_only`, `partitioned` (`true`/`false`),
`samesite` (list of allowed values), `max_age_seconds` (integer, `0` = session
only), `path` (exact string), `prefix` (`__Host-` / `__Secure-`). A cookie
passes a requirement on its raw attributes — the policy engine never runs
findings or heuristics, so a policy failure means "the attribute is simply
not there", not "scoring thinks something is risky".

**Exceptions are documented and expire.** Every exception requires `cookie`,
`rule`, `reason` and an ISO `expires` date. A **valid** exception suppresses the
violation and reports it as suppressed in the output; an **expired** exception
no longer suppresses — the violation is reported and the exception is listed
under "expired exceptions — re-review required". An exception can never rot
into permanent silent debt.

**Validation is strict.** `version` must be `1`; unknown top-level keys,
duplicate rule names, unknown requirement keys, unknown exception rules and
missing `reason`/`expires` are hard errors (exit code `2`) with precise
messages — a typo in a policy never silently weakens a gate.

Policy results appear in every report format: the text report prints a
Policy-as-code section, the HTML report an annotated panel, the CSV export a
`policy_violations` column, the JSON report a `policy` object, and
`--quiet` lines gain `policy: N violation(s), M suppressed`.

## Trend reports (`--trend`)

Compare two or more saved `--json` reports (e.g. weekly snapshots) and get a
trend summary: score over time, per-cookie inventory changes, and findings
classified as **new** (in the latest report only), **resolved** (gone since
an earlier report) and **recurring** (still present).

```bash
cookie-auditor --json https://example.com > week1.json   # before the fix
cookie-auditor --json https://example.com > week2.json   # after  the fix
cookie-auditor --trend week1.json week2.json             # terminal summary
cookie-auditor --trend week1.json week2.json week3.json --output trend.html   # dashboard
cookie-auditor --trend week1.json week2.json --json      # machine-readable JSON
```

The HTML dashboard is self-contained (all CSS inlined) and contains only
sanitized data — no cookie values — so it is safe to share or archive.

## Rate limiting & body caps (batch mode)

Batch audits of in-scope URLs are intentionally polite:

- **`--rate-limit N`** — at most `N` requests are *started* per second across
  all workers (a token-interval limiter; deterministic under concurrency).
  Default `0` = unlimited. Recommended for big in-scope lists:
  `cookie-auditor --file in-scope.txt --threads 16 --rate-limit 2`
- **`--max-body-bytes N`** — cap on how much of a response body is drained
  before the socket is released. Default `0`: **bodies are never downloaded**
  (the auditor works off headers alone). If you set a cap, an over-long body
  is truncated and the report says so via `body_note`; a declared
  `Content-Length` over the cap is skipped wholesale.

No crawling, no discovery: requests go only to the URLs you supply (plus
their redirect chains), and redirects are refused across hosts by default.

## Findings that depend on the browser

Some Set-Cookie rules are **browser-dependent** — conforming browsers differ
in how they handle edge cases (invalid `SameSite`, empty attribute segments,
repeated attributes, `Partitioned` without `Secure`, combined `Set-Cookie`
headers, Max-Age vs Expires precedence, prefix enforcement, …). Those
findings are flagged in reports with a `browser_dependent` marker ("varies by
browser/version") and are **never presented as guaranteed vulnerabilities**:
the finding explains the discrepancy, names the spec that governs (or note
its absence), and tells you the safe configuration rather than "your app is
broken". Where a finding depends on application context (e.g. "this cookie
looks like a session but never expires") the `standard` profile reports it as
an FYI and the `strict` profile promotes it to a failure.

## Profiles

Profiles bundle sensible defaults. Choose with `--profile` or `"profile"` in
the config file.

| Profile | Checks enabled | Other behaviour |
|---|---|---|
| `basic` | `secure`, `httponly`, `samesite` only | Security headers not reported; intended for fast triage |
| `standard` | **All checks** (default) | Lifetime cap 365 days; security headers reported; fail levels high/medium/low |
| `strict` | **All checks** | Context recommendations with points **count as failures**; lifetime cap **30 days**; fail levels high/medium/low |

Available individual checks (toggle in `"checks"`):

`secure`, `httponly`, `samesite`, `domain_scope`, `path_scope`, `lifetime`,
`prefixes`, `partitioned`, `combined_cookies`

## Configuration file (`--config`)

Generate a documented starting point:

```bash
cookie-auditor --example-config > auditor.json
```

```json
{
  "profile": "standard",
  "timeout": 10,
  "max_redirects": 10,
  "threads": 8,
  "long_lifetime_days": 365,
  "same_host_only": false,
  "fail_levels": ["high", "medium", "low"],
  "checks": {
    "secure": true,
    "httponly": true,
    "samesite": true,
    "domain_scope": true,
    "path_scope": true,
    "lifetime": true,
    "prefixes": true,
    "partitioned": true,
    "combined_cookies": true
  }
}
```

Rules:

- **Precedence:** CLI flag > config file > profile > built-in default.
- Unknown keys, wrong types, out-of-range values, unknown check names and
  unknown fail levels are all **rejected with a clear message and exit code 2**.
- `fail_levels` accepts any of `high`, `medium`, `low`, `informational`.
- `long_lifetime_days` overrides the lifetime cap (`strict` defaults to 30).
- `--show-config` prints the resolved configuration — header *names* only,
  never header values.
- Toggles control *findings and scoring*. Attributes are always shown in the
  report even when their check is disabled.

## Which findings depend on application context

The auditor deliberately separates **definite problems** from
**context-dependent recommendations**, because not every best practice applies
to every application:

**Definite issues** (the browser will reject/ignore the cookie, or the header
is unambiguously broken): `SameSite=None` without `Secure`, `__Host-`/`__Secure-`
prefix violations, unparseable `Expires`/`Max-Age`, negative `Max-Age`,
`Domain` that does not cover the host, malformed headers, illegally combined
cookies.

**Context-dependent** (best practice — depends on what the app needs):

| Recommendation | When it may not apply |
|---|---|
| `Secure` missing | Plain-HTTP intranet apps (but that is its own bug — fix the transport, not the cookie) |
| `HttpOnly` missing | Cookies that page JavaScript must read (e.g. UI preferences) — never session tokens |
| `SameSite=Lax` missing | Same as above; also none of this fixes a fundamentally broken session design |
| `Path=/` breadth | Normal for session cookies; narrow it for high-value scoped cookies |
| Long lifetime | "Remember me" cookies are legitimately long-lived; session tokens are not |
| `Domain=` (shared with subdomains) | Legitimate for SSO-across-subdomains, dangerous for everything else |

`strict` promotes scored context findings to definite issues;
`standard` (default) scores them but does not call them definite issues.

## Severity levels

Findings may carry a `browser_dependent` marker (rendered as
"browser-dependent — varies by browser/version" in the text and HTML
reports). It means the underlying behaviour is defined-or-varies by the
browser, not necessarily exploitable in yours; the fix guidance still holds.



Every finding carries one of four levels (used for reports and `--fail-on-findings`):

| Level | Meaning | Typical findings |
|---|---|---|
| **High** | Cross-site/loss-of-protection is likely or certain | `SameSite=None` without `Secure`; `__Host-`/`__Secure-` violations |
| **Medium** | Meaningfully weakens confidentiality/integrity | `Secure` missing |
| **Low** | Hardening gap with situational impact | `HttpOnly` missing; long lifetimes; broader `Domain` |
| **Informational** | Context worth knowing; no score impact | Session cookie; `Path=/` breadth; past `Expires` |

## Reports & exporting

All formats are sanitized (no cookie values, no header values, no query
credentials) and — where applicable — include the optional `policy` object
with violations, suppressed exceptions (with expiry) and expired exceptions,
and a `body_note` when/if a response body was touched. HTML reports embed all
CSS (self-contained). Trend dashboards (`--trend … --output trend.html`) use
the same sanitized data model.


`--output PATH` infers the format from the extension:

- **`.html`** — standalone report: dark theme, embedded logo, no external
  assets, printable. Includes an optional comparison section.
- **`.csv`** — one row per cookie with all findings and the highest severity
  level. Formula-injection safe (cells starting with `=`, `+`, `-`, `@` are
  prefixed with `'`).
- **`.json`** — the canonical report: `tool`, `version`, target/final URL,
  redirects, security headers, per-cookie attributes & findings, scores and
  summary. Machine-parseable; the comparison (if `--compare` was passed) is
  embedded under `comparison`. Use this as the baseline for `--compare`.
- **anything else** (`.txt`, `.md`, …) — the plain text report.

All exports are sanitized: **no cookie values, no credentials, ever.**

## Baseline comparison (`--compare`)

```bash
cookie-auditor --json https://example.com > baseline.json
# ...make changes / ship a release...
cookie-auditor --compare baseline.json https://example.com
```

The comparison matches cookies by **name** and findings by **title**, and
reports:

- per-cookie score/grade deltas and `improved` / `regressed` status
- **added** and **removed** cookies
- **fixed findings** (present before, gone now) and **new findings**
  (present now, new since baseline) — split into *scored regressions* and
  informational *notes*
- overall verdict (`1 improved, 1 finding(s) fixed`, …)

Exit code is unchanged by the comparison — use `--fail-on-findings` (with an
optional `fail_levels` list in the config) to gate CI on the *current* state.
Baselines are plain JSON produced by `--json`; they contain no values and are
safe to commit to the repo (or attach to a change request).

## Browser mode (`--browser-mode`)

The HTTP audit sees only what the server sends. Browser mode additionally
loads the page in **headless Chromium** and shows what the browser actually
stored — passively (nothing is clicked or submitted).

### Install

```bash
pip3 install '.[browser]'
python3 -m playwright install chromium
```

### What it reports

- cookies the browser **stored** (name + attributes only — values are never read)
- cookies the **server set** but the **browser did not store** (e.g. `Secure`
  over plain HTTP, domain/path mismatch, blocked by policy)
- cookies stored by the browser that are **not in any `Set-Cookie` header**
  (typically set by JavaScript — invisible to the HTTP audit)
- which cookies page JavaScript **can** read (not `HttpOnly`) and which it
  **cannot** (`HttpOnly` — this is the flag working as designed)

**JavaScript cannot read HttpOnly cookies.** `document.cookie` omits them by
design. Browser mode makes that distinction visible per cookie.

### Limitations

- Requires Playwright and a Chromium build (`python -m playwright install
  chromium`). Without them, `--browser-mode` prints install instructions and
  the audit continues as a normal HTTP audit (exit code unaffected).
- Cross-host redirect handling is the same as the HTTP audit: with
  `--same-host-only` the browser step is skipped entirely; with the default
  the chain is followed and any cross-host hop is reported.
- Browser mode audits exactly one URL; it cannot be combined with `--file`.
- The page's own JavaScript runs (that is the point). Audit only pages you
  are authorized to test.

## Cross-host redirects

If a redirect points at a **different host**, the auditor flags it *before*
following it:

- **default (`block`, since v1.4.0)** — the hop is **not** followed; the 30x
  response is audited and the report notes the refused hop. Use
  **`--allow-cross-host-redirects`** to restore the old behaviour (prints a
  warning, then follows the hop and marks the report with
  `cross_host_redirects`) — not recommended for automated runs;
- **`--ask-redirects`** — prompts `[y/N]`; on any answer other than yes the
  hop is **not** followed and only the 30x response is audited;
- **`--same-host-only`** — refuses to follow any cross-host hop and audits the
  30x response only.

A port or scheme change on the **same host** is always allowed but reported.
No hosts other than the supplied URL and its own redirect chain are ever
contacted — this tool does not crawl.

## Scoring model

Each cookie starts at 100 points. Deductions are itemised per finding; the
score is floored at 0. Grades: **A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40, F < 40**.

| Finding | Points | Severity | Class |
|---|---|---|---|
| `Secure` missing | −20 | Medium | context |
| `HttpOnly` missing | −10 | Low | context |
| `SameSite` missing | −15 | Low | context |
| `SameSite=None` without `Secure` | −20 | High | issue |
| `SameSite` invalid | −15 | Medium | issue |
| `__Host-`/`__Secure-` violation | −10 each | High | issue |
| Domain does not cover host / single-label | −15 | High/Medium | issue |
| Broad `Domain=` (parent domain) | −5 | Low | context |
| `Path=/` breadth | 0 | Informational | context |
| Long lifetime | −5 | Low | context |
| Negative/invalid `Max-Age`; unparseable `Expires` | −5 | Medium | issue |
| `Partitioned` without `Secure` | −5 | Low | issue |
| Combined `Set-Cookie` header | −5 | Medium | issue |
| Malformed header | −100 | High | issue |

## Try it offline with the bundled demo server

```bash
python3 examples/demo_server.py            # listens on 127.0.0.1:8734
python3 cookie_auditor.py http://127.0.0.1:8734/mixed
python3 cookie_auditor.py http://127.0.0.1:8734/redirects
```

Endpoints: `/good`, `/weak`, `/mixed`, `/none`, `/prefix`, `/scope`,
`/combined`, `/redirects`.

## Privacy & safety notes

- **Cookie values are never displayed, logged, saved, exported or re-sent.**
  The value segment is discarded at parse time; no cookie jar is used.
- **Credentials are redacted** from all output — cookie values, `Set-Cookie`
  and `Authorization` header contents, JWTs, `Bearer` tokens, and credential
  query parameters (`access_token=`, `password=`, …).
- Only the URL(s) you supply (and their own redirect chains) are contacted.
  No crawling, brute-forcing, port scanning or exploitation.
- No authentication bypass: custom headers are sent only to the supplied
  URL (and its own redirect chain), never to unrelated hosts.
- Cross-host redirects require explicit consent (`--ask-redirects`) or are
  refused (`--same-host-only`).
- TLS certificate validation is always on; it cannot be disabled.
- Every request has a timeout; redirects are capped by `--max-redirects`.
- Reports contain names, attributes, findings, scores and documentation
  links — nothing else.
- Configuration files are validated strictly; secrets in **header values**
  are never echoed (not even by `--show-config` or errors).

## Running the tests

```bash
python3 -m unittest discover -s tests -v
```

The suite covers: parsing and scoring, malformed/structural headers,
combined cookies, prefix rules, lifetimes/expiry, cross-host redirect
detection and consent, config validation, baseline comparison, policy-as-code
(validation errors, exception expiry, suppression), trend computation and
rendering (including HTML escaping of cookie names), the rate limiter,
body-byte caps, `--ci` exit codes and GitHub Actions annotations,
browser-cookie comparison logic, renderer leak checks (no values in
JSON/CSV/HTML/text), redaction, and a live **mock HTTP server** for
end-to-end audits. CI runs the suite on Python 3.8–3.12 plus a `ruff` lint
pass (`.github/workflows/tests.yml`).

## Project structure

```text
cookie_auditor.py            # thin launcher shim (re-exports the package API)
src/cookie_auditor/
    __init__.py              # public API surface
    meta.py                  # version, banner, constants, default headers
    parsing.py               # Set-Cookie parsing, finding generation, scoring inputs
    scoring.py               # grade bands
    redact.py                # credential redaction (JWT, bearer, cookie headers, query creds)
    httpclient.py            # URL validation, redirect policy, audit driver, batch mode
    browser.py               # optional Playwright audit + browser-vs-headers comparison
    profiles.py              # basic/standard/strict profiles + JSON config validation
    compare.py               # saved-baseline comparison
    policy.py                # policy-as-code engine (load/validate/evaluate, expiring exceptions)
    trend.py                 # trend dashboards over saved JSON reports
    cli.py                   # argparse CLI, interactive menu, entry point
    report/
        text_report.py       # ANSI text report
        json_report.py       # sanitized JSON payload
        csv_report.py        # CSV (formula-injection safe)
        html_report.py       # standalone HTML report
tests/                       # unittest suite (unit + integration, local mock servers)
examples/demo_server.py      # offline demo server (intentionally good/bad cookies)
examples/policy.yaml         # example policy-as-code (edit for your app)
examples/ci-workflow.yml     # example CI gate for your own pipelines
.github/workflows/tests.yml  # this repo's CI (tests + lint)
pyproject.toml               # packaging (pip install ., `cookie-auditor` script)
requirements.txt             # intentionally stdlib-only
```

## Dependencies

Runtime: **none** (Python 3.8+ standard library only). Optional extras:
`playwright` for `--browser-mode`; `PyYAML` (`pip install
'cookie-security-auditor[policy]'`) for YAML policy files (JSON policies work
with zero dependencies). Development: `pytest` or `unittest`, `ruff` for
linting.

## License

MIT — see [LICENSE](LICENSE). Copyright © 2025 mrdineshpathro.
