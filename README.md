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
| `--ask-redirects` | Ask before following a cross-host redirect (default: warn then follow) |
| `--same-host-only` | Never follow a redirect to a different host; audit the 30x response only |
| `--json` | Emit the report as JSON (banner goes to stderr) |
| `--output PATH` | Also write the report to `PATH` (`.html`, `.csv`, `.json`, else plain text) |
| `--header 'Name: VALUE'` | Add/override a request header (repeatable; **values never printed**) |
| `--quiet` | Suppress banner and per-cookie details (one line per URL) |
| `--fail-on-findings` | Exit code `3` if any cookie has a finding at a fail level |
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

# CI gate: exit 3 if any cookie is misconfigured
cookie-auditor --quiet --fail-on-findings https://example.com

# Never follow redirects to another host
cookie-auditor --same-host-only https://example.com

# Ask first (default: warn then follow)
cookie-auditor --ask-redirects https://example.com

# No colour for logs
cookie-auditor --no-color https://example.com | tee audit.log
```

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Audit completed successfully |
| `1` | Audit failed (invalid URL, network error, output error, unreadable baseline) |
| `2` | Usage error (bad flag, unreadable config file, bad header syntax) |
| `3` | Findings present — only with `--fail-on-findings` |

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

Every finding carries one of four levels (used for reports and `--fail-on-findings`):

| Level | Meaning | Typical findings |
|---|---|---|
| **High** | Cross-site/loss-of-protection is likely or certain | `SameSite=None` without `Secure`; `__Host-`/`__Secure-` violations |
| **Medium** | Meaningfully weakens confidentiality/integrity | `Secure` missing |
| **Low** | Hardening gap with situational impact | `HttpOnly` missing; long lifetimes; broader `Domain` |
| **Informational** | Context worth knowing; no score impact | Session cookie; `Path=/` breadth; past `Expires` |

## Reports & exporting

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

- **default (`warn-follow`)** — prints a warning, then follows the hop (it is
  part of the redirect chain of the URL you supplied) and marks the report
  with `cross_host_redirects`;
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

The suite covers: parsing and scoring, malformed headers, combined cookies,
prefix rules, lifetimes/expiry, cross-host redirect detection and consent,
config validation, baseline comparison, browser-cookie comparison logic,
renderer leak checks (no values in JSON/CSV/HTML/text), redaction, exit
codes, and a live **mock HTTP server** for end-to-end audits. CI runs the
suite on Python 3.8–3.12 plus a `ruff` lint pass
(`.github/workflows/tests.yml`).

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
    cli.py                   # argparse CLI, interactive menu, entry point
    report/
        text_report.py       # ANSI text report
        json_report.py       # sanitized JSON payload
        csv_report.py        # CSV (formula-injection safe)
        html_report.py       # standalone HTML report
tests/                       # unittest suite (unit + integration, local mock servers)
examples/demo_server.py      # offline demo server (intentionally good/bad cookies)
examples/ci-workflow.yml     # example CI gate for your own pipelines
.github/workflows/tests.yml  # this repo's CI (tests + lint)
pyproject.toml               # packaging (pip install ., `cookie-auditor` script)
requirements.txt             # intentionally stdlib-only
```

## Dependencies

Runtime: **none** (Python 3.8+ standard library only). Optional:
`playwright` for `--browser-mode`. Development: `pytest` or `unittest`
(tests use `unittest`), `ruff` for linting.

## License

MIT — see [LICENSE](LICENSE). Copyright © 2025 mrdineshpathro.
