![Cookie Security Auditor logo](logo.svg)

# Cookie Security Auditor

A Python 3 command-line tool for **Kali Linux** that audits the `Set-Cookie`
headers returned by a website and reports, for every cookie, whether it sets
the `Secure`, `HttpOnly` and `SameSite` attributes — plus `Domain`, `Path`,
`Expires`, `Max-Age`, prefix rules and lifetime analysis, an explainable
0–100 score with an A–F grade, and definite-vs-context-dependent findings
with concrete fixes.

```text
Cookie Security Auditor
GitHub: https://github.com/mrdineshpathro
Instagram: https://www.instagram.com/mr_dineshpatro
Support: https://buymeacoffee.com/mrdineshpathro
```

> **Authorized use only.** This tool is for auditing websites you own or have
> explicit permission to test. Auditing third-party sites without permission
> may violate computer-misuse laws. The auditor contacts only the URL(s)
> you supply (and their own redirect chains) — it does not crawl, scan other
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
- `--help` with examples; `--version`; `--timeout`; **`--header 'Name: value'`**
  (repeatable) for custom request headers such as `Authorization`
- Offline unit-test suite (`python3 -m unittest discover -s tests`)

**Audit depth**
- Inspects **every** `Set-Cookie` header, including headers on **redirect
  (30x)** and **error (4xx/5xx)** responses
- **Comma-safe parsing** — never splits on commas, so `Expires=Wed, 21 Oct
  2037 07:28:00 GMT` is parsed correctly; headers that illegally combine
  multiple cookies are *detected and flagged* (never auto-split)
- Checks **Secure, HttpOnly, SameSite** (`Strict`/`Lax`/`None`/`missing`/`invalid`)
- Checks **Domain** (host-only vs `Domain=`), **Path**, **Expires**, **Max-Age**,
  **Partitioned** (CHIPS), and **`__Host-` / `__Secure-` prefix rules**
- Warns about: `SameSite=None` without `Secure`, **potentially broad Domain scope**
  (parent domain shared with all subdomains), **broad/unspecified Path**,
  **unusually long lifetimes** (> 1 year), `Domain` that does not cover the
  setting host (browser rejects the cookie), single-label TLD domains,
  negative/invalid `Max-Age`, unparseable `Expires`, `Partitioned` without
  `Secure`, non-compliant combined Set-Cookie headers
- Each finding explains **why** it matters and gives a practical **fix**
- Findings are split into:
  - **Issues (definite problems)** — the browser will reject/ignore the cookie
    or the configuration is unambiguously broken
  - **Context-dependent recommendations** — best practice that depends on what
    the app actually needs
  - **Notes** — informational observations with no score impact
- Every cookie gets a **0–100 score with an A–F grade** and an itemised
  deduction list (e.g. `Secure attribute missing (−20)`)
- The **response URL in the redirect chain that set each cookie** is reported
  (`source: redirect response @ <url>, HTTP 302`)
- **Cross-host redirects are flagged before following** (see below)
- Informational **response security headers** section (HSTS, CSP, X-Content-Type-Options,
  X-Frame-Options, Referrer-Policy, Permissions-Policy)

**Outputs**
- Text (default, colour-aware), JSON (`--json`), CSV, HTML and plain text via
  `--output PATH`
- Batch mode: `--file urls.txt` with `--threads N` concurrent auditing and an
  aggregate summary
- CI mode: `--fail-on-findings` exits with code `3`

**Safety**
- Cookie **values are never displayed, logged, saved or re-sent** — the value
  segment is discarded at parse time; no cookie jar is used
- Only the supplied URL(s) and their redirect chains are contacted
- TLS certificate validation is always on and cannot be disabled
- Malformed cookies never crash the audit — they are reported as
  `malformed` findings (values still never shown)

## Requirements

- **Kali Linux** (any recent release) or any Linux/macOS/WSL with Python 3
- **Python 3.7+** (developed and tested on Python 3.11)
- **No external packages** — the tool uses only the Python 3 standard library
  (`argparse`, `csv`, `html`, `json`, `ssl`, `socket`, `re`, `shlex`,
  `urllib.*`, `http.client`, `concurrent.futures`, `email.utils`, `datetime`).
  `requirements.txt` is included and intentionally dependency-free.

## Installation on Kali Linux

```bash
# 1. Update and make sure Python 3 and git are installed
sudo apt update
sudo apt install -y python3 git

# 2. Clone the repository
git clone https://github.com/mrdineshpathro/CookieInspector.git
cd CookieInspector

# 3. (Optional) install the Python requirements -- there are none;
#    this just confirms your environment is ready:
pip3 install -r requirements.txt

# 4. (Optional) install the tool system-wide as `cookie-auditor`
chmod +x cookie_auditor.py
sudo cp cookie_auditor.py /usr/local/bin/cookie-auditor
```

You can also run it straight from the repo without installing anything.

## Usage

```bash
# Interactive menu (no URL given, stdin is a terminal):
python3 cookie_auditor.py
# or force it:
python3 cookie_auditor.py -i

# Command line:
python3 cookie_auditor.py https://example.com
cookie-auditor https://example.com            # if installed system-wide
```

### Interactive menu

Running with no arguments (or `-i`) opens a numbered menu:

```text
Cookie Security Auditor
...
Interactive menu — enter the number of an option, or 'q' to quit.

  1) Audit a URL (full text report)
  2) Audit a URL (JSON output)
  3) Audit URLs from a file (batch, concurrent)
  4) Export an HTML report for a URL
  5) Export a CSV report for a URL
  6) Settings (timeout, max-redirects, cross-host policy, color)
  7) What this tool checks & known limitations
  8) Show --help (command-line usage)
  q) Quit
```

Menu sessions audit with `cross-host = ask` (you are prompted `y/N` before any
cross-host redirect is followed). Single audits print the full report; batch
prints one line per URL; options 6–8 adjust the session or explain the tool.

### Command-line options

```text
usage: cookie-auditor [-h] [-i] [--file FILE] [--threads N]
                      [--max-redirects N] [--timeout SECONDS] [--json]
                      [--output PATH] [--header 'Name: VALUE']
                      [--same-host-only] [--no-color] [--quiet]
                      [--fail-on-findings] [--version]
                      [url]

options:
  -h, --help            show this help message and exit
  -i, --interactive     launch the interactive terminal menu
  --file FILE           audit every URL listed in FILE (one per line; blank
                        lines and lines starting with # are ignored)
  --threads N           concurrent workers for --file batch mode (default: 8)
  --max-redirects N     maximum number of redirects to follow (default: 10;
                        0 audits the redirect response without following it)
  --timeout SECONDS     network timeout in seconds (default: 10.0)
  --json                emit the audit report as JSON instead of text
                        (banner goes to stderr in this mode)
  --output PATH         also write the report to PATH; format is inferred from
                        the extension: .html, .csv, .json or anything else for text
  --header 'Name: VALUE'
                        add/override a request header sent to the supplied URL
                        (repeatable). Example: --header 'Authorization: Bearer TOKEN'
  --same-host-only      never follow a redirect that points to a different host;
                        the 30x response itself is still audited
  --no-color            disable ANSI colour output (also honours the NO_COLOR
                        env var)
  --quiet               suppress the banner and per-cookie details; print one
                        compact line per URL plus an aggregate summary
  --fail-on-findings    exit with code 3 when any cookie has issues or warnings
  --version             show program's version number and exit
```

### Example commands

```bash
# Interactive menu
cookie-auditor

# Basic audit (full coloured report)
cookie-auditor https://example.com

# JSON for scripting / CI
cookie-auditor --json https://example.com | jq .

# Authenticated area you are authorized to test
cookie-auditor --header 'Authorization: Bearer YOUR_TOKEN' https://app.example.com/settings

# Multiple custom headers
cookie-auditor --header 'Accept-Language: en-US' --header 'X-Debug: 1' https://example.com

# Self-contained HTML report to share with your team
cookie-auditor https://example.com --output report.html

# CSV for spreadsheets / compliance evidence
cookie-auditor https://example.com --output report.csv

# Batch audit of in-scope URLs with 16 workers
cookie-auditor --file urls.txt --threads 16

# One-line-per-URL summary
cookie-auditor --file urls.txt --quiet

# CI gate: exit 3 if any cookie is misconfigured
cookie-auditor --quiet --fail-on-findings https://staging.example.com

# Never follow redirects to another host (audit the 30x response only)
cookie-auditor --same-host-only https://example.com

# No colour for logs
cookie-auditor --no-color https://example.com
```

### Exit codes

| Code | Meaning                                                          |
|------|------------------------------------------------------------------|
| `0`  | Audit completed (findings may still be reported)                 |
| `1`  | Audit failed — connection error, timeout, invalid URL, output-file error |
| `2`  | Usage error (bad command-line arguments)                         |
| `3`  | Findings present — only with `--fail-on-findings`                |

## Cross-host redirects

A redirect chain can silently land you on a different host. Cookie Security
Auditor treats that as a first-class event:

- **Default** (`warn-follow`): a loud warning is printed to stderr *before*
  the redirect is followed; the report marks the hop `[CROSS-HOST]` and counts
  it in the summary. The audit never goes beyond the supplied URL's own
  redirect chain, so no extra hosts are scanned.
- **`--same-host-only`** (`block`): the redirect is not followed; the 30x
  response itself is audited instead (status, headers, cookies).
- **Interactive menu** (`ask`): you are prompted `Follow this cross-host
  redirect? [y/N]` — default is no.
- Scheme-only (`http→https`) or port changes on the **same** host are noted
  but not treated as cross-host.

## Scoring model

Each cookie starts at **100**. Deductions are itemised on the report
(`Score deductions: …`). Grade bands: **A** ≥ 90, **B** ≥ 75, **C** ≥ 60,
**D** ≥ 40, **F** < 40. The overall grade is the average across audited
cookies (no cookies ⇒ `N/A`).

| Finding                                             | Severity | Deduction |
|-----------------------------------------------------|----------|-----------|
| SameSite=None without Secure                        | issue    | −20       |
| SameSite invalid/unrecognised                       | issue    | −15       |
| Partitioned cookie without Secure                   | issue    | −10       |
| `__Host-` rule broken (each of: Secure / Path=/ / no Domain) | issue | −10 (per rule) |
| `__Secure-` without Secure                          | issue    | −10       |
| Domain does not cover the setting host              | issue    | −15       |
| Single-label / invalid Domain                       | issue    | −15       |
| Max-Age invalid or negative                         | issue    | −5        |
| Expires unparseable                                 | issue    | −5        |
| Header combines multiple cookies                     | issue    | −5        |
| Secure missing                                       | context  | −20       |
| HttpOnly missing                          | context  | −10       |
| SameSite missing                                     | context  | −15       |
| Domain broader than host (parent domain)            | context  | −5        |
| Lifetime over ~1 year                               | context  | −5        |
| Path=/ (broadest scope), missing Path, session cookie, expired Expires | note | 0 |

**Issue** = definite problem (browser rejects/ignores the cookie or the setup
is unambiguously broken). **Context** = best practice that depends on the app.
**Note** = observation, zero score impact. Every finding lists *why* and a
*fix*.

## Try it offline with the bundled demo server

```bash
python3 examples/demo_server.py &          # serves http://127.0.0.1:8734/

python3 cookie_auditor.py http://127.0.0.1:8734/good        # well-configured cookies
python3 cookie_auditor.py http://127.0.0.1:8734/weak        # missing attributes
python3 cookie_auditor.py http://127.0.0.1:8734/redirects   # cookie set on a 302
python3 cookie_auditor.py http://127.0.0.1:8734/prefix      # __Host-/__Secure- rules
python3 cookie_auditor.py http://127.0.0.1:8734/scope       # Domain / lifetime checks
python3 cookie_auditor.py http://127.0.0.1:8734/combined    # combined-header detection
python3 cookie_auditor.py http://127.0.0.1:8734/none        # no cookies set

kill %1                                    # stop the demo server
```

### Sample output (demo server, `/weak`, trimmed)

```text
Found 4 Set-Cookie header(s)
Cookie values are never displayed or stored.

────────────────────────────────────────────────────────────
[1] insecure_session  (source: final response @ http://127.0.0.1:8734/weak, HTTP 200)   Score: 55/100  Grade: D
    Secure:   MISSING
    HttpOnly: MISSING
    SameSite: missing
    Path: /    Domain: host-only (omitted)
    Lifetime: session (no Expires/Max-Age)    Partitioned: no    Prefix: none

    Score deductions: Secure attribute missing (-20), HttpOnly attribute missing (-10), SameSite attribute missing (-15)
    Context-dependent recommendations:
      ~ Secure attribute missing
          Why: The cookie will be sent over plain HTTP too, exposing it to network eavesdroppers and SSL-stripping.
          Fix: Add the Secure attribute and serve the site over HTTPS.
      ~ HttpOnly attribute missing
          Why: JavaScript can read this cookie. If it ever holds a session token, one XSS bug hands it to the attacker.
          Fix: Add HttpOnly to any cookie that JavaScript does not need to read.

────────────────────────────────────────────────────────────
Summary: 4 cookie(s) audited, 0 clean, 4 with issues, 2 definite warning(s). Overall score: 69/100 (grade C).
```

### Sample output (`/prefix`, trimmed)

```text
[2] __Host-bad  (source: final response @ http://127.0.0.1:8734/prefix, HTTP 200)   Score: 25/100  Grade: F
    Secure:   MISSING    HttpOnly: MISSING    SameSite: missing

    Score deductions: __Host- prefix requires Secure (-10), __Host- prefix requires Path=/ (-10), __Host- prefix forbids Domain (-10), ...
    Issues (definite problems):
      ! __Host- prefix requires Secure
          Why: Browsers REJECT __Host- cookies that lack Secure, so this cookie is never stored.
          Fix: Add Secure to this cookie (and serve it over HTTPS).
```

### Sample batch output

```text
[OK] http://127.0.0.1:8734/good — HTTP 200 — 2 cookie(s), 0 with issues, 0 warning(s) — grade A
[ISSUES] http://127.0.0.1:8734/weak — HTTP 200 — 4 cookie(s), 4 with issues, 2 warning(s) — grade D
[OK] http://127.0.0.1:8734/none — HTTP 200 — 0 cookie(s), 0 with issues, 0 warning(s) — grade N/A
────────────────────────────────────────────────────────────
Batch summary: 3 URL(s) audited, 0 failed — 6 cookie(s), 4 with issues, 2 warning(s) — average score 79/100 (grade B).
```

### Sample JSON output (`--json`, trimmed)

```json
{
  "tool": "Cookie Security Auditor",
  "version": "1.2.0",
  "target": "http://127.0.0.1:8734/combined",
  "http_status": 200,
  "redirects": [],
  "cross_host_redirects": [],
  "security_headers": [ { "name": "strict-transport-security", "present": false, "value": null, "purpose": "HSTS — forces HTTPS for future visits" } ],
  "cookies": [
    {
      "name": "dated",
      "source_url": "http://127.0.0.1:8734/combined",
      "source_status": 200,
      "secure": "present",
      "httponly": "present",
      "samesite": "missing",
      "path": "/",
      "domain": null,
      "host_only": true,
      "expires_date": "2037-10-21",
      "max_age": null,
      "prefix": null,
      "score": 80,
      "grade": "B",
      "findings": [ { "severity": "context", "title": "Unusually long lifetime (~3978 days)", "detail": "...", "fix": "...", "points": 5 } ],
      "deductions": [ { "label": "SameSite attribute missing", "points": 15 } ]
    }
  ],
  "summary": { "total_cookies": 2, "cookies_with_issues": 2, "cookies_clean": 0,
               "warnings": 1, "average_score": 75, "overall_grade": "B" }
}
```

## Limitations of auditing cookies from HTTP responses alone

Read this before relying on any HTTP-header cookie audit (including this one):

- **JavaScript-set cookies are invisible.** Anything assigned via
  `document.cookie` never appears in HTTP traffic. If your app sets session
  cookies in the browser, this tool cannot see, let alone grade them.
- **Presence ≠ protection.** `Secure`/`HttpOnly` only prove the attribute was
  sent; they cannot prove your session handling is sound, that tokens are
  rotated, or that CSRF is impossible.
- **SameSite is not a CSRF silver bullet.** It reduces cross-site sending but
  does not replace server-side CSRF defences, and browser enforcement varies
  (older browsers, in-app webviews, top-level GET navigations in some cases).
- **Secure does not encrypt anything.** It only asks the browser not to send
  the cookie over plain HTTP. Content confidentiality comes from TLS itself.
- **Point-in-time, path-scoped view.** The audit sees one response chain.
  Cookies set on other paths, other endpoints you were not sent to, other
  subdomains, or inside error flows you did not trigger are out of scope.
- **`Expires`/`Max-Age` semantics differ across browsers.** Where both are
  set, Max-Age wins per spec; this tool reports both but cannot emulate every
  client.
- **HSTS/CSP etc. are context, not score.** They are shown to help you reason
  about defence-in-depth, not as cookie verdicts.
- **Redirects cross origins.** A 30x to another host changes which cookies the
  browser returns; the auditor warns *before* following and never scans beyond
  the supplied chain (see [Cross-host redirects](#cross-host-redirects)).
- **Values are never inspected — by design.** Entropy, reuse, or binding of
  cookie values is undetectable from headers without seeing secrets, which this
  tool deliberately refuses to do.
- A header audit cannot prove a negative: "no Set-Cookie header" does not mean
  the app never sets cookies on other routes.

## Privacy & safety notes

- Cookie **values are never printed, logged, exported or transmitted** — the
  value segment is discarded at parse time; there is no cookie jar.
- Only the supplied URL(s) and their own redirect chains are contacted.
- Reports (text, JSON, CSV, HTML) contain only names, attributes, scores,
  severities and fixes — never values.
- TLS certificate validation is always on; there is no `--insecure` flag.
- Custom `--header` values are sent only to the URL you supply (and its own
  redirect chain). Do not point the tool at systems without authorization.
- The HTML report is fully self-contained and HTML-escapes all dynamic content.

## Running the tests

```bash
python3 -m unittest discover -s tests -v
```

65 tests cover parsing (including `Expires` dates with commas), scoring,
Domain/Path/lifetime analysis, prefix rules, cross-host detection, custom
headers, renderers (no-value-leakage assertions) and the URL file reader.

## Project structure

Current repository:

```text
CookieInspector/
├── cookie_auditor.py      # the tool (single-file, stdlib only)
├── examples/
│   ├── demo_server.py     # offline demo: good/bad/prefix/scope/combined cookies
│   └── ci-workflow.yml    # example GitHub Actions gate (--fail-on-findings)
├── tests/
│   └── test_cookie_auditor.py
├── logo.svg               # project logo
├── requirements.txt       # empty on purpose — no external dependencies
├── LICENSE                # MIT
└── README.md
```

Suggested structure if you grow this into a larger project:

```text
CookieInspector/
├── src/cookie_auditor/
│   ├── __init__.py        # version, exports
│   ├── cli.py             # argparse + interactive menu
│   ├── audit.py           # fetch/redirect machinery
│   ├── parse.py           # Set-Cookie parsing & findings
│   ├── scoring.py         # deduction table, grade bands
│   └── report/{text,json,csv,html}.py
├── docs/
│   ├── scoring.md         # full deduction table & rationale
│   └── limitations.md     # the list above, expanded
├── examples/
├── tests/
├── .github/workflows/
│   ├── tests.yml          # unittest on push/PR
│   └── cookie-audit.yml   # the CI gate from examples/ci-workflow.yml
├── logo.svg
└── README.md
```

## Dependencies

**None.** Cookie Security Auditor uses only the Python 3 standard library.
`requirements.txt` exists so `pip3 install -r requirements.txt` works as
documented.

## License

MIT — see [LICENSE](LICENSE).

---

**GitHub:** https://github.com/mrdineshpathro
**Instagram:** https://www.instagram.com/mr_dineshpatro
**Support the project:** https://buymeacoffee.com/mrdineshpathro
