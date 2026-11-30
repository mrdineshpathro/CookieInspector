![Cookie Security Auditor logo](logo.svg)

# Cookie Security Auditor

A Python 3 command-line tool for **Kali Linux** that audits the `Set-Cookie`
headers returned by a website and reports, for every cookie, whether it sets
the `Secure`, `HttpOnly` and `SameSite` attributes — plus an A–F score,
practical security recommendations, and optional HTML/CSV/JSON/text reports.

```text
Cookie Security Auditor
GitHub: https://github.com/mrdineshpathro
Instagram: https://www.instagram.com/mr_dineshpatro
Support: https://buymeacoffee.com/mrdineshpatro
```

> **Authorized use only.** This tool is for auditing websites you own or have
> explicit permission to test. Auditing third-party sites without permission
> may violate computer-misuse laws. The auditor only requests the URL(s)
> you supply (plus their redirect chains) and does nothing else — it does not
> crawl, scan other hosts, or attempt to bypass any security control.

## Features

- Audits **every** `Set-Cookie` header, including headers returned by
  **redirect responses** (301/302/303/307/308) and by error responses (4xx/5xx).
- Per cookie, reports:
  - **Cookie name** (values are never shown — see below)
  - **Secure**: present or missing
  - **HttpOnly**: present or missing
  - **SameSite**: `Strict`, `Lax`, `None`, `missing` or `invalid`
  - **Score (0–100) and grade (A–F)** per cookie and overall
  - **Extended attributes**: `Path`, `Domain` (vs host-only), `Expires`/`Max-Age`
    lifetime (session vs persistent), `Partitioned`, `__Host-`/`__Secure-` prefix
  - **Practical security recommendations** tailored to what is missing
- **Warns when `SameSite=None` is set without `Secure`.**
- **`__Host-` / `__Secure-` prefix validation** (Secure required; `__Host-` also
  requires `Path=/` and forbids `Domain`).
- **`Partitioned` (CHIPS) check** — warns when set without `Secure`.
- **Response security headers section** (informational): HSTS, CSP,
  `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`,
  `Permissions-Policy`.
- **Batch mode**: `--file urls.txt` audits many URLs concurrently (`--threads N`).
- **Report export**: `--output PATH` — `.html` (self-contained dark report),
  `.csv` (spreadsheets/CI), `.json`, or plain text.
- **CI mode**: `--fail-on-findings` exits with code `3` when any cookie has an
  issue or warning.
- **`--max-redirects N`** (default 10) — cap redirect hops; `0` audits the
  redirect response without following it.
- **`--quiet`** — one compact line per URL plus an aggregate summary.
- **Cookie values are never displayed, logged, saved or re-sent** — the
  auditor keeps no cookie jar and discards each value at parse time.
- Clear "no cookies set" message when the server sets none.
- Graceful handling of connection errors, timeouts, TLS errors and invalid
  URLs (exit code `1`, human-readable message).
- `--help` output, `--version`, `--timeout`, and an optional `--json`
  machine-readable output mode.
- **Zero external dependencies** — pure Python 3 standard library.
- ANSI colour on terminals; plain text when output is piped; JSON mode keeps
  stdout machine-parseable (banner goes to stderr there).

## Requirements

- **Kali Linux** (any recent release) or any Linux/macOS/WSL with Python 3.
- **Python 3.7+** (developed and tested on Python 3.11).
- **No external packages.** Everything uses the Python 3 standard library
  (`argparse`, `csv`, `html`, `json`, `ssl`, `socket`, `urllib.request`,
  `urllib.error`, `urllib.parse`, `http.client`, `concurrent.futures`).
  `requirements.txt` is provided and is intentionally dependency-free.

## Installation on Kali Linux

```bash
# 1. Update and make sure Python 3 and git are installed
sudo apt update
sudo apt install -y python3 git

# 2. Clone the repository
git clone https://github.com/mrdineshpathro/CookieInspector.git
cd CookieInspector

# 3. (Optional) install the Python requirements -- there are none,
#    this just confirms your environment is ready:
pip3 install -r requirements.txt

# 4. (Optional) install the tool system-wide as `cookie-auditor`
chmod +x cookie_auditor.py
sudo cp cookie_auditor.py /usr/local/bin/cookie-auditor
```

You can also run it straight from the repo without installing anything (see below).

## Usage

```bash
# Directly from the repo:
python3 cookie_auditor.py https://example.com

# If installed system-wide:
cookie-auditor https://example.com
```

### Command-line options

```text
usage: cookie-auditor [-h] [--file FILE] [--threads N] [--max-redirects N]
                      [--timeout SECONDS] [--json] [--output PATH] [--quiet]
                      [--fail-on-findings] [--version]
                      [url]

positional arguments:
  url                the target URL to audit (http:// or https://).
                     A bare host is treated as https://

options:
  -h, --help         show this help message and exit
  --file FILE        audit every URL listed in FILE (one per line; blank lines
                     and lines starting with # are ignored)
  --threads N        concurrent workers for --file batch mode (default: 8)
  --max-redirects N  maximum number of redirects to follow (default: 10;
                     0 audits the redirect response without following it)
  --timeout SECONDS  network timeout in seconds (default: 10.0)
  --json             emit the audit report as JSON instead of text
                     (banner goes to stderr in this mode)
  --output PATH      also write the report to PATH; format inferred from the
                     extension: .html, .csv, .json or anything else for text
  --quiet            suppress the banner and per-cookie details; print one
                     compact line per URL plus an aggregate summary
  --fail-on-findings exit with code 3 when any cookie has issues or warnings
  --version          show program's version number and exit
```

### Example commands

```bash
# Basic audit
cookie-auditor https://example.com

# JSON output for scripting / CI
cookie-auditor --json https://example.com | jq .

# Save a self-contained HTML report (great for sharing with a team)
cookie-auditor https://example.com --output report.html

# Export CSV for spreadsheets / compliance evidence
cookie-auditor https://example.com --output report.csv

# Batch audit a list of in-scope URLs with 16 workers
printf 'https://app1.example.com/\nhttps://app2.example.com/\n' > urls.txt
cookie-auditor --file urls.txt --threads 16

# One-line-per-URL summary (for terminals and logs)
cookie-auditor --file urls.txt --quiet

# CI/CD gate: fail the pipeline (exit 3) if any cookie is misconfigured
cookie-auditor --fail-on-findings https://example.com

# Don't follow redirects, just audit them as-is
cookie-auditor --max-redirects 0 https://example.com

# Custom timeout
cookie-auditor --timeout 5 https://example.com

# Bare host (https:// is assumed)
cookie-auditor example.com
```

### Exit codes

| Code | Meaning                                                        |
|------|----------------------------------------------------------------|
| `0`  | Audit completed (findings may still be reported)               |
| `1`  | Audit failed — connection error, timeout, invalid URL, output-file error |
| `2`  | Usage error (bad command-line arguments)                       |
| `3`  | Findings present — only with `--fail-on-findings`              |

## Try it offline with the bundled demo server

A throwaway demo server is included so you can see real output without
touching any third-party site:

```bash
python3 examples/demo_server.py &          # serves http://127.0.0.1:8734/

python3 cookie_auditor.py http://127.0.0.1:8734/good        # well-configured cookies
python3 cookie_auditor.py http://127.0.0.1:8734/weak        # missing attributes
python3 cookie_auditor.py http://127.0.0.1:8734/mixed       # mixed bag
python3 cookie_auditor.py http://127.0.0.1:8734/redirects   # cookie set on a 302
python3 cookie_auditor.py http://127.0.0.1:8734/none        # no cookies set

kill %1                                    # stop the demo server
```

### Sample output (demo server, `/weak`)

```text
Cookie Security Auditor
GitHub: https://github.com/mrdineshpathro
Instagram: https://www.instagram.com/mr_dineshpatro
Support: https://buymeacoffee.com/mrdineshpatro

Audit report
────────────────────────────────────────────────────────────
Target      : http://127.0.0.1:8734/weak
Final URL   : http://127.0.0.1:8734/weak
HTTP status : 200
Redirects   : none

Response security headers  (final response — informational, not scored)
    ✗ strict-transport-security      missing — HSTS — forces HTTPS for future visits
    ✗ content-security-policy        missing — CSP — mitigates XSS and data injection
    ✗ x-content-type-options         missing — should be 'nosniff'
    ✗ x-frame-options                missing — clickjacking protection
    ✗ referrer-policy                missing — controls how much referrer info is leaked
    ✗ permissions-policy             missing — restricts browser features for the page

Found 4 Set-Cookie header(s)
Cookie values are never displayed or stored.

────────────────────────────────────────────────────────────
[1] insecure_session  (source: final response, HTTP 200)   Score: 25/100  Grade: F
    Secure:   MISSING
    HttpOnly: MISSING
    SameSite: missing
    Path: /    Domain: host-only (omitted)
    Lifetime: session (no Expires/Max-Age)    Partitioned: no    Prefix: none
    Warnings: none
    Recommendations:
      - Add the Secure attribute so the cookie is only ever sent over HTTPS and cannot leak over plain-text connections.
      - Add the HttpOnly attribute so JavaScript cannot read the cookie, sharply reducing theft via cross-site scripting (XSS).
      - Add SameSite=Lax (or SameSite=Strict for sensitive cookies such as session identifiers) to protect against cross-site request forgery (CSRF).

────────────────────────────────────────────────────────────
[2] none_no_secure  (source: final response, HTTP 200)   Score: 35/100  Grade: F
    Secure:   MISSING
    HttpOnly: MISSING
    SameSite: None
    Warnings:
      ! SameSite=None without the Secure attribute: modern browsers reject (or ignore) such cookies, and the cookie is exposed to cross-site sending over plain HTTP.
    Recommendations:
      - SameSite=None requires Secure to be honoured by browsers -- add Secure immediately.

────────────────────────────────────────────────────────────
Summary: 4 cookie(s) audited, 0 clean, 4 with issues, 2 warning(s). Overall score: 56/100 (grade D).
```

### Sample batch output (`--file urls.txt`)

```text
[OK] http://127.0.0.1:8734/good — HTTP 200 — 2 cookie(s), 0 with issues, 0 warning(s) — grade A
[ISSUES] http://127.0.0.1:8734/weak — HTTP 200 — 4 cookie(s), 4 with issues, 2 warning(s) — grade D
[ISSUES] http://127.0.0.1:8734/redirects — HTTP 200 — 2 cookie(s), 2 with issues, 0 warning(s) — grade C
[OK] http://127.0.0.1:8734/none — HTTP 200 — 0 cookie(s), 0 with issues, 0 warning(s) — grade N/A
────────────────────────────────────────────────────────────
Batch summary: 4 URL(s) audited, 0 failed — 8 cookie(s), 6 with issues, 2 warning(s) — average score 71/100 (grade C).
```

### Sample JSON output (`--json`, trimmed)

```json
{
  "tool": "Cookie Security Auditor",
  "version": "1.1.0",
  "target": "http://127.0.0.1:8734/redirects",
  "http_status": 200,
  "redirects": [
    { "status": 302, "url": "http://127.0.0.1:8734/redirects",
      "location": "http://127.0.0.1:8734/redirect-target" }
  ],
  "security_headers": [
    { "name": "strict-transport-security", "present": false, "value": null,
      "purpose": "HSTS — forces HTTPS for future visits" }
  ],
  "cookies": [
    {
      "name": "redirect_issued",
      "source_url": "http://127.0.0.1:8734/redirects",
      "source_status": 302,
      "secure": "missing",
      "httponly": "present",
      "samesite": "Lax",
      "path": "/",
      "domain": null,
      "host_only": true,
      "partitioned": false,
      "session_cookie": true,
      "expires_present": false,
      "max_age": null,
      "prefix": null,
      "score": 70,
      "grade": "C",
      "warnings": [],
      "recommendations": ["..."]
    }
  ],
  "summary": {
    "total_cookies": 2,
    "cookies_with_issues": 2,
    "cookies_clean": 0,
    "warnings": 0,
    "average_score": 72,
    "overall_grade": "C"
  }
}
```

In batch mode (`--file`), JSON output is an object with `batch: true`, a
`results` array (one report per URL, including per-URL errors) and an
`aggregate` summary object.

## How it works

1. Validates and normalises the target URL (`http`/`https` only; a bare host
   is treated as `https://`).
2. Sends one `GET` request per URL using `urllib.request` with a custom
   User-Agent. **No cookie jar is installed**, so cookies are never stored
   nor re-sent — each `Set-Cookie` is inspected once and discarded.
3. A custom `HTTPRedirectHandler` records the `Set-Cookie` headers of every
   30x response *before* following it (up to `--max-redirects`), so cookies
   set during redirects are audited too. Error responses (4xx/5xx) raised as
   `HTTPError` are audited the same way.
4. Each `Set-Cookie` header is parsed with the value field discarded. The
   auditor reports `Secure` / `HttpOnly` presence and classifies `SameSite`
   as `Strict`, `Lax`, `None`, `missing` or `invalid` (case-insensitive),
   plus `Path`, `Domain`/host-only, lifetime and prefix rules.
5. Every cookie gets a **score (0–100) and grade (A–F)**:

   | Finding                                   | Penalty |
   |-------------------------------------------|---------|
   | `Secure` missing                          | −30     |
   | `HttpOnly` missing                        | −25     |
   | `SameSite` missing                        | −20     |
   | `SameSite` invalid                        | −15     |
   | `SameSite=None` without `Secure`          | −10     |
   | `Partitioned` without `Secure`            | −10     |
   | `__Host-` rule broken (each of 3 rules)   | −10     |
   | `__Secure-` without `Secure`              | −10     |

   Grade bands: **A** ≥ 90, **B** ≥ 75, **C** ≥ 60, **D** ≥ 40, **F** < 40.
   The overall grade is the average across audited cookies.

6. `SameSite=None` without `Secure` is flagged with an explicit warning, and
   every gap produces a practical recommendation.
7. Reports as coloured text (default), quiet one-liners (`--quiet`), JSON
   (`--json`), or a file in one of those formats via `--output`.

### Privacy & safety notes

- Cookie **values are never printed, logged, saved or transmitted anywhere** —
  the value segment is discarded at parse time. Reports (text, JSON, CSV,
  HTML) contain only names, attributes, scores and recommendations.
- No cookie is ever stored or sent back to any server.
- Only the URL(s) you supply (and their own redirect chains) are contacted.
  No crawling, no port scanning, no third-party hosts, no exploitation.
- TLS certificate validation is always on and cannot be disabled.
- Cookies set by client-side JavaScript (`document.cookie`) are not visible
  to any header-based audit and are out of scope.
- The HTML report is fully self-contained (inline CSS + inline logo SVG) and
  escapes all dynamic content.

## Running the tests

```bash
python3 -m unittest discover -s tests -v
```

## Project structure

```text
CookieInspector/
├── cookie_auditor.py     # the tool (single-file, stdlib only)
├── examples/
│   └── demo_server.py    # local demo server with deliberately good/bad cookies
├── tests/
│   └── test_cookie_auditor.py   # 33 unit tests
├── logo.svg              # project logo
├── requirements.txt      # empty on purpose -- no external dependencies
├── LICENSE               # MIT
└── README.md
```

## Dependencies

**None.** Cookie Security Auditor uses only the Python 3 standard library.
`requirements.txt` is included solely so `pip3 install -r requirements.txt`
works as documented.

## License

MIT — see [LICENSE](LICENSE).

---

**GitHub:** https://github.com/mrdineshpathro
**Instagram:** https://www.instagram.com/mr_dineshpatro
**Support the project:** https://buymeacoffee.com/mrdineshpatro
