![Cookie Security Auditor logo](logo.svg)

# Cookie Security Auditor

A Python 3 command-line tool for **Kali Linux** that audits the `Set-Cookie`
headers returned by a website and reports, for every cookie, whether it sets
the `Secure`, `HttpOnly` and `SameSite` attributes — plus practical,
actionable security recommendations.

```text
Cookie Security Auditor
GitHub: https://github.com/mrdineshpathro
Instagram: https://www.instagram.com/mr_dineshpatro
Support: https://buymeacoffee.com/mrdineshpatro
```

> **Authorized use only.** This tool is for auditing websites you own or have
> explicit permission to test. Auditing third-party sites without permission
> may violate computer-misuse laws. The auditor only requests the single URL
> you supply, follows its redirect chain, and does nothing else — it does not
> crawl, scan other hosts, or attempt to bypass any security control.

## Features

- Audits **every** `Set-Cookie` header, including headers returned by
  **redirect responses** (301/302/303/307/308) and by error responses (4xx/5xx).
- Per cookie, reports:
  - **Cookie name** (values are never shown — see below)
  - **Secure**: present or missing
  - **HttpOnly**: present or missing
  - **SameSite**: `Strict`, `Lax`, `None`, `missing` or `invalid`
  - **Practical security recommendations** tailored to what is missing
- **Warns when `SameSite=None` is set without `Secure`** (browsers reject
  such cookies, and they leak cross-site over plain HTTP).
- **Cookie values are never displayed, logged, saved or re-sent** — the
  auditor keeps no cookie jar and discards each value at parse time.
- Clear "no cookies set" message when the server sets none.
- Graceful handling of connection errors, timeouts, TLS errors and invalid
  URLs (exit code `1`, human-readable message).
- `--help` output, `--version`, `--timeout`, and an optional `--json` machine-readable output mode.
- **Zero external dependencies** — pure Python 3 standard library.
- ANSI colour on terminals; plain text when output is piped; JSON mode keeps
  stdout machine-parseable (banner goes to stderr there).

## Requirements

- **Kali Linux** (any recent release) or any Linux/macOS/WSL with Python 3.
- **Python 3.7+** (developed and tested on Python 3.11).
- **No external packages.** Everything uses the Python 3 standard library
  (`argparse`, `json`, `ssl`, `socket`, `urllib.request`, `urllib.error`,
  `urllib.parse`, `http.client`). `requirements.txt` is provided and is
  intentionally dependency-free.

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
usage: cookie-auditor [-h] [--timeout SECONDS] [--json] [--version] url

positional arguments:
  url                the target URL to audit (http:// or https://).
                     A bare host is treated as https://

options:
  -h, --help         show this help message and exit
  --timeout SECONDS  network timeout in seconds (default: 10.0)
  --json             emit the audit report as JSON (banner goes to stderr)
  --version          show program's version number and exit
```

### Example commands

```bash
# Basic audit
cookie-auditor https://example.com

# JSON output for scripting / CI
cookie-auditor --json https://example.com | jq .

# Custom timeout
cookie-auditor --timeout 5 https://example.com

# Bare host (https:// is assumed)
cookie-auditor example.com

# Audit a URL that redirects -- cookies set on the 30x responses
# are audited as well as those on the final response
cookie-auditor https://example.com/old-page
```

### Exit codes

| Code | Meaning                                             |
|------|-----------------------------------------------------|
| `0`  | Audit completed (findings may still be reported)    |
| `1`  | Audit failed — connection error, timeout, invalid URL |
| `2`  | Usage error (bad command-line arguments)            |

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

### Sample output (demo server, `/mixed`)

```text
Cookie Security Auditor
GitHub: https://github.com/mrdineshpathro
Instagram: https://www.instagram.com/mr_dineshpatro
Support: https://buymeacoffee.com/mrdineshpatro

Audit report
────────────────────────────────────────────────────────────
Target      : http://127.0.0.1:8734/mixed
Final URL   : http://127.0.0.1:8734/mixed
HTTP status : 200
Redirects   : none

Found 3 Set-Cookie header(s)
Cookie values are never displayed or stored.

────────────────────────────────────────────────────────────
[1] good_cookie  (source: final response, HTTP 200)
    Secure:   present
    HttpOnly: present
    SameSite: Strict
    Warnings: none
    Recommendations:
      - SameSite=Strict is the most restrictive setting -- good for sensitive cookies. Keep it.
      - No critical issues found for this cookie.

────────────────────────────────────────────────────────────
[2] no_flags  (source: final response, HTTP 200)
    Secure:   MISSING
    HttpOnly: MISSING
    SameSite: missing
    Warnings: none
    Recommendations:
      - Add the Secure attribute so the cookie is only ever sent over HTTPS and cannot leak over plain-text connections.
      - Add the HttpOnly attribute so JavaScript cannot read the cookie, sharply reducing theft via cross-site scripting (XSS).
      - Add SameSite=Lax (or SameSite=Strict for sensitive cookies such as session identifiers) to protect against cross-site request forgery (CSRF).

────────────────────────────────────────────────────────────
[3] none_no_secure  (source: final response, HTTP 200)
    Secure:   MISSING
    HttpOnly: MISSING
    SameSite: None
    Warnings:
      ! SameSite=None without the Secure attribute: modern browsers reject (or ignore) such cookies, and the cookie is exposed to cross-site sending over plain HTTP.
    Recommendations:
      - SameSite=None requires Secure to be honoured by browsers -- add Secure immediately.

────────────────────────────────────────────────────────────
Summary: 3 cookie(s) audited, 1 clean, 2 with issues, 1 warning(s).
```

### Sample JSON output (`--json`, trimmed)

```json
{
  "tool": "Cookie Security Auditor",
  "version": "1.0.0",
  "target": "http://127.0.0.1:8734/mixed",
  "http_status": 200,
  "cookies": [
    {
      "name": "no_flags",
      "source_url": "http://127.0.0.1:8734/mixed",
      "source_status": 200,
      "secure": "missing",
      "httponly": "missing",
      "samesite": "missing",
      "warnings": [],
      "recommendations": ["..."]
    }
  ],
  "summary": {
    "total_cookies": 3,
    "cookies_with_issues": 2,
    "cookies_clean": 1,
    "warnings": 1
  }
}
```

## How it works

1. Validates and normalises the target URL (`http`/`https` only; a bare host
   is treated as `https://`).
2. Sends one `GET` request using `urllib.request` with a custom User-Agent.
   **No cookie jar is installed**, so cookies are never stored nor re-sent —
   each `Set-Cookie` is inspected once and discarded.
3. A custom `HTTPRedirectHandler` records the `Set-Cookie` headers of every
   30x response *before* following it, so cookies set during redirects are
   audited too. Error responses (4xx/5xx) raised as `HTTPError` are audited
   the same way.
4. Each `Set-Cookie` header is parsed with the value field discarded. The
   auditor reports `Secure` / `HttpOnly` presence and classifies `SameSite`
   as `Strict`, `Lax`, `None`, `missing` or `invalid` (case-insensitive).
5. `SameSite=None` without `Secure` is flagged with an explicit warning, and
   every gap produces a practical recommendation.
6. Reports as coloured text (default) or JSON (`--json`).

### Privacy & safety notes

- Cookie **values are never printed, logged, saved or transmitted anywhere** —
  the value segment is discarded at parse time.
- No cookie is ever stored or sent back to any server.
- Only the single supplied URL (and its own redirect chain) is contacted.
  No crawling, no port scanning, no third-party hosts, no exploitation.
- TLS certificate validation is always on and cannot be disabled.
- Cookies set by client-side JavaScript (`document.cookie`) are not visible
  to any header-based audit and are out of scope.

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
│   └── test_cookie_auditor.py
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
