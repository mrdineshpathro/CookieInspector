#!/usr/bin/env python3
"""
Local demo server for Cookie Security Auditor.

Spins up a throwaway HTTP server on 127.0.0.1 that sets a variety of
correctly- and incorrectly-configured cookies so you can try the auditor
offline before pointing it at a real website.

Usage:
    python3 examples/demo_server.py            # listens on 127.0.0.1:8734
    python3 cookie_auditor.py http://127.0.0.1:8734/mixed
    python3 cookie_auditor.py http://127.0.0.1:8734/redirects
"""

import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = "127.0.0.1"
PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8734


class DemoHandler(BaseHTTPRequestHandler):
    server_version = "CookieDemo/1.0"

    def _send(self, body, cookies, status=200):
        payload = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        for cookie in cookies:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        if self.path == "/":
            self._send(
                "Demo index. Try /good, /weak, /mixed, /none, /redirects, /prefix, /scope, /combined\n",
                [
                    "welcome=1; Path=/; Secure; HttpOnly; SameSite=Lax",
                ],
            )
        elif self.path == "/good":
            self._send(
                "All cookies here are well configured.\n",
                [
                    "sessionid=supersecretvalue1; Path=/; Secure; HttpOnly; SameSite=Strict",
                    "prefs=supersecretvalue2; Path=/; Secure; HttpOnly; SameSite=Lax",
                ],
            )
        elif self.path == "/weak":
            self._send(
                "Cookies here are deliberately weak.\n",
                [
                    "insecure_session=supersecretvalue3; Path=/",
                    "none_no_secure=supersecretvalue4; Path=/; SameSite=None",
                    "bad_samesite=supersecretvalue5; Path=/; Secure; HttpOnly; SameSite=bogus",
                    "no_samesite=supersecretvalue6; Path=/; Secure; HttpOnly",
                ],
            )
        elif self.path == "/mixed":
            self._send(
                "A mix of good and bad cookies.\n",
                [
                    "good_cookie=supersecretvalue7; Path=/; Secure; HttpOnly; SameSite=Strict",
                    "no_flags=supersecretvalue8; Path=/",
                    "none_no_secure=supersecretvalue9; Path=/; SameSite=None",
                ],
            )
        elif self.path == "/prefix":
            self._send(
                "Prefix-rule demos.\n",
                [
                    "__Host-good=supersecretvalue20; Secure; Path=/; HttpOnly; SameSite=Strict",
                    "__Host-bad=supersecretvalue21; Path=/admin; Domain=127.0.0.1",
                    "__Secure-weak=supersecretvalue22; Path=/",
                    "plain=supersecretvalue23; Secure; HttpOnly; SameSite=Lax",
                ],
            )
        elif self.path == "/scope":
            self._send(
                "Scope/lifetime/validity demos.\n",
                [
                    "domain_not_covering=supersecretvalue24; Domain=example.com; Secure; HttpOnly",
                    "domain_single_label=supersecretvalue25; Domain=com; Secure; HttpOnly",
                    "domain_parent=supersecretvalue26; Domain=127.0.0.1; Secure; HttpOnly; SameSite=Lax",
                    "maxage_long=supersecretvalue27; Max-Age=630720000; Secure; HttpOnly; SameSite=Lax",
                    "maxage_bad=supersecretvalue28; Max-Age=tomorrow; Secure; HttpOnly; SameSite=Lax",
                    "expires_bad=supersecretvalue29; Expires=not-a-date; Secure; HttpOnly; SameSite=Lax",
                    "expires_ok=supersecretvalue30; Expires=Wed, 21 Oct 2037 07:28:00 GMT; Secure; HttpOnly; SameSite=Lax",
                ],
            )
        elif self.path == "/combined":
            # Non-compliant server: two cookies squashed into one header
            # (Expires contains a comma inside the date — must not be split)
            body = b"combined-cookies demo\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Set-Cookie", "first=supersecretvalue31; Path=/; Secure, second=supersecretvalue32; Path=/; Secure")
            self.send_header("Set-Cookie", "dated=supersecretvalue33; Path=/; Expires=Wed, 21 Oct 2037 07:28:00 GMT; Secure; HttpOnly")
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/none":
            self._send("This response sets no cookies at all.\n", [])
        elif self.path == "/redirects":
            body = b"redirecting..."
            self.send_response(302)
            self.send_header("Location", "/redirect-target")
            self.send_header("Content-Length", str(len(body)))
            # Set-Cookie on the redirect (30x) response itself:
            self.send_header("Set-Cookie", "redirect_issued=supersecretvalue10; Path=/; HttpOnly; SameSite=Lax")
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/redirect-target":
            self._send(
                "Final page after one redirect.\n",
                ["landing=supersecretvalue11; Path=/; Secure; SameSite=None"],
            )
        else:
            self._send("not found\n", [], status=404)

    def log_message(self, fmt, *args):
        sys.stderr.write("demo_server: " + fmt % args + "\n")


if __name__ == "__main__":
    server = ThreadingHTTPServer((HOST, PORT), DemoHandler)
    print("Demo server listening on http://{}:{}/ (Ctrl+C to stop)".format(HOST, PORT), file=sys.stderr)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
