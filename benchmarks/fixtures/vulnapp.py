"""Intentionally vulnerable demo app — a benchmark fixture for SENTINEL.

Standard library only, so the benchmark runs anywhere (including CI) without Docker.
Every vulnerable route has a `/safe/...` twin that is written correctly; the twins are
the declared-clean spots used to count false positives.

NEVER expose this to a network you don't control. It is deliberately insecure.

    python benchmarks/fixtures/vulnapp.py --port 8765
"""

from __future__ import annotations

import argparse
import html
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

_SQL_ERROR = "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server"
_PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"

_INDEX = """<!doctype html><html><head><title>Vulnerable demo</title></head><body>
<h1>Demo shop</h1><ul>
<li><a href="/search?q=test">search</a> | <a href="/safe/search?q=test">safe search</a></li>
<li><a href="/item?id=1">item</a> | <a href="/safe/item?id=1">safe item</a></li>
<li><a href="/file?name=readme.txt">file</a> | <a href="/safe/file?name=readme.txt">safe file</a></li>
<li><a href="/redirect?url=/home">redirect</a> | <a href="/safe/redirect?url=/home">safe redirect</a></li>
<li><a href="/greet?name=guest">greet</a> | <a href="/safe/greet?name=guest">safe greet</a></li>
<li><a href="/account">account</a> | <a href="/safe/account">safe account</a></li>
</ul></body></html>"""

_ACCOUNT = """<!doctype html><html><body><form method="post" action="{action}">
<input type="text" name="email">{token}<input type="submit" value="Save"></form></body></html>"""


def _page(body: str) -> bytes:
    return f"<!doctype html><html><body>{body}</body></html>".encode()


class Handler(BaseHTTPRequestHandler):
    # Old banners on purpose: lets the tech-advisory feature be benchmarked too.
    server_version = "Apache/2.2.34"
    sys_version = ""

    def log_message(self, *args) -> None:  # keep test/CI output quiet
        pass

    def _send(self, status: int, body: bytes, content_type: str = "text/html", extra=None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("X-Powered-By", "PHP/7.4.33")
        # Reflects any Origin with credentials: a real CORS misconfiguration.
        origin = self.headers.get("Origin")
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _param(self, query: dict, name: str, default: str = "") -> str:
        return query.get(name, [default])[0]

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path, query = parsed.path, parse_qs(parsed.query, keep_blank_values=True)

        if path == "/":
            return self._send(200, _INDEX.encode())

        # --- reflected XSS -------------------------------------------------
        if path == "/search":
            return self._send(200, _page(f"Results for {self._param(query, 'q')}"))
        if path == "/safe/search":
            return self._send(200, _page(f"Results for {html.escape(self._param(query, 'q'))}"))

        # --- error-based SQL injection ----------------------------------------
        if path == "/item":
            item = self._param(query, "id")
            if "'" in item:
                return self._send(500, _page(_SQL_ERROR))
            return self._send(200, _page(f"Item {html.escape(item)}"))
        if path == "/safe/item":
            return self._send(200, _page(f"Item {html.escape(self._param(query, 'id'))}"))

        # --- path traversal ---------------------------------------------------
        if path == "/file":
            name = unquote(self._param(query, "name"))
            if ".." in name:
                return self._send(200, _PASSWD.encode(), "text/plain")
            return self._send(200, b"Welcome to the readme.", "text/plain")
        if path == "/safe/file":
            return self._send(200, b"Welcome to the readme.", "text/plain")

        # --- open redirect ----------------------------------------------------
        if path == "/redirect":
            return self._send(302, b"", extra={"Location": self._param(query, "url", "/")})
        if path == "/safe/redirect":
            target = self._param(query, "url", "/")
            safe = target if target.startswith("/") and not target.startswith("//") else "/"
            return self._send(302, b"", extra={"Location": safe})

        # --- server-side template injection -----------------------------------
        if path == "/greet":
            name = self._param(query, "name")
            name = re.sub(r"\{\{\s*7\*7\s*\}\}|\$\{7\*7\}|<%=\s*7\*7\s*%>|#\{7\*7\}|\*\{7\*7\}", "49", name)
            return self._send(200, _page(f"Hello {html.escape(name)}"))
        if path == "/safe/greet":
            return self._send(200, _page(f"Hello {html.escape(self._param(query, 'name'))}"))

        # --- CSRF (state-changing form without a token) -----------------------
        if path == "/account":
            return self._send(200, _ACCOUNT.format(action="/account", token="").encode())
        if path == "/safe/account":
            token = '<input type="hidden" name="csrf_token" value="a1b2c3d4e5f6a7b8c9d0e1f2">'
            return self._send(200, _ACCOUNT.format(action="/safe/account", token=token).encode())

        # --- information exposure ---------------------------------------------
        if path == "/metrics":
            body = b"# HELP http_requests_total Requests\n# TYPE http_requests_total counter\nhttp_requests_total 42\n"
            return self._send(200, body, "text/plain")
        if path == "/robots.txt":
            return self._send(200, b"User-agent: *\nDisallow: /internal-files\n", "text/plain")
        if path == "/backup":
            return self._send(200, _page("<title>Index of /backup</title><a href='db.sql'>db.sql</a>"))
        if path == "/internal-files":  # only discoverable through robots.txt
            return self._send(200, _page("<title>listing directory /internal-files</title>"))
        if path == "/uploads":  # looks like a candidate dir but is an ordinary page
            return self._send(200, _page("<h1>Upload your photos</h1>"))
        if path == "/.env":
            return self._send(200, b"DB_PASSWORD=hunter2\nSECRET_KEY=not-a-real-secret\n", "text/plain")

        return self._send(404, _page("Not found"))

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(length)
        self._send(200, _page("Saved"))


def make_server(port: int, host: str = "127.0.0.1") -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), Handler)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--host", default="127.0.0.1")
    args = parser.parse_args()
    print(f"vulnapp listening on http://{args.host}:{args.port}  (deliberately insecure)")
    make_server(args.port, args.host).serve_forever()
