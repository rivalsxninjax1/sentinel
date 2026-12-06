"""Regression: a page that never goes network-idle (long-poll / websocket, as on
Juice Shop) must still yield the requests it made. Needs real Chromium; skipped when
Playwright's browser binaries are absent (e.g. CI)."""

import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from app.crawler.browser import BrowserEngine
from app.scope.engine import ScopeEngine

_PAGE = b"""<html><body><script>
fetch('/rest/search?q=apple');
fetch('/poll');
</script></body></html>"""


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        if self.path.startswith("/poll"):
            time.sleep(40)  # holds the connection open: never network-idle
            body, ctype = b"{}", "application/json"
        elif self.path.startswith("/rest/search"):
            body, ctype = b"[]", "application/json"
        else:
            body, ctype = _PAGE, "text/html"
        try:
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except OSError:
            pass

    def log_message(self, *args):
        pass


@pytest.mark.asyncio
async def test_discover_keeps_requests_when_page_never_idles():
    if not BrowserEngine.is_available():
        pytest.skip("playwright not installed")
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]
    try:
        scope = ScopeEngine(allow=[f"127.0.0.1:{port}", "127.0.0.1"])
        try:
            discovery = await BrowserEngine().discover(f"http://127.0.0.1:{port}/", scope)
        except Exception as exc:
            if "Executable doesn't exist" in str(exc):
                pytest.skip("chromium binary not installed")
            raise
        assert any("/rest/search?q=apple" in u for u in discovery.requests_in_scope)
    finally:
        server.shutdown()
