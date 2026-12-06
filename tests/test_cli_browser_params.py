"""Regression: query parameters of requests observed by browser discovery must be stored
as parameters (they used to be dropped, leaving e.g. /rest/products/search?q=... with no
testable parameter)."""

import importlib.util
import sqlite3
import textwrap
import threading
from pathlib import Path

import pytest
from typer.testing import CliRunner

import app.cli.main as cli
from app.cli.main import app
from app.crawler.browser import BrowserDiscovery

runner = CliRunner()
ROOT = Path(__file__).parent.parent


@pytest.fixture()
def server():
    spec = importlib.util.spec_from_file_location("vulnapp", ROOT / "benchmarks/fixtures/vulnapp.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    httpd = module.make_server(0)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield httpd.server_address[1]
    httpd.shutdown()
    httpd.server_close()


def test_browser_observed_query_params_become_parameters(tmp_path, server, monkeypatch):
    port = server
    base = f"http://127.0.0.1:{port}"
    db = tmp_path / "t.db"
    cfg = tmp_path / "c.yaml"
    cfg.write_text(
        textwrap.dedent(
            f"""
            target:
              name: "browser-params"
              scope:
                allow: ["127.0.0.1"]
                deny: []
              seed_urls: ["{base}/"]
            scan:
              mode: safe
            storage_path: "{db}"
            log_level: "WARNING"
            """
        )
    )

    class FakeBrowser:
        @staticmethod
        def is_available() -> bool:
            return True

        async def discover(self, url, scope):
            observed = [
                f"{base}/rest/products/search?q=apple",
                f"{base}/main.js?v=abc123",
            ]
            return BrowserDiscovery(url=url, requests_observed=observed, requests_in_scope=observed)

    monkeypatch.setattr(cli, "BrowserEngine", FakeBrowser)

    created = runner.invoke(app, ["scan", "create", "--config", str(cfg)])
    scan_id = created.output.strip().split()[-1]
    assert runner.invoke(app, ["scan", "crawl", scan_id, "--config", str(cfg)]).exit_code == 0
    result = runner.invoke(app, ["scan", "discover-js", scan_id, "--config", str(cfg)])
    assert result.exit_code == 0, result.output

    rows = sqlite3.connect(db).execute(
        "select e.path, p.name from parameters p join endpoints e on e.id = p.endpoint_id"
    ).fetchall()
    assert ("/rest/products/search", "q") in rows
    assert not any(path == "/main.js" for path, _ in rows)  # cache-buster is not attack surface
