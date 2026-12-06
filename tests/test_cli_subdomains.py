import textwrap
from pathlib import Path

import pytest
from typer.testing import CliRunner

import app.cli.main as cli
from app.cli.main import app
from app.discovery.subdomains import SubdomainResult

runner = CliRunner()


def _row(output: str, host: str) -> str:
    """The table row for `host` (not the 'root: N candidate(s)' summary line)."""
    return next(
        row for row in output.splitlines()
        if row.strip().startswith(host + " ") and ":" not in row.split()[0]
    )


@pytest.fixture()
def cfg(tmp_path: Path) -> Path:
    path = tmp_path / "c.yaml"
    path.write_text(
        textwrap.dedent(
            f"""
            target:
              name: "sub-test"
              scope:
                allow:
                  - "www.smoke-test.local"
                deny: []
            scan:
              mode: passive
            storage_path: "{tmp_path / 'sub.db'}"
            log_level: "WARNING"
            """
        )
    )
    return path


@pytest.fixture()
def scan_id(cfg: Path) -> str:
    result = runner.invoke(app, ["scan", "create", "--config", str(cfg)])
    assert result.exit_code == 0, result.output
    return result.output.strip().split()[-1]


@pytest.fixture()
def fake_enumeration(monkeypatch):
    async def fake(domain, **kwargs):
        return [
            SubdomainResult("www.smoke-test.local", {"crt.sh"}, ["203.0.113.1"]),
            SubdomainResult("dev.smoke-test.local", {"crt.sh", "dns_wordlist"}, []),
        ]

    monkeypatch.setattr(cli, "enumerate_subdomains", fake)


def test_subdomains_stores_candidates_and_marks_scope(cfg, scan_id, fake_enumeration):
    result = runner.invoke(app, ["scan", "subdomains", scan_id, "--config", str(cfg)])
    assert result.exit_code == 0, result.output
    assert "crt.sh (third party)" in result.output
    www = _row(result.output, "www.smoke-test.local")
    dev = _row(result.output, "dev.smoke-test.local")
    assert "in scope" in www and "NOT in scope" not in www
    assert "NOT in scope" in dev and "no DNS answer" in dev
    assert "None of these are scanned" in result.output


def test_subdomains_rejects_unrelated_domain(cfg, scan_id):
    result = runner.invoke(
        app, ["scan", "subdomains", scan_id, "--config", str(cfg), "--domain", "other.com"]
    )
    assert result.exit_code == 1
    assert "unrelated" in result.output


def test_subdomains_requires_a_source(cfg, scan_id):
    result = runner.invoke(
        app, ["scan", "subdomains", scan_id, "--config", str(cfg), "--no-passive"]
    )
    assert result.exit_code == 1


def test_review_approve_prints_scope_snippet_and_does_not_edit_config(cfg, scan_id, fake_enumeration):
    runner.invoke(app, ["scan", "subdomains", scan_id, "--config", str(cfg)])
    before = cfg.read_text()
    result = runner.invoke(
        app, ["scan", "subdomains-review", scan_id, "dev.smoke-test.local", "--config", str(cfg)]
    )
    assert result.exit_code == 0, result.output
    assert 'Marked 1 host(s) approved' in result.output
    assert '- "dev.smoke-test.local"' in result.output
    assert cfg.read_text() == before  # scope is never edited for the operator

    listing = runner.invoke(app, ["scan", "subdomains", scan_id, "--config", str(cfg)])
    dev = _row(listing.output, "dev.smoke-test.local")
    assert "approved" in dev  # decision survives re-discovery


def test_review_reject_and_unknown_host(cfg, scan_id, fake_enumeration):
    runner.invoke(app, ["scan", "subdomains", scan_id, "--config", str(cfg)])
    result = runner.invoke(
        app,
        ["scan", "subdomains-review", scan_id, "dev.smoke-test.local", "ghost.smoke-test.local",
         "--reject", "--config", str(cfg)],
    )
    assert result.exit_code == 0
    assert "Marked 1 host(s) rejected" in result.output
    assert "not a stored candidate" in result.output
    assert "add to target.scope.allow" not in result.output
