"""End-to-end smoke test: create a scan via the CLI's underlying logic against a
temporary SQLite DB and confirm it lands in SCOPE_VALIDATED, and separately verify
`scan classify` degrades gracefully to fallback when Ollama is unreachable."""

import asyncio
import textwrap
from pathlib import Path

import pytest
from typer.testing import CliRunner

from app.cli.main import app
from app.core.lifecycle import ScanState
from app.storage.db import get_engine, init_db, make_session_factory, session_scope
from app.storage.repository import AttackSurfaceRepository, ScanRepository, TargetRepository

runner = CliRunner()


@pytest.fixture()
def tmp_config(tmp_path: Path) -> Path:
    db_path = tmp_path / "sentinel_test.db"
    config_path = tmp_path / "test_config.yaml"
    config_path.write_text(
        textwrap.dedent(
            f"""
            target:
              name: "smoke-test-target"
              scope:
                allow:
                  - "app.smoke-test.local"
                deny: []
            scan:
              mode: passive
            storage_path: "{db_path}"
            log_level: "WARNING"
            """
        )
    )
    return config_path


def test_init_db_creates_sqlite_file(tmp_config: Path, tmp_path: Path):
    result = runner.invoke(app, ["init-db", "--config", str(tmp_config)])
    assert result.exit_code == 0, result.output
    db_files = list(tmp_path.glob("*.db"))
    assert len(db_files) == 1


def test_scan_create_and_status_roundtrip(tmp_config: Path):
    create_result = runner.invoke(app, ["scan", "create", "--config", str(tmp_config)])
    assert create_result.exit_code == 0, create_result.output
    scan_id = create_result.output.strip().split()[-1]

    status_result = runner.invoke(
        app, ["scan", "status", scan_id, "--config", str(tmp_config)]
    )
    assert status_result.exit_code == 0, status_result.output
    assert "status=scope_validated" in status_result.output


@pytest.fixture()
def tmp_config_unreachable_llm(tmp_path: Path) -> Path:
    """Config pointing at a port nothing is listening on, so OllamaProvider's
    availability check fails fast and deterministically — this exercises the
    graceful-fallback path without needing a real Ollama instance."""
    db_path = tmp_path / "sentinel_test.db"
    config_path = tmp_path / "test_config_llm.yaml"
    config_path.write_text(
        textwrap.dedent(
            f"""
            target:
              name: "classify-test-target"
              scope:
                allow:
                  - "app.classify-test.local"
                deny: []
            scan:
              mode: passive
            storage_path: "{db_path}"
            log_level: "WARNING"
            llm:
              provider: ollama
              model: "unused-in-test"
              base_url: "http://127.0.0.1:1"
              temperature: 0
              classify_enabled: true
            """
        )
    )
    return config_path


def test_scan_classify_never_constructs_provider_when_disabled_by_default(tmp_path: Path):
    """Regression test for the actual fix this was all building toward:
    classify_enabled defaults to False, so by default `scan classify` must
    never even attempt to construct an OllamaProvider or touch the network —
    every item goes straight to fallback, and the stage completes fast
    regardless of whether Ollama is running, reachable, or slow. Confirmed
    via a monkeypatch that raises if OllamaProvider.__init__ is called at
    all, not just by checking the classification source."""
    db_path = tmp_path / "sentinel_test.db"
    config_path = tmp_path / "test_config_classify_disabled.yaml"
    config_path.write_text(
        textwrap.dedent(
            f"""
            target:
              name: "classify-disabled-target"
              scope:
                allow: ["app.classify-disabled.local"]
                deny: []
            scan:
              mode: passive
            storage_path: "{db_path}"
            log_level: "WARNING"
            """
            # Deliberately no llm: section at all — classify_enabled must
            # default to False with nothing configured, the real-world case.
        )
    )

    from app.config.settings import SentinelConfig

    cfg = SentinelConfig.from_yaml(str(config_path))
    assert cfg.llm.classify_enabled is False  # sanity check on the fixture itself

    import app.cli.main as main_module

    def _should_not_be_constructed(self, *args, **kwargs):
        raise AssertionError(
            "OllamaProvider must not be constructed when classify_enabled is False"
        )

    import pytest as _pytest
    monkeypatch = _pytest.MonkeyPatch()
    monkeypatch.setattr(main_module.OllamaProvider, "__init__", _should_not_be_constructed)

    async def _seed() -> str:
        db_engine = get_engine(cfg.storage_path)
        await init_db(db_engine)
        session_factory = make_session_factory(db_engine)
        async with session_scope(session_factory) as session:
            targets = TargetRepository(session)
            scans = ScanRepository(session)
            attack_surface = AttackSurfaceRepository(session)
            target = await targets.create(
                cfg.target.name, {"allow": cfg.target.scope.allow, "deny": cfg.target.scope.deny}
            )
            scan = await scans.create(target.id, "passive", {})
            host = await attack_surface.get_or_create_host(
                target.id, "app.classify-disabled.local", scan.id
            )
            await attack_surface.get_or_create_endpoint(
                host.id, "/api/users/1", "GET", scan.id, source="crawl"
            )
            await scans.update_status(scan.id, ScanState.DISCOVERY.value)
            scan_id = scan.id
        await db_engine.dispose()
        return scan_id

    scan_id = asyncio.run(_seed())

    try:
        result = runner.invoke(app, ["scan", "classify", scan_id, "--config", str(config_path)])
    finally:
        monkeypatch.undo()

    assert result.exit_code == 0, result.output
    assert "AI classification disabled" in result.output
    assert "1 fallback" in result.output
    assert "0 via AI" in result.output


def test_scan_classify_falls_back_and_advances_lifecycle(tmp_config_unreachable_llm: Path):
    cfg_path = tmp_config_unreachable_llm
    from app.config.settings import SentinelConfig

    cfg = SentinelConfig.from_yaml(str(cfg_path))

    async def _seed() -> str:
        db_engine = get_engine(cfg.storage_path)
        await init_db(db_engine)
        session_factory = make_session_factory(db_engine)

        async with session_scope(session_factory) as session:
            targets = TargetRepository(session)
            scans = ScanRepository(session)
            attack_surface = AttackSurfaceRepository(session)

            target = await targets.create(
                cfg.target.name, {"allow": cfg.target.scope.allow, "deny": cfg.target.scope.deny}
            )
            scan = await scans.create(target.id, "passive", {})
            host = await attack_surface.get_or_create_host(
                target.id, "app.classify-test.local", scan.id
            )
            endpoint = await attack_surface.get_or_create_endpoint(
                host.id, "/api/users/1", "GET", scan.id, source="crawl"
            )
            await attack_surface.add_parameter(endpoint.id, "id", "query", "1")
            await scans.update_status(scan.id, ScanState.DISCOVERY.value)
            scan_id = scan.id

        await db_engine.dispose()
        return scan_id

    scan_id = asyncio.run(_seed())

    result = runner.invoke(app, ["scan", "classify", scan_id, "--config", str(cfg_path)])
    assert result.exit_code == 0, result.output
    assert "fallback" in result.output

    status_result = runner.invoke(app, ["scan", "status", scan_id, "--config", str(cfg_path)])
    assert "status=intelligence" in status_result.output


def test_scan_classify_passes_configured_timeout_to_ollama_provider(
    tmp_config_unreachable_llm: Path, monkeypatch
):
    """Regression test for a real bug: `scan classify` built OllamaProvider
    without ever passing `timeout=`, so it silently used the class's hardcoded
    default no matter what an operator configured. Confirms cfg.llm.timeout
    actually reaches the constructor now."""
    cfg_path = tmp_config_unreachable_llm
    from app.config.settings import SentinelConfig

    cfg = SentinelConfig.from_yaml(str(cfg_path))
    assert cfg.llm.timeout == 60.0  # this fixture's config doesn't override it

    captured = {}
    import app.cli.main as main_module
    real_init = main_module.OllamaProvider.__init__

    def spy_init(self, *args, **kwargs):
        captured.update(kwargs)
        return real_init(self, *args, **kwargs)

    monkeypatch.setattr(main_module.OllamaProvider, "__init__", spy_init)

    async def _seed() -> str:
        db_engine = get_engine(cfg.storage_path)
        await init_db(db_engine)
        session_factory = make_session_factory(db_engine)
        async with session_scope(session_factory) as session:
            targets = TargetRepository(session)
            scans = ScanRepository(session)
            attack_surface = AttackSurfaceRepository(session)
            target = await targets.create(
                cfg.target.name, {"allow": cfg.target.scope.allow, "deny": cfg.target.scope.deny}
            )
            scan = await scans.create(target.id, "passive", {})
            host = await attack_surface.get_or_create_host(
                target.id, "app.classify-test.local", scan.id
            )
            await attack_surface.get_or_create_endpoint(
                host.id, "/api/users/1", "GET", scan.id, source="crawl"
            )
            await scans.update_status(scan.id, ScanState.DISCOVERY.value)
            scan_id = scan.id
        await db_engine.dispose()
        return scan_id

    scan_id = asyncio.run(_seed())

    result = runner.invoke(app, ["scan", "classify", scan_id, "--config", str(cfg_path)])
    assert result.exit_code == 0, result.output
    assert captured.get("timeout") == 60.0


def test_scan_test_coverage_notes_race_condition_ran_as_noop_in_active_mode(tmp_path: Path):
    """Regression test for a real bug: the race_condition guidance note only
    fired when the scanner was mode-skipped, but in practice (active mode, no
    target.race_condition_endpoints configured) it shows as "ran" — it
    executes as a no-op whenever its config is unset, same as
    role_swap_authorization. The original note essentially never printed in
    this, the most common real scenario, caught by re-running this exact
    case live against a real target after the fact."""
    db_path = tmp_path / "sentinel_test.db"
    config_path = tmp_path / "test_config_active.yaml"
    config_path.write_text(
        textwrap.dedent(
            f"""
            target:
              name: "scan-test-active-target"
              scope:
                allow:
                  - "127.0.0.1"
                deny: []
              seed_urls:
                - "http://127.0.0.1:1/"
            scan:
              mode: active
            storage_path: "{db_path}"
            log_level: "WARNING"
            """
        )
    )

    from app.config.settings import SentinelConfig

    cfg = SentinelConfig.from_yaml(str(config_path))

    async def _seed() -> str:
        db_engine = get_engine(cfg.storage_path)
        await init_db(db_engine)
        session_factory = make_session_factory(db_engine)

        async with session_scope(session_factory) as session:
            targets = TargetRepository(session)
            scans = ScanRepository(session)
            attack_surface = AttackSurfaceRepository(session)

            target = await targets.create(
                cfg.target.name, {"allow": cfg.target.scope.allow, "deny": cfg.target.scope.deny}
            )
            scan = await scans.create(target.id, "active", {})
            host = await attack_surface.get_or_create_host(target.id, "127.0.0.1", scan.id)
            await attack_surface.get_or_create_endpoint(
                host.id, "/search", "GET", scan.id, source="crawl"
            )
            await scans.update_status(scan.id, ScanState.INTELLIGENCE.value)
            scan_id = scan.id

        await db_engine.dispose()
        return scan_id

    scan_id = asyncio.run(_seed())

    result = runner.invoke(app, ["scan", "test", scan_id, "--config", str(config_path)])
    assert result.exit_code == 0, result.output
    assert "race_condition" in result.output
    # It must show "ran" (it executed as a no-op), not "never attempted" —
    # and the guidance note must still fire explaining why 0 findings doesn't
    # mean no race condition exists.
    assert "  race_condition                   ran" in result.output
    assert "race_condition ran, but only produces findings" in result.output


def test_scan_test_runs_scanners_and_advances_to_testing(tmp_path: Path):
    """End-to-end: seed a scan directly at INTELLIGENCE with one host/endpoint/
    parameter, point 'scan test' at a mocked target via a config whose seed_urls
    scheme matches, and confirm it produces findings and reaches TESTING.

    Since `scan test` uses a real SentinelHTTPClient (not mockable via config), this
    test targets 127.0.0.1 on a port nothing listens on — every request will fail
    with a connection error, which every scanner already handles gracefully (catches
    httpx.HTTPError and returns no findings). This proves the full orchestration
    pipeline (mode gating, persistence, lifecycle transition) works even when the
    network layer is fully unavailable — the same fail-safe pattern already proven
    for the classify command's LLM fallback path."""
    db_path = tmp_path / "sentinel_test.db"
    config_path = tmp_path / "test_config_scan_test.yaml"
    config_path.write_text(
        textwrap.dedent(
            f"""
            target:
              name: "scan-test-target"
              scope:
                allow:
                  - "127.0.0.1"
                deny: []
              seed_urls:
                - "http://127.0.0.1:1/"
            scan:
              mode: safe
            storage_path: "{db_path}"
            log_level: "WARNING"
            """
        )
    )

    from app.config.settings import SentinelConfig

    cfg = SentinelConfig.from_yaml(str(config_path))

    async def _seed() -> str:
        db_engine = get_engine(cfg.storage_path)
        await init_db(db_engine)
        session_factory = make_session_factory(db_engine)

        async with session_scope(session_factory) as session:
            targets = TargetRepository(session)
            scans = ScanRepository(session)
            attack_surface = AttackSurfaceRepository(session)

            target = await targets.create(
                cfg.target.name, {"allow": cfg.target.scope.allow, "deny": cfg.target.scope.deny}
            )
            scan = await scans.create(target.id, "safe", {})
            host = await attack_surface.get_or_create_host(target.id, "127.0.0.1", scan.id)
            endpoint = await attack_surface.get_or_create_endpoint(
                host.id, "/search", "GET", scan.id, source="crawl"
            )
            await attack_surface.add_parameter(endpoint.id, "q", "query", "")
            await attack_surface.add_form(
                endpoint.id, "POST", "http://127.0.0.1:1/search", [{"name": "q"}]
            )
            await scans.update_status(scan.id, ScanState.INTELLIGENCE.value)
            scan_id = scan.id

        await db_engine.dispose()
        return scan_id

    scan_id = asyncio.run(_seed())

    result = runner.invoke(app, ["scan", "test", scan_id, "--config", str(config_path)])
    assert result.exit_code == 0, result.output
    assert "Testing complete" in result.output

    status_result = runner.invoke(app, ["scan", "status", scan_id, "--config", str(config_path)])
    assert "status=testing" in status_result.output

    # Coverage summary regression: must list every registered scanner by name
    # with an explicit status, not just the old aggregate counts — this is
    # what lets an operator actually answer "did scanner X run against this
    # scan?" (see OrchestrationResult's docstring for why that question can't
    # be answered from finding counts alone).
    assert "Scanner coverage for this scan:" in result.output
    assert "reflected_xss" in result.output  # a safe-mode scanner — should show "ran"
    # active-only scanners must show as explicitly mode-skipped in safe mode,
    # not just silently absent from the output
    assert "ssti" in result.output
    assert "skipped (mode too low)" in result.output
    # race_condition is mode-gated (active-only); in this safe-mode run it's
    # skipped by mode before opt-in config even matters — the dedicated note
    # must explain the mode gate specifically in this case
    assert "race_condition was skipped (requires active mode)" in result.output


def test_scan_verify_processes_findings_and_advances_to_correlating(tmp_path: Path):
    """End-to-end: seed a scan directly at TESTING with one pre-existing Finding
    (as if `scan test` had already produced it), point 'scan verify' at the same
    unreachable target used by the scan-test smoke test above, and confirm it
    completes and reaches CORRELATING.

    The baseline fetch will fail (connection refused), so this specific finding
    ends up "needs_manual_review" rather than verified/false_positive — that's the
    correct, expected behavior for an unreachable baseline (see
    test_verification_engine.py's test_baseline_fetch_failure_falls_back_to_manual_review),
    and proves the full verify-then-correlate-then-advance pipeline works even when
    the network layer is fully unavailable, same fail-safe pattern as scan_test."""
    db_path = tmp_path / "sentinel_test.db"
    config_path = tmp_path / "test_config_scan_verify.yaml"
    config_path.write_text(
        textwrap.dedent(
            f"""
            target:
              name: "scan-verify-target"
              scope:
                allow:
                  - "127.0.0.1"
                deny: []
              seed_urls:
                - "http://127.0.0.1:1/"
            scan:
              mode: safe
            storage_path: "{db_path}"
            log_level: "WARNING"
            """
        )
    )

    from app.config.settings import SentinelConfig
    from app.storage.repository import FindingsRepository
    from app.tools.models import NormalizedFinding

    cfg = SentinelConfig.from_yaml(str(config_path))

    async def _seed() -> str:
        db_engine = get_engine(cfg.storage_path)
        await init_db(db_engine)
        session_factory = make_session_factory(db_engine)

        async with session_scope(session_factory) as session:
            targets = TargetRepository(session)
            scans = ScanRepository(session)
            attack_surface = AttackSurfaceRepository(session)
            findings_repo = FindingsRepository(session)

            target = await targets.create(
                cfg.target.name, {"allow": cfg.target.scope.allow, "deny": cfg.target.scope.deny}
            )
            scan = await scans.create(target.id, "safe", {})
            host = await attack_surface.get_or_create_host(target.id, "127.0.0.1", scan.id)
            endpoint = await attack_surface.get_or_create_endpoint(
                host.id, "/search", "GET", scan.id, source="crawl"
            )
            test_record = await findings_repo.create_test(
                scan_id=scan.id,
                endpoint_id=endpoint.id,
                vulnerability_class="xss",
                scanner_name="reflected_xss",
            )
            normalized = NormalizedFinding(
                tool_name="reflected_xss",
                tool_version=None,
                title="Unescaped reflection via parameter 'q'",
                severity="medium",
                matched_endpoint="http://127.0.0.1:1/search?q=%3Csentinel9f2a%3E",
                raw_output="injected marker reflected unescaped in response body",
                metadata={"parameter": "q", "vulnerability_class": "xss", "confidence": "low"},
            )
            await findings_repo.create_finding_from_normalized(scan.id, test_record.id, normalized)

            await scans.update_status(scan.id, ScanState.TESTING.value)
            scan_id = scan.id

        await db_engine.dispose()
        return scan_id

    scan_id = asyncio.run(_seed())

    result = runner.invoke(app, ["scan", "verify", scan_id, "--config", str(config_path)])
    assert result.exit_code == 0, result.output
    assert "Verification complete" in result.output
    assert "1 need manual review" in result.output

    status_result = runner.invoke(app, ["scan", "status", scan_id, "--config", str(config_path)])
    assert "status=correlating" in status_result.output


def test_scan_report_writes_files_and_reaches_complete(tmp_path: Path):
    """End-to-end: seed a scan directly at CORRELATING with one verified finding,
    run `scan report`, and confirm real JSON/Markdown/HTML files land on disk with
    the expected content, and the scan reaches the final COMPLETE state."""
    db_path = tmp_path / "sentinel_test.db"
    config_path = tmp_path / "test_config_scan_report.yaml"
    config_path.write_text(
        textwrap.dedent(
            f"""
            target:
              name: "scan-report-target"
              scope:
                allow:
                  - "127.0.0.1"
                deny: []
              seed_urls:
                - "http://127.0.0.1:1/"
            scan:
              mode: safe
            storage_path: "{db_path}"
            log_level: "WARNING"
            """
        )
    )

    from app.config.settings import SentinelConfig
    from app.storage.repository import FindingsRepository
    from app.tools.models import NormalizedFinding

    cfg = SentinelConfig.from_yaml(str(config_path))
    output_dir = tmp_path / "reports"

    async def _seed() -> str:
        db_engine = get_engine(cfg.storage_path)
        await init_db(db_engine)
        session_factory = make_session_factory(db_engine)

        async with session_scope(session_factory) as session:
            targets = TargetRepository(session)
            scans = ScanRepository(session)
            attack_surface = AttackSurfaceRepository(session)
            findings_repo = FindingsRepository(session)

            target = await targets.create(
                cfg.target.name, {"allow": cfg.target.scope.allow, "deny": cfg.target.scope.deny}
            )
            scan = await scans.create(target.id, "safe", {})
            host = await attack_surface.get_or_create_host(target.id, "127.0.0.1", scan.id)
            endpoint = await attack_surface.get_or_create_endpoint(
                host.id, "/search", "GET", scan.id, source="crawl"
            )
            test_record = await findings_repo.create_test(
                scan_id=scan.id,
                endpoint_id=endpoint.id,
                vulnerability_class="xss",
                scanner_name="reflected_xss",
            )
            normalized = NormalizedFinding(
                tool_name="reflected_xss",
                tool_version=None,
                title="Unescaped reflection via parameter 'q'",
                severity="medium",
                matched_endpoint="http://127.0.0.1:1/search?q=x",
                raw_output="injected marker reflected unescaped in response body",
                metadata={"parameter": "q", "vulnerability_class": "xss", "confidence": "high"},
            )
            f = await findings_repo.create_finding_from_normalized(scan.id, test_record.id, normalized)
            await findings_repo.update_verification(f.id, "verified", "high")

            await scans.update_status(scan.id, ScanState.CORRELATING.value)
            scan_id = scan.id

        await db_engine.dispose()
        return scan_id

    scan_id = asyncio.run(_seed())

    result = runner.invoke(
        app,
        ["scan", "report", scan_id, "--config", str(config_path), "--output-dir", str(output_dir)],
    )
    assert result.exit_code == 0, result.output
    assert "Report generated: 1 findings" in result.output
    assert "Scan COMPLETE" in result.output

    json_path = output_dir / scan_id / "report.json"
    md_path = output_dir / scan_id / "report.md"
    html_path = output_dir / scan_id / "report.html"
    assert json_path.exists()
    assert md_path.exists()
    assert html_path.exists()

    assert "Unescaped reflection" in md_path.read_text()
    assert "Likely" in md_path.read_text()  # high confidence + verified -> Likely
    assert "<!DOCTYPE html>" in html_path.read_text()

    # No real Ollama is reachable in this test environment — ai_analysis
    # must degrade gracefully (no error, no section in the file, explicit
    # "skipped" note in the terminal output), same discipline as classify's
    # fallback path.
    assert "AI analysis: skipped" in result.output
    assert "## AI Analysis" not in md_path.read_text()

    import json as json_module

    data = json_module.loads(json_path.read_text())
    assert data["findings"][0]["disposition"] == "Likely"
    assert data["findings"][0]["cwe_id"] == "CWE-79"

    status_result = runner.invoke(app, ["scan", "status", scan_id, "--config", str(config_path)])
    assert "status=complete" in status_result.output


def test_scan_report_no_ai_analysis_flag_skips_entirely(tmp_path: Path):
    """--no-ai-analysis must skip the attempt outright, not just happen to
    fail — verified by monkeypatching check_availability to assert it's
    never even called."""
    db_path = tmp_path / "sentinel_test.db"
    config_path = tmp_path / "test_config_no_ai.yaml"
    config_path.write_text(
        textwrap.dedent(
            f"""
            target:
              name: "no-ai-target"
              scope:
                allow: ["127.0.0.1"]
                deny: []
              seed_urls: ["http://127.0.0.1:1/"]
            scan:
              mode: safe
            storage_path: "{db_path}"
            log_level: "WARNING"
            """
        )
    )

    from app.config.settings import SentinelConfig
    from app.storage.repository import FindingsRepository
    from app.tools.models import NormalizedFinding

    cfg = SentinelConfig.from_yaml(str(config_path))
    output_dir = tmp_path / "reports"

    async def _seed() -> str:
        db_engine = get_engine(cfg.storage_path)
        await init_db(db_engine)
        session_factory = make_session_factory(db_engine)
        async with session_scope(session_factory) as session:
            targets = TargetRepository(session)
            scans = ScanRepository(session)
            attack_surface = AttackSurfaceRepository(session)
            findings_repo = FindingsRepository(session)
            target = await targets.create(
                cfg.target.name, {"allow": cfg.target.scope.allow, "deny": cfg.target.scope.deny}
            )
            scan = await scans.create(target.id, "safe", {})
            host = await attack_surface.get_or_create_host(target.id, "127.0.0.1", scan.id)
            endpoint = await attack_surface.get_or_create_endpoint(
                host.id, "/search", "GET", scan.id, source="crawl"
            )
            test_record = await findings_repo.create_test(
                scan_id=scan.id, endpoint_id=endpoint.id,
                vulnerability_class="xss", scanner_name="reflected_xss",
            )
            normalized = NormalizedFinding(
                tool_name="reflected_xss", tool_version=None, title="XSS finding",
                severity="medium", matched_endpoint="http://127.0.0.1:1/search?q=x",
                raw_output="reflected", metadata={"vulnerability_class": "xss", "confidence": "high"},
            )
            f = await findings_repo.create_finding_from_normalized(scan.id, test_record.id, normalized)
            await findings_repo.update_verification(f.id, "verified", "high")
            await scans.update_status(scan.id, ScanState.CORRELATING.value)
            scan_id = scan.id
        await db_engine.dispose()
        return scan_id

    scan_id = asyncio.run(_seed())

    import app.cli.main as main_module

    async def _should_not_be_called(self):
        raise AssertionError("check_availability must not be called with --no-ai-analysis")

    import pytest as _pytest
    monkeypatch = _pytest.MonkeyPatch()
    monkeypatch.setattr(main_module.OllamaProvider, "check_availability", _should_not_be_called)
    try:
        result = runner.invoke(
            app,
            ["scan", "report", scan_id, "--config", str(config_path),
             "--output-dir", str(output_dir), "--no-ai-analysis"],
        )
    finally:
        monkeypatch.undo()

    assert result.exit_code == 0, result.output
    assert "AI analysis: skipped" in result.output


def test_scan_report_includes_ai_analysis_when_llm_available(tmp_path: Path, monkeypatch):
    """Mocked-success path: confirms a successful AI analysis actually makes
    it into the rendered report files, end to end through the real CLI
    command — not just unit-tested at the reasoning-engine level."""
    db_path = tmp_path / "sentinel_test.db"
    config_path = tmp_path / "test_config_ai_success.yaml"
    config_path.write_text(
        textwrap.dedent(
            f"""
            target:
              name: "ai-success-target"
              scope:
                allow: ["127.0.0.1"]
                deny: []
              seed_urls: ["http://127.0.0.1:1/"]
            scan:
              mode: safe
            storage_path: "{db_path}"
            log_level: "WARNING"
            """
        )
    )

    from app.config.settings import SentinelConfig
    from app.storage.repository import FindingsRepository
    from app.tools.models import NormalizedFinding

    cfg = SentinelConfig.from_yaml(str(config_path))
    output_dir = tmp_path / "reports"

    async def _seed() -> str:
        db_engine = get_engine(cfg.storage_path)
        await init_db(db_engine)
        session_factory = make_session_factory(db_engine)
        async with session_scope(session_factory) as session:
            targets = TargetRepository(session)
            scans = ScanRepository(session)
            attack_surface = AttackSurfaceRepository(session)
            findings_repo = FindingsRepository(session)
            target = await targets.create(
                cfg.target.name, {"allow": cfg.target.scope.allow, "deny": cfg.target.scope.deny}
            )
            scan = await scans.create(target.id, "safe", {})
            host = await attack_surface.get_or_create_host(target.id, "127.0.0.1", scan.id)
            endpoint = await attack_surface.get_or_create_endpoint(
                host.id, "/search", "GET", scan.id, source="crawl"
            )
            test_record = await findings_repo.create_test(
                scan_id=scan.id, endpoint_id=endpoint.id,
                vulnerability_class="xss", scanner_name="reflected_xss",
            )
            normalized = NormalizedFinding(
                tool_name="reflected_xss", tool_version=None, title="XSS finding",
                severity="medium", matched_endpoint="http://127.0.0.1:1/search?q=x",
                raw_output="reflected", metadata={"vulnerability_class": "xss", "confidence": "high"},
            )
            f = await findings_repo.create_finding_from_normalized(scan.id, test_record.id, normalized)
            await findings_repo.update_verification(f.id, "verified", "high")
            await scans.update_status(scan.id, ScanState.CORRELATING.value)
            scan_id = scan.id
        await db_engine.dispose()
        return scan_id

    scan_id = asyncio.run(_seed())

    import app.cli.main as main_module
    from app.llm.schemas import RiskVerdict, ScanAnalysis

    async def _fake_check_availability(self):
        return True

    async def _fake_complete_structured(self, prompt, schema):
        return ScanAnalysis(
            overall_verdict=RiskVerdict.HIGH,
            executive_summary="Test executive summary.",
            prioritized_next_steps=["Fix the XSS finding"],
            key_themes=["Input validation"],
        )

    monkeypatch.setattr(main_module.OllamaProvider, "check_availability", _fake_check_availability)
    monkeypatch.setattr(main_module.OllamaProvider, "complete_structured", _fake_complete_structured)

    result = runner.invoke(
        app, ["scan", "report", scan_id, "--config", str(config_path), "--output-dir", str(output_dir)]
    )
    assert result.exit_code == 0, result.output
    assert "AI analysis: high verdict" in result.output

    md_text = (output_dir / scan_id / "report.md").read_text()
    assert "## AI Analysis" in md_text
    assert "Test executive summary." in md_text
    assert "Fix the XSS finding" in md_text
