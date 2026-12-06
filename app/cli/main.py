"""SENTINEL CLI.

Commands implemented so far:
  sentinel init-db --config configs/example.yaml
  sentinel scan create --config configs/example.yaml
  sentinel scan crawl <scan_id> --config configs/example.yaml
  sentinel scan discover-js <scan_id> --config configs/example.yaml
  sentinel scan classify <scan_id> --config configs/example.yaml
  sentinel scan test <scan_id> --config configs/example.yaml
  sentinel scan verify <scan_id> --config configs/example.yaml
  sentinel scan report <scan_id> --config configs/example.yaml
  sentinel scan status <scan_id> --config configs/example.yaml
  sentinel tools list

Later phases attach real dashboard/research behavior beyond this scaffolding.
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import urljoin

import httpx
import typer

from app.benchmark.render import render_markdown
from app.benchmark.scoring import FindingView
from app.benchmark.scoring import score as score_benchmark
from app.benchmark.truth import TruthError, load_truth
from app.config.settings import SentinelConfig
from app.core.auth_context import AuthContextConfig, build_contexts
from app.core.http_client import SentinelHTTPClient
from app.core.lifecycle import ScanLifecycle, ScanState
from app.core.logging import configure_logging, get_logger
from app.core.rate_limiter import RateLimiter
from app.core.test_orchestrator import RaceConditionAllowlistEntry, TestOrchestrator
from app.crawler.browser import BrowserDiscovery, BrowserEngine, BrowserUnavailable
from app.crawler.crawler import Crawler
from app.dashboard.quickscan import (
    DEFAULT_QUICKSCAN_CLASSIFY_MAX_ITEMS,
    STAGE_TIMEOUTS,
    QuickScanError,
    build_temp_config,
    parse_target_input,
    run_scan_create,
)
from app.discovery.subdomains import (
    SubdomainError,
    derive_roots,
    enumerate_subdomains,
    validate_domain,
)
from app.discovery.url_normalizer import host_key, is_static_asset, split_path_and_query
from app.intelligence.advisories import advisories_to_findings
from app.intelligence.javascript import JSExtractionResult, extract_from_js
from app.intelligence.reasoning import SecurityReasoningEngine
from app.intelligence.secrets import SecretMatch, scan_js_for_secrets
from app.llm.ollama_provider import OllamaProvider
from app.oob.client import OOBClient
from app.oob.listener import OOBListener
from app.reporting.builder import ReportBuilder
from app.reporting.models import AIAnalysisSummary
from app.reporting.renderers import html_renderer, json_renderer, markdown_renderer
from app.scanners.registry import build_default_scanners
from app.scope.engine import ScopeEngine, ScopeViolation
from app.storage.db import get_engine, init_db, make_session_factory, session_scope
from app.storage.repository import (
    AttackSurfaceRepository,
    FindingsRepository,
    IntelligenceRepository,
    ScannerCoverageRepository,
    ScanRepository,
    SubdomainRepository,
    TargetRepository,
)
from app.tools.models import NormalizedFinding
from app.tools.process import default_process_runner
from app.tools.registry import build_default_registry
from app.verification.correlation import CorrelationEngine
from app.verification.engine import VerificationEngine

app = typer.Typer(help="SENTINEL — authorized web application security testing platform.")
scan_app = typer.Typer(help="Scan lifecycle commands.")
tools_app = typer.Typer(help="Tool adapter commands.")
app.add_typer(scan_app, name="scan")
app.add_typer(tools_app, name="tools")
oob_app = typer.Typer(help="Out-of-band callback listener commands.")
app.add_typer(oob_app, name="oob")
benchmark_app = typer.Typer(help="Score scans against known-vulnerable targets.")
app.add_typer(benchmark_app, name="benchmark")

logger = get_logger(__name__)


def _load_config(config_path: str) -> SentinelConfig:
    return SentinelConfig.from_yaml(config_path)


@app.command("init-db")
def init_db_command(config: str = typer.Option(..., "--config", "-c")) -> None:
    """Create the SQLite database and tables."""
    cfg = _load_config(config)
    configure_logging(cfg.log_level)

    async def _run() -> None:
        engine = get_engine(cfg.storage_path)
        await init_db(engine)
        await engine.dispose()

    asyncio.run(_run())
    typer.echo(f"Initialized database at {cfg.storage_path}")


@scan_app.command("create")
def scan_create(config: str = typer.Option(..., "--config", "-c")) -> None:
    """Create a scan: persists the target (if new), validates scope, and advances the
    scan to SCOPE_VALIDATED. Does not perform recon yet — that's Phase 2."""
    cfg = _load_config(config)
    configure_logging(cfg.log_level)

    scope = ScopeEngine(allow=cfg.target.scope.allow, deny=cfg.target.scope.deny)

    async def _run() -> str:
        engine = get_engine(cfg.storage_path)
        await init_db(engine)
        session_factory = make_session_factory(engine)

        async with session_scope(session_factory) as session:
            targets = TargetRepository(session)
            scans = ScanRepository(session)

            target = await targets.get_by_name(cfg.target.name)
            if target is None:
                target = await targets.create(
                    name=cfg.target.name,
                    scope_definition={"allow": cfg.target.scope.allow, "deny": cfg.target.scope.deny},
                )

            scan_record = await scans.create(
                target_id=target.id,
                mode=cfg.scan.mode.value,
                config_snapshot=cfg.model_dump(mode="json"),
            )

            lifecycle = ScanLifecycle(ScanState.CREATED)
            try:
                # Scope "validation" at scan-creation time means: the configured
                # scope itself is well-formed and non-empty (enforced by
                # SentinelConfig at load time already). Per-request enforcement
                # happens later, at every actual HTTP call, via ScopeEngine.enforce().
                if not scope.allow_rules:
                    raise ScopeViolation("no allow rules configured")
                lifecycle.advance()  # CREATED -> SCOPE_VALIDATED
                await scans.update_status(scan_record.id, lifecycle.state.value)
            except ScopeViolation as exc:
                lifecycle.stop(str(exc))
                await scans.update_status(
                    scan_record.id, lifecycle.state.value, stopped_reason=str(exc)
                )

        await engine.dispose()
        return scan_record.id

    scan_id = asyncio.run(_run())
    typer.echo(f"Created scan {scan_id}")


@scan_app.command("crawl")
def scan_crawl(
    scan_id: str,
    config: str = typer.Option(..., "--config", "-c"),
) -> None:
    """Phase 2 — Recon: crawl the target's seed URLs, extract endpoints/forms/
    parameters, fingerprint technologies, and persist everything to the attack-surface
    store. Advances the scan RECON -> DISCOVERY on success."""
    cfg = _load_config(config)
    configure_logging(cfg.log_level)

    if not cfg.target.seed_urls:
        typer.echo("target.seed_urls is empty in config — nothing to crawl.", err=True)
        raise typer.Exit(code=1)

    scope = ScopeEngine(allow=cfg.target.scope.allow, deny=cfg.target.scope.deny)
    rate_limiter = RateLimiter(
        requests_per_second=cfg.limits.requests_per_second,
        concurrency=cfg.limits.concurrency,
        max_requests=cfg.limits.max_requests,
    )

    async def _run() -> None:
        engine = get_engine(cfg.storage_path)
        await init_db(engine)
        session_factory = make_session_factory(engine)

        async with session_scope(session_factory) as session:
            scans = ScanRepository(session)
            scan_record = await scans.get(scan_id)
            if scan_record is None:
                typer.echo(f"No such scan: {scan_id}", err=True)
                raise typer.Exit(code=1)

            try:
                lifecycle = ScanLifecycle(ScanState(scan_record.status))
            except ValueError:
                typer.echo(f"Scan {scan_id} is in a terminal or unknown state: {scan_record.status}", err=True)
                raise typer.Exit(code=1) from None

            if lifecycle.state != ScanState.SCOPE_VALIDATED:
                typer.echo(
                    f"Scan {scan_id} must be in SCOPE_VALIDATED to crawl "
                    f"(currently: {lifecycle.state.value}).",
                    err=True,
                )
                raise typer.Exit(code=1)

            lifecycle.advance()  # SCOPE_VALIDATED -> RECON
            await scans.update_status(scan_record.id, lifecycle.state.value)

        try:
            async with SentinelHTTPClient(scope=scope, rate_limiter=rate_limiter) as http_client:
                crawler = Crawler(
                    http_client=http_client,
                    max_depth=cfg.limits.max_crawl_depth,
                )
                summary = await crawler.crawl(cfg.target.seed_urls)
        except Exception as exc:
            async with session_scope(session_factory) as session:
                scans = ScanRepository(session)
                lifecycle = ScanLifecycle(ScanState.RECON)
                lifecycle.stop(f"crawl failed: {exc}")
                await scans.update_status(
                    scan_id, lifecycle.state.value, stopped_reason=lifecycle.stopped_reason
                )
            typer.echo(f"Crawl failed, scan stopped: {exc}", err=True)
            raise typer.Exit(code=1) from None

        async with session_scope(session_factory) as session:
            scans = ScanRepository(session)
            targets = TargetRepository(session)
            attack_surface = AttackSurfaceRepository(session)

            scan_record = await scans.get(scan_id)
            assert scan_record is not None  # existence verified earlier in this command
            target = await targets.get(scan_record.target_id)
            assert target is not None

            for page in summary.pages:
                hostname = host_key(page.url)
                host = await attack_surface.get_or_create_host(target.id, hostname, scan_id)

                path = httpx.URL(page.url).path or "/"
                endpoint = await attack_surface.get_or_create_endpoint(
                    host.id, path, "GET", scan_id, source="crawl", status_code=page.status_code
                )
                for qp in page.query_parameters:
                    await attack_surface.add_parameter(
                        endpoint.id, qp.name, qp.location, qp.observed_value
                    )
                for form in page.forms:
                    form_path = httpx.URL(form.action).path or "/"
                    form_endpoint = await attack_surface.get_or_create_endpoint(
                        host.id, form_path, form.method, scan_id, source="crawl"
                    )
                    await attack_surface.add_form(
                        form_endpoint.id,
                        form.method,
                        form.action,
                        [
                            {"name": p.name, "location": p.location, "observed_value": p.observed_value}
                            for p in form.parameters
                        ],
                    )
                    for p in form.parameters:
                        await attack_surface.add_parameter(
                            form_endpoint.id, p.name, p.location, p.observed_value
                        )

            for hostname, detections in summary.technologies_by_host.items():
                host = await attack_surface.get_or_create_host(target.id, hostname, scan_id)
                for d in detections:
                    await attack_surface.add_technology(
                        host.id, d.name, d.version, d.confidence, d.source
                    )

            lifecycle = ScanLifecycle(ScanState.RECON)
            lifecycle.advance()  # RECON -> DISCOVERY
            await scans.update_status(scan_id, lifecycle.state.value)

        typer.echo(
            f"Crawled {summary.visited_count} pages "
            f"({summary.skipped_out_of_scope} skipped out-of-scope, "
            f"{len(summary.errors)} errors). Scan advanced to DISCOVERY."
        )

    asyncio.run(_run())


@scan_app.command("discover-js")
def scan_discover_js(
    scan_id: str,
    config: str = typer.Option(..., "--config", "-c"),
) -> None:
    """Phase 3 — JavaScript Intelligence: re-crawl seed URLs to collect script
    assets (external + inline), extract API/GraphQL/WebSocket routes and source-map
    references via regex analysis, and — if Playwright is installed — run
    browser-based dynamic discovery to catch requests that only fire after
    client-side JS executes.

    Scan must be in DISCOVERY. This command does NOT advance the lifecycle: JS and
    browser discovery are additional discovery substeps feeding the same
    attack-surface store as `scan crawl`, not a new stage. Advancing to INTELLIGENCE
    is Phase 4's job (Ollama classification)."""
    cfg = _load_config(config)
    configure_logging(cfg.log_level)

    if not cfg.target.seed_urls:
        typer.echo("target.seed_urls is empty in config — nothing to analyze.", err=True)
        raise typer.Exit(code=1)

    scope = ScopeEngine(allow=cfg.target.scope.allow, deny=cfg.target.scope.deny)
    rate_limiter = RateLimiter(
        requests_per_second=cfg.limits.requests_per_second,
        concurrency=cfg.limits.concurrency,
        max_requests=cfg.limits.max_requests,
    )

    async def _run() -> None:
        engine = get_engine(cfg.storage_path)
        await init_db(engine)
        session_factory = make_session_factory(engine)

        async with session_scope(session_factory) as session:
            scans = ScanRepository(session)
            scan_record = await scans.get(scan_id)
            if scan_record is None:
                typer.echo(f"No such scan: {scan_id}", err=True)
                raise typer.Exit(code=1)
            if scan_record.status != ScanState.DISCOVERY.value:
                typer.echo(
                    f"Scan {scan_id} must be in DISCOVERY to run JS discovery "
                    f"(currently: {scan_record.status}).",
                    err=True,
                )
                raise typer.Exit(code=1)
            target_id = scan_record.target_id

        js_routes_found = 0
        graphql_found = 0
        websocket_found = 0
        scripts_found = 0
        source_maps_found = 0
        browser_requests_found = 0
        browser_used = False
        secrets_found = 0

        js_results: list[tuple[str, JSExtractionResult]] = []  # (source_url, result)
        secret_results: list[tuple[str, list[SecretMatch]]] = []  # (source_url, matches)
        script_urls: set[str] = set()
        browser_discoveries: list[tuple[str, BrowserDiscovery]] = []

        async with SentinelHTTPClient(scope=scope, rate_limiter=rate_limiter) as http_client:
            crawler = Crawler(http_client=http_client, max_depth=cfg.limits.max_crawl_depth)
            summary = await crawler.crawl(cfg.target.seed_urls)

            for page in summary.pages:
                for text in page.inline_scripts:
                    js_results.append((page.url, extract_from_js(text)))
                    inline_secrets = scan_js_for_secrets(text)
                    if inline_secrets:
                        secret_results.append((page.url, inline_secrets))
                        secrets_found += len(inline_secrets)
                script_urls.update(page.script_urls)

            for script_url in script_urls:
                if not scope.check(script_url).allowed:
                    continue
                try:
                    response = await http_client.get(script_url)
                except (httpx.HTTPError, ScopeViolation):
                    continue
                scripts_found += 1
                result = extract_from_js(response.text)
                if result.source_map_url:
                    source_maps_found += 1
                js_results.append((script_url, result))
                script_secrets = scan_js_for_secrets(response.text)
                if script_secrets:
                    secret_results.append((script_url, script_secrets))
                    secrets_found += len(script_secrets)

            if BrowserEngine.is_available():
                browser_used = True
                browser = BrowserEngine()
                for seed_url in cfg.target.seed_urls:
                    try:
                        discovery = await browser.discover(seed_url, scope)
                        browser_discoveries.append((seed_url, discovery))
                        browser_requests_found += len(discovery.requests_in_scope)
                    except BrowserUnavailable:
                        browser_used = False
                    except Exception as exc:
                        logger.warning("browser_discovery_failed", url=seed_url, error=str(exc))

        async with session_scope(session_factory) as session:
            attack_surface = AttackSurfaceRepository(session)

            for source_url, result in js_results:
                hostname = host_key(source_url)
                host = await attack_surface.get_or_create_host(target_id, hostname, scan_id)

                for route in result.routes:
                    # A route literal can carry a query string ("/rest/x?q="); store the
                    # path as the endpoint and the query names as its parameters.
                    route_path, route_params = split_path_and_query(route)
                    route_endpoint = await attack_surface.get_or_create_endpoint(
                        host.id, route_path, "GET", scan_id, source="javascript"
                    )
                    if not is_static_asset(route_path):
                        for name, value in route_params:
                            await attack_surface.add_parameter(route_endpoint.id, name, "query", value)
                    js_routes_found += 1
                for gql in result.graphql_endpoints:
                    await attack_surface.get_or_create_endpoint(
                        host.id, gql, "POST", scan_id, source="javascript"
                    )
                    graphql_found += 1
                for ws in result.websocket_endpoints:
                    await attack_surface.get_or_create_endpoint(
                        host.id, ws, "GET", scan_id, source="javascript"
                    )
                    websocket_found += 1

            for script_url in script_urls:
                matching = next((r for u, r in js_results if u == script_url), None)
                if matching is None:
                    continue  # not actually fetched (e.g. out of scope, or fetch failed)
                hostname = host_key(script_url)
                host = await attack_surface.get_or_create_host(target_id, hostname, scan_id)
                has_map = bool(matching.source_map_url)
                map_url = urljoin(script_url, matching.source_map_url) if has_map else None
                await attack_surface.add_javascript_asset(
                    host.id, script_url, has_map, map_url, scan_id
                )

            for seed_url, discovery in browser_discoveries:
                hostname = host_key(seed_url)
                host = await attack_surface.get_or_create_host(target_id, hostname, scan_id)
                for req_url in discovery.requests_in_scope:
                    # Keep the observed query parameters. Storing only the path (as this
                    # used to) meant an XHR like /rest/products/search?q=apple became an
                    # endpoint with NO parameters, so parameter-level scanners never
                    # tested it. Cache-busted static assets are excluded.
                    req_path, req_params = split_path_and_query(req_url)
                    req_endpoint = await attack_surface.get_or_create_endpoint(
                        host.id, req_path, "GET", scan_id, source="browser"
                    )
                    if not is_static_asset(req_path):
                        for name, value in req_params:
                            await attack_surface.add_parameter(req_endpoint.id, name, "query", value)

            findings_repo = FindingsRepository(session)
            for source_url, secret_matches in secret_results:
                hostname = host_key(source_url)
                host = await attack_surface.get_or_create_host(target_id, hostname, scan_id)
                source_path = httpx.URL(source_url).path or "/"
                endpoint = await attack_surface.get_or_create_endpoint(
                    host.id, source_path, "GET", scan_id, source="javascript"
                )
                test = await findings_repo.create_test(
                    scan_id=scan_id,
                    endpoint_id=endpoint.id,
                    vulnerability_class="information_exposure",
                    scanner_name="js_secret_scan",
                )
                for secret_match in secret_matches:
                    finding = NormalizedFinding(
                        tool_name="js_secret_scan",
                        tool_version=None,
                        title=f"Potential hardcoded secret in JavaScript: {secret_match.kind}",
                        severity="high" if secret_match.confidence == "high" else "medium",
                        matched_endpoint=source_url,
                        raw_output=(
                            f"{secret_match.pattern_description}: {secret_match.redacted} "
                            "(value redacted — never persisted in full)"
                        ),
                        metadata={
                            "vulnerability_class": "information_exposure",
                            "confidence": secret_match.confidence,
                            "secret_kind": secret_match.kind,
                        },
                    )
                    await findings_repo.create_finding_from_normalized(
                        scan_id, test.id, finding, confidence=secret_match.confidence
                    )

        browser_summary = (
            f"used, {browser_requests_found} in-scope requests"
            if browser_used
            else "skipped (Playwright unavailable)"
        )
        typer.echo(
            f"JS discovery complete: {scripts_found} scripts fetched, "
            f"{js_routes_found} routes / {graphql_found} graphql / {websocket_found} websocket "
            f"endpoints found, {source_maps_found} source maps detected, "
            f"{secrets_found} potential secret(s) flagged (values redacted). "
            f"Browser discovery: {browser_summary}."
        )

    asyncio.run(_run())


@scan_app.command("classify")
def scan_classify(
    scan_id: str,
    config: str = typer.Option(..., "--config", "-c"),
    max_items: int = typer.Option(200, help="Cap on how many endpoint/parameter pairs to classify."),
) -> None:
    """Phase 4 — Ollama Intelligence: classify every discovered endpoint/parameter
    using the configured LLM provider (advisory only — see
    app/intelligence/reasoning.py), persist the results, and advance the scan
    DISCOVERY -> INTELLIGENCE.

    If the configured LLM is unreachable or misconfigured, this command does NOT
    fail the scan: it records `source="fallback"` for everything and still advances
    the lifecycle. AI reasoning is an enhancement, never a dependency."""
    cfg = _load_config(config)
    configure_logging(cfg.log_level)

    async def _run() -> None:
        engine = get_engine(cfg.storage_path)
        await init_db(engine)
        session_factory = make_session_factory(engine)

        async with session_scope(session_factory) as session:
            scans = ScanRepository(session)
            scan_record = await scans.get(scan_id)
            if scan_record is None:
                typer.echo(f"No such scan: {scan_id}", err=True)
                raise typer.Exit(code=1)
            if scan_record.status != ScanState.DISCOVERY.value:
                typer.echo(
                    f"Scan {scan_id} must be in DISCOVERY to classify "
                    f"(currently: {scan_record.status}).",
                    err=True,
                )
                raise typer.Exit(code=1)
            target_id = scan_record.target_id

        provider: OllamaProvider | None = None
        ai_available = False
        if cfg.llm.classify_enabled:
            provider = OllamaProvider(
                base_url=cfg.llm.base_url, model=cfg.llm.model, temperature=cfg.llm.temperature,
                timeout=cfg.llm.timeout,
            )
            try:
                ai_available = await provider.check_availability()
            except Exception as exc:
                logger.info("llm_availability_check_failed", error=str(exc))
        # When classify_enabled is False (the default — see
        # app/config/settings.py's LLMConfig.classify_enabled docstring for
        # why), skip constructing a provider or attempting any network call at
        # all: every item goes straight to fallback/heuristic classification,
        # and this stage completes without waiting on an LLM.

        reasoning_engine = SecurityReasoningEngine(provider if ai_available else None)

        classified_count = 0
        ai_count = 0
        fallback_count = 0

        async with session_scope(session_factory) as session:
            attack_surface = AttackSurfaceRepository(session)
            intelligence = IntelligenceRepository(session)

            hosts = await attack_surface.list_hosts_for_target(target_id)
            for host in hosts:
                technologies = [t.name for t in await attack_surface.list_technologies_for_host(host.id)]
                endpoints = await attack_surface.list_endpoints_for_host(host.id)

                for endpoint in endpoints:
                    if classified_count >= max_items:
                        break

                    targets_to_classify: list[tuple[str | None, str | None, str | None]] = []
                    if endpoint.parameters:
                        for param in endpoint.parameters:
                            targets_to_classify.append((param.id, param.name, param.location))
                    else:
                        targets_to_classify.append((None, None, None))

                    for param_id, param_name, param_location in targets_to_classify:
                        if classified_count >= max_items:
                            break

                        outcome = await reasoning_engine.classify_endpoint_parameter(
                            endpoint.path,
                            endpoint.method,
                            param_name,
                            param_location,
                            technologies,
                        )
                        classified_count += 1
                        if outcome.source == "ai":
                            ai_count += 1
                        else:
                            fallback_count += 1

                        if outcome.classification is not None:
                            c = outcome.classification
                            await intelligence.add_classification(
                                scan_id=scan_id,
                                endpoint_id=endpoint.id,
                                parameter_id=param_id,
                                classification=c.classification.value,
                                risk_score=c.risk_score,
                                recommended_tests=[t.value for t in c.recommended_tests],
                                reason=c.reason,
                                source="ai",
                            )
                        else:
                            await intelligence.add_classification(
                                scan_id=scan_id,
                                endpoint_id=endpoint.id,
                                parameter_id=param_id,
                                classification="unknown",
                                risk_score=0,
                                recommended_tests=[],
                                reason="AI unavailable or produced no valid classification.",
                                source="fallback",
                            )

            scans = ScanRepository(session)
            lifecycle = ScanLifecycle(ScanState.DISCOVERY)
            lifecycle.advance()  # DISCOVERY -> INTELLIGENCE
            await scans.update_status(scan_id, lifecycle.state.value)

        if provider is not None:
            await provider.aclose()

        diagnostic = ""
        if not cfg.llm.classify_enabled:
            diagnostic = (
                "\n[i] AI classification is disabled (llm.classify_enabled: false, "
                "the default) — every item used fallback, same as intended. See "
                "docs/ollama.md's \"Post-scan analysis\" section for where AI is "
                "used instead (scan report's executive summary/verdict). Set "
                "llm.classify_enabled: true in your config to opt back into this."
            )
        elif not ai_available:
            diagnostic = (
                f"\n[!] Ollama was unreachable at {cfg.llm.base_url!r} — every "
                f"classification used fallback. Check that `ollama serve` is running."
            )
        elif ai_available and ai_count == 0 and classified_count > 0:
            diagnostic = (
                f"\n[!] Ollama responded, but every classification still fell back. "
                f"The configured model {cfg.llm.model!r} likely doesn't exist on this "
                f"machine. Run `ollama list` and make sure llm.model in your config "
                f"matches one of those names exactly (including tag, e.g. "
                f"'llama3.1:8b' vs 'llama3.1:8b-instruct-q4_K_M')."
            )

        if not cfg.llm.classify_enabled:
            availability_note = " — AI classification disabled"
        elif not ai_available:
            availability_note = " — LLM unreachable"
        else:
            availability_note = ""
        typer.echo(
            f"Classified {classified_count} endpoint/parameter pairs "
            f"({ai_count} via AI, {fallback_count} fallback{availability_note}). "
            f"Scan advanced to INTELLIGENCE.{diagnostic}"
        )

    asyncio.run(_run())


@scan_app.command("test")
def scan_test(
    scan_id: str,
    config: str = typer.Option(..., "--config", "-c"),
    max_parameters: int = typer.Option(200, help="Cap on how many parameters get parameter-level scanners."),
) -> None:
    """Phases 6-9b — Detection: run every registered deterministic scanner
    (app/scanners/registry.py's build_default_scanners() — currently 21:
    security headers, information exposure, CORS, JWT weakness, open redirect,
    reflected XSS, path traversal, error-based SQLi, SSRF, SSTI, IDOR/BOLA
    candidate + identity + role-swap authorization, CSRF, file upload, XXE,
    mass assignment, GraphQL introspection, WebSocket auth, HTTP method
    enumeration, and race condition) against every discovered
    host/endpoint/parameter, subject to scan mode (docs/architecture.md §29 —
    PASSIVE/SAFE/ACTIVE gate which scanners run at all) and, for
    role_swap_authorization and race_condition specifically, additional
    operator opt-in (see docs/scanners.md). Persists Test/Finding/Evidence
    records.

    Every finding this produces is a CANDIDATE, never a confirmed vulnerability —
    confidence is always "low" or "info"/"high" (for objective facts like a missing
    header), never "confirmed". Verification and correlation are Phase 9.

    Scan must be in INTELLIGENCE. Advances INTELLIGENCE -> PRIORITIZED -> TESTING."""
    cfg = _load_config(config)
    configure_logging(cfg.log_level)

    scope = ScopeEngine(allow=cfg.target.scope.allow, deny=cfg.target.scope.deny)
    rate_limiter = RateLimiter(
        requests_per_second=cfg.limits.requests_per_second,
        concurrency=cfg.limits.concurrency,
        max_requests=cfg.limits.max_requests,
    )

    async def _run() -> None:
        engine = get_engine(cfg.storage_path)
        await init_db(engine)
        session_factory = make_session_factory(engine)

        async with session_scope(session_factory) as session:
            scans = ScanRepository(session)
            scan_record = await scans.get(scan_id)
            if scan_record is None:
                typer.echo(f"No such scan: {scan_id}", err=True)
                raise typer.Exit(code=1)
            if scan_record.status != ScanState.INTELLIGENCE.value:
                typer.echo(
                    f"Scan {scan_id} must be in INTELLIGENCE to test "
                    f"(currently: {scan_record.status}).",
                    err=True,
                )
                raise typer.Exit(code=1)
            target_id = scan_record.target_id
            mode = scan_record.mode

            lifecycle = ScanLifecycle(ScanState.INTELLIGENCE)
            lifecycle.advance()  # INTELLIGENCE -> PRIORITIZED
            await scans.update_status(scan_id, lifecycle.state.value)

        # Best-effort scheme reconstruction: reuse the scheme from configured seed
        # URLs (same limitation already documented for discover-js in Phase 3 —
        # stored endpoints only have a path, not a full scheme+host URL).
        default_scheme = "https"
        if cfg.target.seed_urls:
            default_scheme = httpx.URL(cfg.target.seed_urls[0]).scheme

        auth_contexts = build_contexts(
            [
                AuthContextConfig(kind=a.kind, label=a.label, name=a.name, env_var=a.env_var)
                for a in cfg.target.auth_contexts
            ]
        )
        oob_client = None
        if cfg.target.oob.enabled:
            if not cfg.target.oob.callback_base_url:
                typer.echo(
                    "target.oob.enabled is true but callback_base_url is empty — "
                    "OOB checks will be skipped.", err=True,
                )
            else:
                oob_client = OOBClient(
                    cfg.target.oob.callback_base_url, cfg.storage_path, cfg.target.oob.wait_seconds
                )

        race_condition_allowlist = [
            RaceConditionAllowlistEntry(
                path=e.path, method=e.method, concurrency=e.concurrency,
                max_expected_successes=e.max_expected_successes,
            )
            for e in cfg.target.race_condition_endpoints
        ]
        orchestrator = TestOrchestrator(
            scanners=build_default_scanners(), mode=mode, auth_contexts=auth_contexts,
            oob_client=oob_client, scan_id=scan_id,
            race_condition_allowlist=race_condition_allowlist,
        )

        findings_to_persist: list[tuple[str | None, str | None, NormalizedFinding, Any]] = []  # (endpoint_id, parameter_id, NormalizedFinding, host_for_root)
        total_scanners_run = 0
        total_scanners_skipped = 0
        errors: list[str] = []
        parameters_tested = 0
        # Per-NAME coverage across the WHOLE scan (every host/endpoint/parameter/
        # form-level call combined) — see OrchestrationResult's docstring for why
        # the aggregate ints above can't answer "did scanner X run at all?" on
        # their own. Printed as a coverage summary at the end of this command.
        all_scanner_names_run: set[str] = set()
        all_scanner_names_skipped_mode: set[str] = set()
        all_scanner_names_errored: set[str] = set()

        async with SentinelHTTPClient(scope=scope, rate_limiter=rate_limiter) as http_client:
            async with session_scope(session_factory) as session:
                attack_surface = AttackSurfaceRepository(session)
                hosts = await attack_surface.list_hosts_for_target(target_id)

                for host in hosts:
                    host_root = f"{default_scheme}://{host.hostname}/"
                    # Phase 9c: version advisories from technologies the crawl
                    # already fingerprinted — offline, no extra requests.
                    stored_technologies = await attack_surface.list_technologies_for_host(host.id)
                    for advisory_finding in advisories_to_findings(
                        host_root,
                        [(t.name, t.version, t.confidence, t.source) for t in stored_technologies],
                    ):
                        findings_to_persist.append((None, None, advisory_finding, host))
                    host_result = await orchestrator.run_host_level(host_root, http_client)
                    total_scanners_run += host_result.scanners_run
                    total_scanners_skipped += host_result.scanners_skipped_mode
                    all_scanner_names_run |= host_result.scanner_names_run
                    all_scanner_names_skipped_mode |= host_result.scanner_names_skipped_mode
                    all_scanner_names_errored |= host_result.scanner_names_errored
                    errors.extend(host_result.errors)
                    for finding in host_result.findings:
                        # Host-level findings aren't tied to one endpoint; attach to
                        # None here and handle at persistence time via a synthetic
                        # root endpoint below.
                        findings_to_persist.append((None, None, finding, host))

                    endpoints = await attack_surface.list_endpoints_for_host(host.id)
                    for endpoint in endpoints:
                        # Endpoints discovered via JS intelligence (Phase 3) for
                        # WebSocket/absolute-URL routes store the FULL URL in
                        # `path`, not a relative path — see
                        # app/intelligence/javascript.py's websocket_endpoints and
                        # the discover-js CLI command. Detect and use as-is rather
                        # than double-prefixing with scheme+host.
                        if endpoint.path.startswith(("http://", "https://", "ws://", "wss://")):
                            endpoint_url = endpoint.path
                        else:
                            endpoint_url = f"{default_scheme}://{host.hostname}{endpoint.path}"

                        endpoint_result = await orchestrator.run_endpoint_level(
                            endpoint_url, endpoint.method, http_client
                        )
                        total_scanners_run += endpoint_result.scanners_run
                        total_scanners_skipped += endpoint_result.scanners_skipped_mode
                        all_scanner_names_run |= endpoint_result.scanner_names_run
                        all_scanner_names_skipped_mode |= endpoint_result.scanner_names_skipped_mode
                        all_scanner_names_errored |= endpoint_result.scanner_names_errored
                        errors.extend(endpoint_result.errors)
                        for finding in endpoint_result.findings:
                            findings_to_persist.append((endpoint.id, None, finding, None))

                        for param in endpoint.parameters:
                            if parameters_tested >= max_parameters:
                                break
                            parameters_tested += 1
                            param_result = await orchestrator.run_parameter_level(
                                endpoint_url, endpoint.method, param.name, param.location, http_client
                            )
                            total_scanners_run += param_result.scanners_run
                            total_scanners_skipped += param_result.scanners_skipped_mode
                            all_scanner_names_run |= param_result.scanner_names_run
                            all_scanner_names_skipped_mode |= param_result.scanner_names_skipped_mode
                            all_scanner_names_errored |= param_result.scanner_names_errored
                            errors.extend(param_result.errors)
                            for finding in param_result.findings:
                                findings_to_persist.append((endpoint.id, param.id, finding, None))
                        if parameters_tested >= max_parameters:
                            break

                        for form in endpoint.forms:
                            form_fields = [
                                {"name": f.get("name", "")} for f in (form.fields_json or [])
                            ]
                            form_result = await orchestrator.run_form_level(
                                endpoint_url, form.method, form_fields, http_client
                            )
                            total_scanners_run += form_result.scanners_run
                            total_scanners_skipped += form_result.scanners_skipped_mode
                            all_scanner_names_run |= form_result.scanner_names_run
                            all_scanner_names_skipped_mode |= form_result.scanner_names_skipped_mode
                            all_scanner_names_errored |= form_result.scanner_names_errored
                            errors.extend(form_result.errors)
                            for finding in form_result.findings:
                                findings_to_persist.append((endpoint.id, None, finding, None))

        findings_created = 0
        async with session_scope(session_factory) as session:
            attack_surface = AttackSurfaceRepository(session)
            findings_repo = FindingsRepository(session)

            for endpoint_id, parameter_id, finding, host_for_root in findings_to_persist:
                if endpoint_id is None:
                    # Host-level finding: attach to a synthetic "/" GET endpoint so
                    # it still has a valid endpoint_id (Test/Finding both require one).
                    root_endpoint = await attack_surface.get_or_create_endpoint(
                        host_for_root.id, "/", "GET", scan_id, source="scanner"
                    )
                    endpoint_id = root_endpoint.id

                test_record = await findings_repo.create_test(
                    scan_id=scan_id,
                    endpoint_id=endpoint_id,
                    vulnerability_class=finding.metadata.get("vulnerability_class", "unknown"),
                    scanner_name=finding.tool_name,
                    parameter_id=parameter_id,
                )
                await findings_repo.create_finding_from_normalized(scan_id, test_record.id, finding)
                findings_created += 1

            all_registered_scanner_names = {s.name for s in build_default_scanners()}
            await ScannerCoverageRepository(session).record_coverage(
                scan_id,
                all_registered_scanner_names,
                all_scanner_names_run,
                all_scanner_names_skipped_mode,
                all_scanner_names_errored,
            )

            scans = ScanRepository(session)
            lifecycle = ScanLifecycle(ScanState.PRIORITIZED)
            lifecycle.advance()  # PRIORITIZED -> TESTING
            await scans.update_status(scan_id, lifecycle.state.value)

        typer.echo(
            f"Testing complete: {parameters_tested} parameters tested, "
            f"{total_scanners_run} scanner runs ({total_scanners_skipped} skipped due to "
            f"scan mode), {findings_created} candidate findings recorded"
            f"{f', {len(errors)} scanner errors' if errors else ''}. "
            f"Scan advanced to TESTING."
        )

        # Per-scanner coverage summary: answers "did scanner X actually run
        # against this scan?" directly, rather than leaving the operator to
        # infer it from finding counts alone (0 findings from a scanner that
        # ran is indistinguishable from a scanner that never ran at all,
        # purely from the findings table) — see OrchestrationResult's
        # docstring in app/core/test_orchestrator.py for the full rationale.
        typer.echo("\nScanner coverage for this scan:")
        for name in sorted(all_registered_scanner_names):
            # Checked in this order deliberately: a scanner that errored on
            # some calls but still succeeded on others should show as "ran"
            # (the operator cares that it worked at all), but one that ONLY
            # ever errored must say so plainly rather than being folded into
            # "ran" (misleadingly implies 0 findings means a clean check) or
            # "never attempted" (actively wrong — it DID run, see logs).
            if name in all_scanner_names_run:
                status = "ran"
            elif name in all_scanner_names_errored:
                status = "ran, but errored every time (see logs above for details)"
            elif name in all_scanner_names_skipped_mode:
                status = "skipped (mode too low)"
            else:
                status = "never attempted (no matching host/endpoint/parameter/form)"
            typer.echo(f"  {name:32s} {status}")
        if "role_swap_authorization" in all_scanner_names_run:
            typer.echo(
                "\nNote: role_swap_authorization ran, but only produces findings when "
                "target.auth_contexts has >=2 identities each with a distinct owned_id "
                "configured (docs/scanners.md) — 0 findings from it may just mean that "
                "wasn't configured, not that no issue exists."
            )
        if "race_condition" in all_scanner_names_run:
            # Note this unconditionally whenever it ran, not just when mode-
            # skipped: in practice race_condition almost always shows "ran"
            # even with zero config, since it executes as a no-op (scan()
            # returns [] immediately) whenever target.race_condition_config is
            # unset — exactly the same situation as role_swap_authorization
            # above. An earlier version of this note only fired on mode-skip
            # or never-attempted, which meant it essentially never printed in
            # the most common real case (active mode, no endpoints
            # configured) — caught by re-running this exact scenario live
            # against a real target after adding the note.
            typer.echo(
                "\nNote: race_condition ran, but only produces findings for endpoints "
                "explicitly listed in target.race_condition_endpoints (exact path+method, "
                "docs/scanners.md) — 0 findings from it may just mean nothing was "
                "configured, not that no race condition exists."
            )
        elif "race_condition" in all_scanner_names_skipped_mode:
            typer.echo(
                "\nNote: race_condition was skipped (requires active mode) — it also "
                "needs an explicit entry in target.race_condition_endpoints to ever "
                "produce findings even in active mode (docs/scanners.md)."
            )

    asyncio.run(_run())


@scan_app.command("verify")
def scan_verify(
    scan_id: str,
    config: str = typer.Option(..., "--config", "-c"),
) -> None:
    """Phase 9 — Verification & Correlation: for every Finding from `scan test`,
    runs a baseline/differential comparison (reflection/injection classes) or marks
    objective findings verified / candidate-only findings needs_manual_review, then
    groups findings by (endpoint, vulnerability_class) across independent sources
    and records agreement/conflict as Correlation rows.

    NEVER sets confidence to "confirmed" — the maximum automated confidence is
    "high" (see app/verification/engine.py's module docstring for why). Advances
    TESTING -> VERIFYING -> CORRELATING."""
    cfg = _load_config(config)
    configure_logging(cfg.log_level)

    scope = ScopeEngine(allow=cfg.target.scope.allow, deny=cfg.target.scope.deny)
    rate_limiter = RateLimiter(
        requests_per_second=cfg.limits.requests_per_second,
        concurrency=cfg.limits.concurrency,
        max_requests=cfg.limits.max_requests,
    )

    async def _run() -> None:
        engine = get_engine(cfg.storage_path)
        await init_db(engine)
        session_factory = make_session_factory(engine)

        async with session_scope(session_factory) as session:
            scans = ScanRepository(session)
            scan_record = await scans.get(scan_id)
            if scan_record is None:
                typer.echo(f"No such scan: {scan_id}", err=True)
                raise typer.Exit(code=1)
            if scan_record.status != ScanState.TESTING.value:
                typer.echo(
                    f"Scan {scan_id} must be in TESTING to verify "
                    f"(currently: {scan_record.status}).",
                    err=True,
                )
                raise typer.Exit(code=1)

            lifecycle = ScanLifecycle(ScanState.TESTING)
            lifecycle.advance()  # TESTING -> VERIFYING
            await scans.update_status(scan_id, lifecycle.state.value)

        verified_count = 0
        false_positive_count = 0
        manual_review_count = 0

        async with SentinelHTTPClient(scope=scope, rate_limiter=rate_limiter) as http_client:
            verification_engine = VerificationEngine(http_client)

            async with session_scope(session_factory) as session:
                findings_repo = FindingsRepository(session)
                findings = await findings_repo.list_findings_for_scan(scan_id)

                for finding in findings:
                    outcome = await verification_engine.verify(
                        finding.vulnerability_class,
                        finding.matched_endpoint,
                        finding.confidence,
                        finding.metadata_json or {},
                    )
                    await findings_repo.update_verification(
                        finding.id, outcome.verification_status, outcome.confidence
                    )
                    if outcome.verification_status == "verified":
                        verified_count += 1
                    elif outcome.verification_status == "false_positive":
                        false_positive_count += 1
                    else:
                        manual_review_count += 1

        correlation_groups_created = 0
        agreement_count = 0
        conflict_count = 0

        async with session_scope(session_factory) as session:
            findings_repo = FindingsRepository(session)
            findings_with_source = await findings_repo.list_findings_with_source_for_scan(scan_id)

            correlation_engine = CorrelationEngine()
            groups = correlation_engine.correlate(findings_with_source)

            for group in groups:
                await findings_repo.create_correlation(
                    scan_id=scan_id,
                    endpoint_id=group.endpoint_id,
                    vulnerability_class=group.vulnerability_class,
                    finding_ids=group.finding_ids,
                    tool_names=group.tool_names,
                    combined_confidence=group.combined_confidence,
                    status=group.status,
                    rationale=group.rationale,
                )
                correlation_groups_created += 1
                if group.status == "agreement":
                    agreement_count += 1
                elif group.status == "conflicting_evidence":
                    conflict_count += 1

            scans = ScanRepository(session)
            lifecycle = ScanLifecycle(ScanState.VERIFYING)
            lifecycle.advance()  # VERIFYING -> CORRELATING
            await scans.update_status(scan_id, lifecycle.state.value)

        typer.echo(
            f"Verification complete: {verified_count} verified, "
            f"{false_positive_count} false positives, {manual_review_count} need manual review. "
            f"Correlation: {correlation_groups_created} groups "
            f"({agreement_count} agreement, {conflict_count} conflicting evidence). "
            f"Scan advanced to CORRELATING."
        )

    asyncio.run(_run())


@scan_app.command("report")
def scan_report(
    scan_id: str,
    config: str = typer.Option(..., "--config", "-c"),
    output_format: str = typer.Option(
        "all", "--format", help="One of: json, markdown, html, all"
    ),
    output_dir: str = typer.Option("reports", help="Directory to write report file(s) into"),
    ai_analysis: bool = typer.Option(
        True, "--ai-analysis/--no-ai-analysis",
        help="Attempt one AI call synthesizing the whole finding set into an "
        "executive summary, verdict, and prioritized next steps (see "
        "docs/ollama.md). Unlike classify's N-calls-per-endpoint, this is a "
        "single bounded call; an unavailable/misbehaving LLM is skipped "
        "silently (no error, no report delay beyond one call's timeout) — "
        "same fallback discipline as everywhere else AI is used in SENTINEL.",
    ),
) -> None:
    """Phase 10 — Reporting: assembles every Finding into a report, distinguishing
    Confirmed/Likely/Potential/Informational/Requires Manual Verification (never
    "Confirmed" in practice — see app/reporting/disposition.py), excludes false
    positives from the main report (listed separately for audit-trail
    transparency), and writes JSON/Markdown/HTML output.

    Also attempts one AI-generated executive summary + verdict + prioritized
    next steps over the whole finding set (app/intelligence/reasoning.py's
    analyze_scan_results) unless --no-ai-analysis is passed or no LLM is
    reachable, in which case the report simply omits that section.

    Scan must be in CORRELATING. Advances CORRELATING -> REPORTING -> COMPLETE —
    this is the final lifecycle stage."""
    cfg = _load_config(config)
    configure_logging(cfg.log_level)

    if output_format not in ("json", "markdown", "html", "all"):
        typer.echo(f"Invalid --format {output_format!r}; must be json, markdown, html, or all", err=True)
        raise typer.Exit(code=1)

    async def _run() -> None:
        engine = get_engine(cfg.storage_path)
        await init_db(engine)
        session_factory = make_session_factory(engine)

        async with session_scope(session_factory) as session:
            scans = ScanRepository(session)
            scan_record = await scans.get(scan_id)
            if scan_record is None:
                typer.echo(f"No such scan: {scan_id}", err=True)
                raise typer.Exit(code=1)
            if scan_record.status != ScanState.CORRELATING.value:
                typer.echo(
                    f"Scan {scan_id} must be in CORRELATING to report "
                    f"(currently: {scan_record.status}).",
                    err=True,
                )
                raise typer.Exit(code=1)

            lifecycle = ScanLifecycle(ScanState.CORRELATING)
            lifecycle.advance()  # CORRELATING -> REPORTING
            await scans.update_status(scan_id, lifecycle.state.value)

        async with session_scope(session_factory) as session:
            builder = ReportBuilder(
                ScanRepository(session), TargetRepository(session), FindingsRepository(session),
                ScannerCoverageRepository(session),
            )
            report = await builder.build(scan_id)

            if ai_analysis and report.findings:
                # Only bother if there's something to synthesize — an empty
                # finding set doesn't need an AI-generated "no issues found"
                # paragraph a template string says just as well, for free.
                provider = OllamaProvider(
                    base_url=cfg.llm.base_url, model=cfg.llm.model,
                    temperature=cfg.llm.temperature, timeout=cfg.llm.timeout,
                )
                try:
                    llm_available = await provider.check_availability()
                except Exception as exc:
                    logger.info("ai_analysis_availability_check_failed", error=str(exc))
                    llm_available = False

                if llm_available:
                    reasoning_engine = SecurityReasoningEngine(provider)
                    outcome = await reasoning_engine.analyze_scan_results(report)
                    if outcome.analysis is not None:
                        report.ai_analysis = AIAnalysisSummary(
                            overall_verdict=outcome.analysis.overall_verdict.value,
                            executive_summary=outcome.analysis.executive_summary,
                            prioritized_next_steps=outcome.analysis.prioritized_next_steps,
                            key_themes=outcome.analysis.key_themes,
                        )
                await provider.aclose()

            scan_dir = Path(output_dir) / scan_id
            scan_dir.mkdir(parents=True, exist_ok=True)

            written_files = []
            if output_format in ("json", "all"):
                path = scan_dir / "report.json"
                path.write_text(json_renderer.render(report))
                written_files.append(str(path))
            if output_format in ("markdown", "all"):
                path = scan_dir / "report.md"
                path.write_text(markdown_renderer.render(report))
                written_files.append(str(path))
            if output_format in ("html", "all"):
                path = scan_dir / "report.html"
                path.write_text(html_renderer.render(report))
                written_files.append(str(path))

            scans = ScanRepository(session)
            lifecycle = ScanLifecycle(ScanState.REPORTING)
            lifecycle.advance()  # REPORTING -> COMPLETE
            await scans.update_status(scan_id, lifecycle.state.value)

        ai_note = (
            f" AI analysis: {report.ai_analysis.overall_verdict} verdict."
            if report.ai_analysis is not None
            else " AI analysis: skipped (unavailable or disabled)."
        )
        typer.echo(
            f"Report generated: {len(report.findings)} findings "
            f"({len(report.excluded_false_positives)} false positives excluded). "
            f"Wrote: {', '.join(written_files)}. Scan COMPLETE.{ai_note}"
        )

    asyncio.run(_run())


@scan_app.command("status")
def scan_status(
    scan_id: str,
    config: str = typer.Option(..., "--config", "-c"),
) -> None:
    cfg = _load_config(config)
    configure_logging(cfg.log_level)

    async def _run() -> None:
        engine = get_engine(cfg.storage_path)
        session_factory = make_session_factory(engine)
        async with session_scope(session_factory) as session:
            scans = ScanRepository(session)
            scan_record = await scans.get(scan_id)
            if scan_record is None:
                typer.echo(f"No such scan: {scan_id}", err=True)
                raise typer.Exit(code=1)
            typer.echo(
                f"scan={scan_record.id} mode={scan_record.mode} "
                f"status={scan_record.status} stopped_reason={scan_record.stopped_reason}"
            )
        await engine.dispose()

    asyncio.run(_run())


@scan_app.command("quickstart")
def scan_quickstart(
    target: str = typer.Argument(..., help="A URL or hostname, e.g. https://app.example.com"),
    mode: str = typer.Option("passive", "--mode", help="passive | safe | active"),
    storage_path: str = typer.Option("sentinel.db", help="SQLite DB path for this scan"),
    ollama_model: str = typer.Option(
        "", "--ollama-model", help="Ollama model tag; auto-detected from `ollama list` if omitted"
    ),
    ollama_base_url: str = typer.Option("http://localhost:11434", "--ollama-base-url"),
    output_format: str = typer.Option("all", "--format", help="One of: json, markdown, html, all"),
    output_dir: str = typer.Option("reports", help="Directory to write report file(s) into"),
    classify_max_items: int = typer.Option(
        DEFAULT_QUICKSCAN_CLASSIFY_MAX_ITEMS, "--classify-max-items",
        help="Cap on endpoint/parameter pairs to classify. Kept low by default so "
        "the classify stage stays bounded regardless of target size or local model "
        "speed — raise it (or run `scan classify --max-items N` directly afterward, "
        "with no stage timeout) for more thorough AI classification.",
    ),
    ai_analysis: bool = typer.Option(
        False, "--ai-analysis/--no-ai-analysis",
        help="Attempt scan report's one-call post-scan AI verdict/executive-summary "
        "as this pipeline's final step. Defaults to OFF here specifically — quick-"
        "scan is meant to run fast with no Ollama dependency at all; the per-"
        "endpoint classify stage already defaults to disabled for the same reason "
        "(llm.classify_enabled in your config). Run `scan report --ai-analysis` "
        "directly afterward (no stage timeout) if you want the verdict.",
    ),
) -> None:
    """Run the ENTIRE scan lifecycle end-to-end from nothing but a URL —
    create -> crawl -> discover-js -> classify -> test -> verify -> report — in one
    terminal command, no config file to hand-write first.

    This is the exact same code path as the dashboard's quick-scan (POST
    /scans/quick-start, app/dashboard/quickscan.py): a temp YAML config gets
    written with `target.scope.allow` set to the URL's own hostname (so scope
    stays as narrow as a single-target scan should be) and the scan then runs as
    an ordinary sequence of `sentinel scan <stage>` subprocess calls — nothing
    about scope enforcement, mode gating, or lifecycle transitions is bypassed or
    special-cased for this command. Unlike the dashboard's version (which
    schedules the pipeline as a background task and returns immediately), this
    command runs it synchronously and prints progress after each stage, since a
    terminal invocation is naturally something the operator waits on.

    Defaults to `mode=passive` — the safest starting point per
    docs/architecture.md's mode discipline — not `active`. Pass `--mode active`
    explicitly once you're ready for scanners that send real payloads (SQLi,
    XSS, SSTI, etc.) and, if you've configured `race_condition_endpoints` or
    `auth_contexts` with `owned_id` by hand-editing the generated temp config
    beforehand, the Phase 9b scanners.

    Prints the scan ID and generated report paths at the end so you have
    everything needed to re-run any single stage by hand afterward
    (`sentinel scan status <scan_id> --config <path>` etc.) if something needs
    re-investigation.
    """

    async def _run() -> None:
        try:
            target_name, hostname, seed_url = parse_target_input(target)
        except QuickScanError as exc:
            typer.echo(str(exc), err=True)
            raise typer.Exit(code=1) from None

        typer.echo(f"Target: {seed_url}  (scope: {hostname})  mode: {mode}")

        try:
            config_path = await build_temp_config(
                target_name=target_name,
                hostname=hostname,
                seed_url=seed_url,
                mode=mode,
                storage_path=storage_path,
                ollama_model=ollama_model or None,
                ollama_base_url=ollama_base_url,
            )
        except QuickScanError as exc:
            typer.echo(str(exc), err=True)
            raise typer.Exit(code=1) from None

        try:
            typer.echo("Creating scan...")
            scan_id = await run_scan_create(config_path)
            typer.echo(f"Created scan {scan_id}")

            for stage in ("crawl", "discover-js", "classify", "test", "verify"):
                stage_note = (
                    f" (capped at {classify_max_items} endpoint/parameter pairs — one AI "
                    "call each, can still take a while on a slow local model; re-run "
                    "`scan classify --max-items N` directly afterward for full coverage, "
                    "with no stage timeout)" if stage == "classify" else ""
                )
                typer.echo(f"Running: {stage} ...{stage_note}")
                args = [
                    sys.executable, "-m", "app.cli.main", "scan", stage, scan_id,
                    "--config", str(config_path),
                ]
                if stage == "classify":
                    args += ["--max-items", str(classify_max_items)]
                returncode, stdout, stderr = await default_process_runner(
                    args, STAGE_TIMEOUTS.get(stage, 300.0)
                )
                if stdout.strip():
                    typer.echo(stdout.strip())
                if returncode != 0:
                    typer.echo(
                        f"Stage {stage!r} failed (exit {returncode}): "
                        f"{(stderr or stdout).strip()[:2000]}", err=True,
                    )
                    raise typer.Exit(code=1)

            typer.echo("Running: report ...")
            report_args = [
                sys.executable, "-m", "app.cli.main", "scan", "report", scan_id,
                "--config", str(config_path),
                "--format", output_format, "--output-dir", output_dir,
            ]
            if not ai_analysis:
                report_args += ["--no-ai-analysis"]
            returncode, stdout, stderr = await default_process_runner(
                report_args, STAGE_TIMEOUTS.get("report", 300.0)
            )
            if stdout.strip():
                typer.echo(stdout.strip())
            if returncode != 0:
                typer.echo(
                    f"Report stage failed (exit {returncode}): {(stderr or stdout).strip()[:2000]}",
                    err=True,
                )
                raise typer.Exit(code=1)

            typer.echo(f"\nDone. Scan ID: {scan_id}")
            typer.echo(f"Config used (kept for reference): {config_path}")
        finally:
            pass  # config file is intentionally left on disk (not deleted) so the
            # operator can inspect/re-run individual stages afterward — unlike the
            # dashboard's background-task version, which deletes it once the
            # pipeline finishes since the dashboard offers no way to reuse it.

    asyncio.run(_run())


@scan_app.command("subdomains")
def scan_subdomains(
    scan_id: str,
    config: str = typer.Option(..., "--config", "-c"),
    domain: str = typer.Option(
        None,
        "--domain",
        help="Domain to enumerate. Must equal, contain, or sit under a host already in "
        "target.scope.allow. Defaults to each in-scope host.",
    ),
    passive: bool = typer.Option(
        True, "--passive/--no-passive",
        help="Query certificate-transparency logs (crt.sh). Contacts crt.sh, never the target.",
    ),
    brute: bool = typer.Option(
        False, "--brute/--no-brute",
        help="Also resolve ~55 common labels via DNS. Sends DNS queries only, no HTTP.",
    ),
) -> None:
    """Phase 9c — discover subdomain CANDIDATES and store them for review.

    Nothing discovered here is added to scope or scanned. Review with
    `scan subdomains-review`, then add approved hosts to target.scope.allow in your
    config yourself — SENTINEL never edits scope on your behalf."""
    cfg = _load_config(config)
    configure_logging(cfg.log_level)
    scope = ScopeEngine(allow=cfg.target.scope.allow, deny=cfg.target.scope.deny)

    try:
        roots = [validate_domain(domain, cfg.target.scope.allow)] if domain else derive_roots(
            cfg.target.scope.allow
        )
    except SubdomainError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1) from None
    if not roots:
        typer.echo("No enumerable domain in target.scope.allow; pass --domain.", err=True)
        raise typer.Exit(code=1)
    if not passive and not brute:
        typer.echo("Nothing to do: enable --passive and/or --brute.", err=True)
        raise typer.Exit(code=1)
    if passive:
        typer.echo("Note: passive mode sends the domain name to crt.sh (third party).")

    async def _run() -> None:
        engine = get_engine(cfg.storage_path)
        await init_db(engine)
        session_factory = make_session_factory(engine)

        async with session_scope(session_factory) as session:
            scan_record = await ScanRepository(session).get(scan_id)
            if scan_record is None:
                typer.echo(f"No such scan: {scan_id}", err=True)
                raise typer.Exit(code=1)
            target_id = scan_record.target_id

        total = 0
        for root in roots:
            notes: list[str] = []
            results = await enumerate_subdomains(root, passive=passive, brute=brute, notes=notes)
            for note in notes:
                typer.echo(f"  [!] {note}")
            async with session_scope(session_factory) as session:
                repo = SubdomainRepository(session)
                for result in results:
                    in_scope = scope.check(f"https://{result.hostname}/").allowed
                    await repo.upsert(
                        target_id, scan_id, result.hostname,
                        sorted(result.sources), result.ips, in_scope,
                    )
            live = sum(1 for r in results if r.ips)
            typer.echo(f"{root}: {len(results)} candidate(s), {live} resolving.")
            total += len(results)

        async with session_scope(session_factory) as session:
            candidates = await SubdomainRepository(session).list_for_target(target_id)
        typer.echo(f"\n{total} found this run; {len(candidates)} stored for this target:")
        for c in candidates:
            ips = ",".join(c.resolved_ips) if c.resolved_ips else "no DNS answer"
            scope_flag = "in scope" if c.in_scope else "NOT in scope"
            typer.echo(f"  {c.hostname:40s} {c.status:9s} {scope_flag:13s} {ips}  [{'+'.join(c.sources)}]")
        typer.echo(
            "\nNone of these are scanned. To review: scan subdomains-review "
            f"{scan_id} HOST... --approve|--reject --config {config}"
        )

    asyncio.run(_run())


@scan_app.command("subdomains-review")
def scan_subdomains_review(
    scan_id: str,
    hosts: Annotated[list[str], typer.Argument(help="Candidate hostname(s) to mark.")],
    config: str = typer.Option(..., "--config", "-c"),
    approve: bool = typer.Option(True, "--approve/--reject"),
) -> None:
    """Record your decision on discovered subdomains.

    Approving does NOT change scope. It prints the `target.scope.allow` lines to add
    to your config; only after you add them will any scanner touch those hosts."""
    cfg = _load_config(config)
    configure_logging(cfg.log_level)
    status = "approved" if approve else "rejected"

    async def _run() -> None:
        engine = get_engine(cfg.storage_path)
        await init_db(engine)
        session_factory = make_session_factory(engine)
        changed: list[str] = []
        async with session_scope(session_factory) as session:
            scan_record = await ScanRepository(session).get(scan_id)
            if scan_record is None:
                typer.echo(f"No such scan: {scan_id}", err=True)
                raise typer.Exit(code=1)
            repo = SubdomainRepository(session)
            for host in hosts:
                if await repo.set_status(scan_record.target_id, host, status):
                    changed.append(host.lower())
                else:
                    typer.echo(f"  [!] not a stored candidate: {host}", err=True)
        typer.echo(f"Marked {len(changed)} host(s) {status}.")
        if approve and changed:
            typer.echo("\nTo make them scannable, add to target.scope.allow in your config:")
            for host in changed:
                typer.echo(f'    - "{host}"')

    asyncio.run(_run())


@tools_app.command("list")
def tools_list() -> None:
    """Phase 5 — Tool Orchestration: show every registered external tool adapter,
    whether its binary is currently available on PATH, and its detected version.
    Does not run any tool — purely an availability/version report (see
    docs/architecture.md §48, tool version tracking)."""

    async def _run() -> None:
        registry = build_default_registry()
        report = await registry.availability_report()
        for tool_name, info in report.items():
            status = "available" if info["available"] else "NOT FOUND on PATH"
            version = info["version"] or "-"
            line = f"{tool_name:12s} {status:20s} version={version}"
            if tool_name == "httpx" and info["available"] and info["version"] is None:
                line += (
                    "  [!] found an 'httpx' binary but couldn't read its version — "
                    "this is often the Python httpx package's own CLI shadowing "
                    "ProjectDiscovery's httpx on PATH. See docs/tools.md."
                )
            typer.echo(line)

    asyncio.run(_run())


@app.command("dashboard")
def dashboard(
    config: str = typer.Option(..., "--config", "-c"),
    host: str = typer.Option(
        "127.0.0.1", help="Bind address. Do NOT use 0.0.0.0 — this server has no authentication."
    ),
    port: int = typer.Option(8000, help="Port to listen on."),
) -> None:
    """Phase 11 — Dashboard: launches a local, read-only web UI over the scan
    database (scan status, attack surface, findings, AI reasoning). Every mutation
    still happens exclusively through `scan ...` CLI commands — this only ever
    reads.

    SECURITY: no authentication. Binds to 127.0.0.1 by default; do not change this
    to 0.0.0.0 or otherwise expose it beyond localhost without adding
    authentication first (see docs/dashboard.md)."""
    cfg = _load_config(config)
    configure_logging(cfg.log_level)

    from app.dashboard.app import DashboardUnavailable, create_dashboard_app

    try:
        dashboard_app = create_dashboard_app(cfg.storage_path)
    except DashboardUnavailable as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1) from None

    if host not in ("127.0.0.1", "localhost"):
        typer.echo(
            f"[!] Binding to {host!r} — this dashboard has NO AUTHENTICATION. "
            "Only do this if you understand the exposure.",
            err=True,
        )

    import uvicorn

    typer.echo(f"SENTINEL dashboard running at http://{host}:{port}")
    uvicorn.run(dashboard_app, host=host, port=port, log_level="warning")


@benchmark_app.command("score")
def benchmark_score(
    scan_id: str,
    truth: str = typer.Option(..., "--truth", help="Ground-truth YAML (see benchmarks/truth/)."),
    storage_path: str = typer.Option("sentinel.db", "--storage-path", help="SQLite DB the scan used."),
    json_out: str = typer.Option("", "--json", help="Also write the full result as JSON."),
    markdown_out: str = typer.Option("", "--markdown", help="Also write the table as Markdown."),
    min_recall: float = typer.Option(0.0, "--min-recall", help="Exit 1 if recall is below this (0-1). For CI."),
    max_false_positives: int = typer.Option(-1, "--max-false-positives", help="Exit 1 if more FPs than this. -1 = no limit."),
) -> None:
    """Score a finished scan against a ground-truth file: recall, precision, per-class
    detection, and exactly which known vulnerabilities were missed.

    Run the scan first (e.g. `scan quickstart URL --mode active`), then pass its scan
    ID here. Reads findings only; changes nothing."""
    try:
        ground_truth = load_truth(truth)
    except TruthError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=2) from None

    async def _load() -> list[FindingView] | None:
        engine = get_engine(storage_path)
        await init_db(engine)
        factory = make_session_factory(engine)
        try:
            async with session_scope(factory) as session:
                if await ScanRepository(session).get(scan_id) is None:
                    return None
                rows = await FindingsRepository(session).list_findings_for_scan(scan_id)
                return [
                    FindingView(
                        vulnerability_class=r.vulnerability_class,
                        matched_endpoint=r.matched_endpoint,
                        severity=r.severity,
                        title=r.title,
                        verification_status=r.verification_status,
                    )
                    for r in rows
                ]
        finally:
            await engine.dispose()

    views = asyncio.run(_load())
    if views is None:
        typer.echo(f"No such scan in {storage_path}: {scan_id}", err=True)
        raise typer.Exit(code=2)

    result = score_benchmark(ground_truth, views)
    markdown = render_markdown(result)
    typer.echo(markdown)
    if markdown_out:
        Path(markdown_out).write_text(markdown)
    if json_out:
        import json as _json

        Path(json_out).write_text(_json.dumps(result.to_dict(), indent=2))

    failed = False
    if result.recall < min_recall:
        typer.echo(f"FAIL: recall {result.recall:.2f} < required {min_recall:.2f}", err=True)
        failed = True
    if max_false_positives >= 0 and len(result.false_positives) > max_false_positives:
        typer.echo(
            f"FAIL: {len(result.false_positives)} false positive(s) > allowed {max_false_positives}",
            err=True,
        )
        failed = True
    if failed:
        raise typer.Exit(code=1)


@oob_app.command("listen")
def oob_listen(
    host: str = typer.Option("0.0.0.0", help="Bind address. Must be reachable from the TARGET, not just SENTINEL."),
    port: int = typer.Option(8888, help="Port to listen on."),
    storage_path: str = typer.Option(..., "--storage-path", help="Same storage_path your scan's config uses."),
) -> None:
    """OOB callback system: runs a standalone listener that logs any
    inbound HTTP request whose path matches /oob/<correlation_id>. Run this in
    its own terminal/session BEFORE starting a scan with target.oob.enabled set —
    it must stay running for the duration of any OOB-confirmed check.

    SECURITY: no authentication on this listener — the correlation ID in the URL
    path is the only thing preventing unrelated traffic from being misattributed.
    It must be reachable from the TARGET application; for a remote target that
    means a real public IP/hostname, which SENTINEL does not provision for you."""
    configure_logging("INFO")
    listener = OOBListener(host, port, storage_path)
    typer.echo(f"OOB listener running at http://{host}:{port} (storage: {storage_path})")
    typer.echo("Waiting for callbacks matching /oob/<correlation_id> ... (Ctrl+C to stop)")
    asyncio.run(listener.serve_forever())

if __name__ == "__main__":
    app()
