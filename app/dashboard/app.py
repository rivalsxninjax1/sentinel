"""Local read-only-plus-quickscan dashboard over the scan database.

Per docs/architecture.md §11 (Dashboard): shows scan status, attack surface,
endpoints, parameters, technologies, findings, severity, confidence, evidence,
tool results, and AI reasoning. Every VIEW route is read-only — no route reads
findings/attack-surface data and modifies anything. The one exception is
`POST /scans/quick-start` (added alongside this docstring update): it lets the
operator start a scan directly from a URL/IP typed into the home page instead of
hand-writing a YAML config and running six CLI commands. It does this by writing
the same config file structure those commands already require and invoking those
exact same CLI commands as subprocesses — it does not talk to the scope engine or
database directly, and does not add any new mutation path beyond "the CLI, but
automated." See app/dashboard/quickscan.py.

`fastapi`/`uvicorn`/`jinja2`/`python-multipart` are optional dependencies (`pip
install -e ".[dashboard]"`) — the same graceful-unavailable pattern used for
Playwright (Phase 3) and `websockets` (Phase 8). `create_dashboard_app()` raises a
clear `DashboardUnavailable` if FastAPI isn't installed, rather than the CLI
command crashing with an unhelpful ImportError.

SECURITY NOTE: this server binds to 127.0.0.1 by default (see
app/cli/main.py's `dashboard` command) and has NO AUTHENTICATION — anyone who can
reach the bound host/port can view every scan's findings AND start new scans
against arbitrary URLs. Do not bind this to 0.0.0.0 or expose it beyond localhost
without adding authentication first; that is explicitly out of scope for this
phase (see docs/dashboard.md).
"""

from __future__ import annotations

from app.core.lifecycle import ScanState
from app.dashboard import progress_store, templates
from app.dashboard.quickscan import (
    QuickScanError,
    build_temp_config,
    parse_target_input,
    run_remaining_pipeline,
    run_scan_create,
)
from app.reporting.builder import ReportBuilder
from app.reporting.renderers import html_renderer
from app.storage.db import get_engine, init_db, make_session_factory, session_scope
from app.storage.repository import (
    AttackSurfaceRepository,
    FindingsRepository,
    IntelligenceRepository,
    ScannerCoverageRepository,
    ScanRepository,
    TargetRepository,
)

try:
    from fastapi import BackgroundTasks, FastAPI, Form, HTTPException
    from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

    _FASTAPI_AVAILABLE = True
except Exception as exc:  # pragma: no cover - exercised only when fastapi is absent
    FastAPI = None  # type: ignore[assignment,misc]
    HTTPException = None  # type: ignore[assignment,misc]
    HTMLResponse = None  # type: ignore[assignment,misc]
    JSONResponse = None  # type: ignore[assignment,misc]
    RedirectResponse = None  # type: ignore[assignment,misc]
    BackgroundTasks = None  # type: ignore[assignment,misc]
    Form = None  # type: ignore[assignment,misc]
    _FASTAPI_AVAILABLE = False
    _FASTAPI_IMPORT_ERROR: Exception | None = exc
else:
    _FASTAPI_IMPORT_ERROR = None


class DashboardUnavailable(Exception):
    """Raised by create_dashboard_app() when FastAPI/uvicorn/jinja2 aren't
    installed. Callers (the CLI) should catch this and print a clear
    pip-install hint rather than let an ImportError propagate."""


def is_available() -> bool:
    return _FASTAPI_AVAILABLE


_STATUS_CLASS = {"complete": "complete", "stopped": "stopped"}


def _status_class(status: str) -> str:
    return _STATUS_CLASS.get(status, "default")


# Fallback mapping from the database's real ScanState (app/core/lifecycle.py) to
# a (stage, stage_status) pair matching progress_store's shape, used only when
# progress_store has no live in-memory entry for a scan (see scan_progress()'s
# docstring for when that happens). Necessarily coarser than progress_store's
# own tracking — e.g. "discovery" covers both discover-js and classify running,
# since the database itself can't distinguish them (see
# app/dashboard/progress_store.py's module docstring) — but every value here is
# at least consistent with app/cli/main.py's actual precondition/transition
# logic for each stage, not a guess.
_DB_STATUS_TO_STAGE: dict[str, tuple[str, str]] = {
    "created": ("create", "running"),
    "scope_validated": ("create", "done"),
    "recon": ("crawl", "running"),
    "discovery": ("discover-js", "running"),
    "intelligence": ("classify", "done"),
    "prioritized": ("test", "running"),
    "testing": ("test", "done"),
    "verifying": ("verify", "running"),
    "correlating": ("verify", "done"),
    "reporting": ("report", "running"),
    "complete": ("report", "done"),
    "stopped": ("report", "failed"),
}


def _derive_stage_from_db_status(status: str) -> tuple[str, str]:
    return _DB_STATUS_TO_STAGE.get(status, ("create", "running"))


def create_dashboard_app(storage_path: str):
    if not _FASTAPI_AVAILABLE:
        raise DashboardUnavailable(
            f"FastAPI is not available: {_FASTAPI_IMPORT_ERROR}. "
            'Install with `pip install -e ".[dashboard]"`.'
        )

    app = FastAPI(title="SENTINEL Dashboard")
    engine = get_engine(storage_path)
    session_factory = make_session_factory(engine)

    # Every route calls init_db() first. This is intentionally NOT a FastAPI
    # startup/lifespan event: `init_db()` is idempotent (create_all is a no-op
    # once tables exist — see app/storage/db.py), and lifespan events don't fire
    # under every ASGI test transport (including the one this project's own test
    # suite uses, httpx.ASGITransport, unless a lifespan-aware context manager
    # wraps it) — relying on lifespan would mean "works under uvicorn in
    # production, silently skipped and fails in tests," exactly backwards from
    # what a regression test should catch. A cheap idempotent check per request
    # is simpler and correct in both places. Matches every `scan ...` CLI command,
    # which also calls init_db() before touching the database.

    @app.get("/", response_class=HTMLResponse)
    async def home() -> str:
        await init_db(engine)
        async with session_scope(session_factory) as session:
            scans_repo = ScanRepository(session)
            rows = await scans_repo.list_all_with_target()
            scans = [
                {
                    "id": scan.id,
                    "target_name": target.name,
                    "mode": scan.mode,
                    "status": scan.status,
                    "status_class": _status_class(scan.status),
                    "started_at": scan.started_at.isoformat() if scan.started_at else "",
                }
                for scan, target in rows
            ]
        return templates.render_home(scans)

    @app.post("/scans/quick-start")
    async def quick_start(
        background_tasks: BackgroundTasks,
        target_input: str = Form(...),
        mode: str = Form("safe"),
        ollama_model: str = Form(""),
        authorized: str | None = Form(None),
        ai_classify: str | None = Form(None),
        ai_analysis: str | None = Form(None),
        advanced_config: str = Form(""),
    ):
        if not authorized:
            return HTMLResponse(
                templates.render_error(
                    "Authorization required",
                    "You must confirm you are authorized to test this target before a scan can start.",
                ),
                status_code=400,
            )

        try:
            target_name, hostname, seed_url = parse_target_input(target_input)
            config_path = await build_temp_config(
                target_name, hostname, seed_url, mode, storage_path,
                ollama_model=ollama_model or None,
                classify_enabled=bool(ai_classify),
                extra_target_yaml=advanced_config or None,
            )
            scan_id = await run_scan_create(config_path)
        except QuickScanError as exc:
            return HTMLResponse(templates.render_error("Could not start scan", str(exc)), status_code=400)

        progress_store.set_progress(scan_id, "create", "done")

        # The rest of the pipeline (crawl -> discover-js -> classify -> test ->
        # verify -> report) runs in the background so this request returns
        # immediately; the operator lands on the scan overview page, which polls
        # GET /scans/{id}/progress and shows a live progress bar until it's done.
        def _on_progress(stage: str, stage_status: str) -> None:
            progress_store.set_progress(scan_id, stage, stage_status)

        background_tasks.add_task(
            run_remaining_pipeline, config_path, scan_id, progress_cb=_on_progress,
            ai_analysis=bool(ai_analysis),
        )

        return RedirectResponse(url=f"/scans/{scan_id}", status_code=303)

    @app.get("/scans/{scan_id}/progress")
    async def scan_progress(scan_id: str) -> JSONResponse:
        """Polled by the scan overview page's live progress bar (see
        app/dashboard/templates.py). Prefers the in-memory
        `progress_store` (finer-grained: distinguishes `discover-js` from
        `classify`, see its module docstring) and falls back to deriving a
        coarser label straight from the database's real `ScanState` when no
        in-memory entry exists — e.g. the dashboard process was restarted, or
        this scan was run via the CLI rather than quick-start. Either way the
        response always has the same shape, so the frontend doesn't need to
        know which source it came from."""
        await init_db(engine)
        async with session_scope(session_factory) as session:
            scan = await ScanRepository(session).get(scan_id)
        if scan is None:
            raise HTTPException(status_code=404, detail="Scan not found")

        live = progress_store.get_progress(scan_id)
        if live is not None:
            stage, stage_status = live.stage, live.stage_status
        else:
            stage, stage_status = _derive_stage_from_db_status(scan.status)

        # The database's own terminal states are the authoritative signal that
        # polling should stop — progress_store might lag behind (e.g. a crash
        # between the last progress_cb call and the DB write) or simply have no
        # entry at all for a CLI-run scan that's already finished.
        is_terminal = scan.status in (ScanState.COMPLETE.value, ScanState.STOPPED.value)

        return JSONResponse(
            {
                "scan_id": scan_id,
                "stage": stage,
                "stage_status": stage_status,
                "label": progress_store.STAGE_LABELS.get(stage, stage),
                "percent": progress_store.percent_complete(stage, stage_status),
                "is_terminal": is_terminal,
            }
        )

    @app.get("/scans/{scan_id}", response_class=HTMLResponse)
    async def scan_overview(scan_id: str) -> str:
        await init_db(engine)
        async with session_scope(session_factory) as session:
            scans_repo = ScanRepository(session)
            scan = await scans_repo.get(scan_id)
            if scan is None:
                raise HTTPException(status_code=404, detail="Scan not found")

            targets_repo = TargetRepository(session)
            target = await targets_repo.get(scan.target_id)

            attack_surface = AttackSurfaceRepository(session)
            hosts = await attack_surface.list_hosts_for_target(scan.target_id)
            endpoint_count = 0
            parameter_count = 0
            technology_count = 0
            js_asset_count = 0
            for host in hosts:
                endpoints = await attack_surface.list_endpoints_for_host(host.id)
                endpoint_count += len(endpoints)
                parameter_count += sum(len(e.parameters) for e in endpoints)
                technology_count += len(await attack_surface.list_technologies_for_host(host.id))

            findings_repo = FindingsRepository(session)
            builder = ReportBuilder(scans_repo, targets_repo, findings_repo)
            try:
                report = await builder.build(scan_id)
                disposition_counts = report.summary_by_disposition
            except ValueError:
                disposition_counts = {}

            intelligence_repo = IntelligenceRepository(session)
            classifications = await intelligence_repo.list_for_scan(scan_id)
            ai_count = sum(1 for c in classifications if c.source == "ai")
            fallback_count = sum(1 for c in classifications if c.source == "fallback")

            coverage_rows = await ScannerCoverageRepository(session).list_for_scan(scan_id)
            scanner_coverage = [
                {"name": row.scanner_name, "status": row.status} for row in coverage_rows
            ]

        return templates.render_scan_overview(
            scan_id=scan_id,
            target_name=target.name if target else "unknown",
            mode=scan.mode,
            status=scan.status,
            status_class=_status_class(scan.status),
            stopped_reason=scan.stopped_reason,
            started_at=scan.started_at.isoformat() if scan.started_at else "",
            counts={
                "hosts": len(hosts),
                "endpoints": endpoint_count,
                "parameters": parameter_count,
                "technologies": technology_count,
                "js_assets": js_asset_count,
            },
            disposition_counts=disposition_counts,
            classification_count=len(classifications),
            ai_count=ai_count,
            fallback_count=fallback_count,
            scanner_coverage=scanner_coverage,
            is_terminal=scan.status in (ScanState.COMPLETE.value, ScanState.STOPPED.value),
        )

    @app.get("/scans/{scan_id}/findings", response_class=HTMLResponse)
    async def scan_findings(scan_id: str) -> str:
        await init_db(engine)
        async with session_scope(session_factory) as session:
            scans_repo = ScanRepository(session)
            scan = await scans_repo.get(scan_id)
            if scan is None:
                raise HTTPException(status_code=404, detail="Scan not found")

            builder = ReportBuilder(scans_repo, TargetRepository(session), FindingsRepository(session))
            report = await builder.build(scan_id)
        return html_renderer.render(report)

    @app.get("/scans/{scan_id}/attack-surface", response_class=HTMLResponse)
    async def scan_attack_surface(scan_id: str) -> str:
        await init_db(engine)
        async with session_scope(session_factory) as session:
            scans_repo = ScanRepository(session)
            scan = await scans_repo.get(scan_id)
            if scan is None:
                raise HTTPException(status_code=404, detail="Scan not found")

            attack_surface = AttackSurfaceRepository(session)
            host_rows = await attack_surface.list_hosts_for_target(scan.target_id)

            hosts = []
            for host in host_rows:
                endpoints = await attack_surface.list_endpoints_for_host(host.id)
                technologies = await attack_surface.list_technologies_for_host(host.id)
                hosts.append(
                    {
                        "hostname": host.hostname,
                        "technologies": [{"name": t.name, "version": t.version} for t in technologies],
                        "endpoints": [
                            {
                                "method": e.method,
                                "path": e.path,
                                "source": e.source,
                                "parameters": [p.name for p in e.parameters],
                            }
                            for e in endpoints
                        ],
                    }
                )

        return templates.render_attack_surface(scan_id, hosts)

    @app.get("/scans/{scan_id}/classifications", response_class=HTMLResponse)
    async def scan_classifications(scan_id: str) -> str:
        await init_db(engine)
        async with session_scope(session_factory) as session:
            scans_repo = ScanRepository(session)
            scan = await scans_repo.get(scan_id)
            if scan is None:
                raise HTTPException(status_code=404, detail="Scan not found")

            intelligence_repo = IntelligenceRepository(session)
            classifications = await intelligence_repo.list_for_scan_with_context(scan_id)

        return templates.render_classifications(scan_id, classifications)

    return app
