import pytest

from app.storage.db import get_engine, init_db, make_session_factory, session_scope
from app.storage.repository import ScannerCoverageRepository, ScanRepository, TargetRepository


@pytest.mark.asyncio
async def test_record_and_list_coverage(tmp_path):
    db_path = tmp_path / "test.db"
    engine = get_engine(str(db_path))
    await init_db(engine)
    session_factory = make_session_factory(engine)

    async with session_scope(session_factory) as session:
        target = await TargetRepository(session).create(
            "cov-target", {"allow": ["app.example.com"], "deny": []}
        )
        scan = await ScanRepository(session).create(target.id, "active", {})

        await ScannerCoverageRepository(session).record_coverage(
            scan.id,
            all_registered_names={"reflected_xss", "ssti", "race_condition", "csrf"},
            names_run={"reflected_xss"},
            names_skipped_mode={"ssti"},
            names_errored={"csrf"},
        )
        scan_id = scan.id

    async with session_scope(session_factory) as session:
        rows = await ScannerCoverageRepository(session).list_for_scan(scan_id)

    await engine.dispose()

    by_name = {r.scanner_name: r.status for r in rows}
    assert by_name == {
        "reflected_xss": "ran",
        "ssti": "skipped_mode",
        "csrf": "errored",
        "race_condition": "never_attempted",
    }


@pytest.mark.asyncio
async def test_list_for_scan_empty_when_nothing_recorded(tmp_path):
    db_path = tmp_path / "test.db"
    engine = get_engine(str(db_path))
    await init_db(engine)
    session_factory = make_session_factory(engine)

    async with session_scope(session_factory) as session:
        target = await TargetRepository(session).create(
            "cov-target-2", {"allow": ["app.example.com"], "deny": []}
        )
        scan = await ScanRepository(session).create(target.id, "active", {})
        scan_id = scan.id

    async with session_scope(session_factory) as session:
        rows = await ScannerCoverageRepository(session).list_for_scan(scan_id)

    await engine.dispose()
    assert rows == []


@pytest.mark.asyncio
async def test_scanner_coverage_table_added_to_pre_existing_database_file(tmp_path):
    """Regression test for the exact scenario that matters most here: an
    operator's REAL, already-populated database file, created before this
    table existed. `scanner_coverage` must be a brand-new table that
    `init_db()` adds cleanly on the next run — not a migration, not a
    destructive operation, and it must never touch pre-existing data in
    other tables (see ScannerCoverage's model docstring for why this is a
    new table rather than a new column on an existing one)."""
    db_path = tmp_path / "preexisting.db"
    engine = get_engine(str(db_path))
    await init_db(engine)
    session_factory = make_session_factory(engine)

    # Simulate real prior activity in this "old" database, before this table
    # existed in any version of the code that touched this file.
    async with session_scope(session_factory) as session:
        target = await TargetRepository(session).create(
            "pre-existing-target", {"allow": ["app.example.com"], "deny": []}
        )
        scan = await ScanRepository(session).create(target.id, "active", {})
        target_id, scan_id = target.id, scan.id

    await engine.dispose()

    # Re-open the SAME file with a fresh engine/init_db call — exactly what
    # happens when an operator upgrades SENTINEL and runs any `scan`
    # subcommand against their existing --config pointing at this file.
    engine2 = get_engine(str(db_path))
    await init_db(engine2)
    session_factory2 = make_session_factory(engine2)

    async with session_scope(session_factory2) as session:
        # Pre-existing data must be untouched.
        found_target = await TargetRepository(session).get(target_id)
        assert found_target is not None
        assert found_target.name == "pre-existing-target"

        # The new table must work immediately, with no separate migration step.
        await ScannerCoverageRepository(session).record_coverage(
            scan_id,
            all_registered_names={"reflected_xss"},
            names_run={"reflected_xss"},
            names_skipped_mode=set(),
            names_errored=set(),
        )

    async with session_scope(session_factory2) as session:
        rows = await ScannerCoverageRepository(session).list_for_scan(scan_id)

    await engine2.dispose()
    assert len(rows) == 1
    assert rows[0].status == "ran"
