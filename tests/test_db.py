"""Regression tests for app/storage/db.py's get_engine().

The real thing being pinned here is NOT directly observable as a pytest
assertion — it's the absence of a PytestUnhandledThreadExceptionWarning
("RuntimeError('Event loop is closed')") that aiosqlite's background
connection-worker thread could raise with a pooled engine when a test's event
loop closed while that thread was still mid-cleanup (see get_engine()'s
docstring for the full explanation). NullPool fixes this by never keeping a
connection alive between uses in the first place.

What these tests DO assert directly: that switching to NullPool doesn't
regress ordinary behavior — writes in one session are visible in a later
session against the same engine/file, which is the one way NullPool's
"fresh connection per checkout" behavior could plausibly break something if
misapplied (e.g. against a `:memory:` database, which this codebase never
uses — every engine here points at a real file path, so a fresh connection
per checkout still sees the same on-disk data).
"""

from __future__ import annotations

from pathlib import Path

import pytest
from sqlalchemy.pool import NullPool

from app.storage.db import get_engine, init_db, make_session_factory, session_scope
from app.storage.repository import TargetRepository


def test_get_engine_uses_null_pool(tmp_path: Path):
    engine = get_engine(str(tmp_path / "test.db"))
    assert isinstance(engine.pool, NullPool)


@pytest.mark.asyncio
async def test_write_in_one_session_visible_in_another(tmp_path: Path):
    """The behavior-preserving check: NullPool gives every session a fresh
    underlying connection, but against a real file (never ':memory:' in this
    codebase) that must still mean the same durable data, not an empty
    database each time."""
    db_path = tmp_path / "test.db"
    engine = get_engine(str(db_path))
    await init_db(engine)
    session_factory = make_session_factory(engine)

    async with session_scope(session_factory) as session:
        await TargetRepository(session).create(
            "null-pool-roundtrip-target", {"allow": ["app.example.com"], "deny": []}
        )

    async with session_scope(session_factory) as session:
        found = await TargetRepository(session).get_by_name("null-pool-roundtrip-target")

    await engine.dispose()

    assert found is not None
    assert found.name == "null-pool-roundtrip-target"


@pytest.mark.asyncio
async def test_engine_dispose_does_not_raise(tmp_path: Path):
    engine = get_engine(str(tmp_path / "test.db"))
    await init_db(engine)
    await engine.dispose()  # must not raise, with or without prior activity
