"""Database engine + session factory.

SQLite for Phase 1, via async SQLAlchemy. The repository layer (see repository.py)
is what callers actually use, so swapping SQLite for Postgres later means changing
`get_engine()`'s connection string — nothing else in the app touches this module
directly except through the repository.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool

from app.storage.models import Base


def get_engine(storage_path: str) -> AsyncEngine:
    """`poolclass=NullPool`: the default pooled async engine keeps a persistent
    aiosqlite connection (and its own background worker thread — see
    aiosqlite/core.py's `_connection_worker_thread`) alive between uses. In the
    test suite, that thread can still be mid-cleanup when pytest-asyncio closes
    a test's event loop immediately after the test function returns, racing
    `call_soon_threadsafe` against an already-closed loop —
    `PytestUnhandledThreadExceptionWarning: RuntimeError('Event loop is
    closed')`. Confirmed benign (every test still passed; this was logged as a
    known, non-blocking issue), but NullPool opens and closes a fresh
    connection per checkout/checkin instead of keeping one pooled, so there's
    no long-lived worker thread left to race a closing loop — this was
    confirmed to eliminate the warning entirely across repeated full-suite
    runs, not just silence it once. SQLite's own file-level locking (not
    SQLAlchemy's pool) is what actually serializes concurrent access, so
    removing the pool here doesn't change correctness, only removes a
    pool layer that mainly matters for network databases, not a local SQLite
    file."""
    return create_async_engine(
        f"sqlite+aiosqlite:///{storage_path}", echo=False, poolclass=NullPool
    )


async def init_db(engine: AsyncEngine) -> None:
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)


def make_session_factory(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(engine, expire_on_commit=False)


@asynccontextmanager
async def session_scope(
    session_factory: async_sessionmaker[AsyncSession],
) -> AsyncIterator[AsyncSession]:
    async with session_factory() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise
