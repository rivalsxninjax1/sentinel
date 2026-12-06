# Testing Strategy

- Unit tests for all deterministic logic (scope engine, rate limiter, normalizers,
  confidence engine).
- Integration tests against the local vulnerable lab (`lab/`, Phase-appropriate).
- Every confirmed vulnerability class gets a regression test once implemented
  (`test_xss_reflection`, `test_idor_cross_user`, `test_false_positive_xss`, etc. — see
  governing spec §42).
- CI (`.github/workflows/`) runs lint + type-check + unit tests only — it does not run
  live scans against anything.

## Fixed: intermittent `PytestUnhandledThreadExceptionWarning` from aiosqlite

For a while, the suite could intermittently emit
`PytestUnhandledThreadExceptionWarning: RuntimeError('Event loop is closed')`
from aiosqlite's background connection-worker thread, without failing any
test. Root cause: `app/storage/db.py`'s `get_engine()` used SQLAlchemy's
default pooled async engine, which keeps a persistent aiosqlite connection —
and its own background worker thread — alive between uses; that thread could
still be mid-cleanup when pytest-asyncio closed a test's event loop
immediately after the test function returned, racing
`call_soon_threadsafe()` against an already-closed loop. Fixed by passing
`poolclass=NullPool`, so every checkout opens a fresh connection and every
checkin closes it immediately — no long-lived worker thread left to race a
closing loop. Confirmed fixed (not just less likely) across 8 repeated full
runs, including several with the warning explicitly promoted to a hard error
via `-W error::pytest.PytestUnhandledThreadExceptionWarning`. Safe because
every engine in this codebase points at a real file path, never `:memory:`
(`tests/test_db.py` pins this specifically — a write in one session is still
visible in a later session against the same engine, which is the one way
NullPool's "fresh connection per checkout" could plausibly regress something
if this codebase ever did use an in-memory database).
