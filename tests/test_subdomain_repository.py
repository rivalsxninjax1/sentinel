import pytest

from app.storage.db import get_engine, init_db, make_session_factory, session_scope
from app.storage.repository import ScanRepository, SubdomainRepository, TargetRepository


@pytest.fixture()
async def ids(tmp_path):
    engine = get_engine(str(tmp_path / "t.db"))
    await init_db(engine)
    factory = make_session_factory(engine)
    async with session_scope(factory) as session:
        target = await TargetRepository(session).create("t", {"allow": ["example.com"]})
        scan = await ScanRepository(session).create(target.id, "passive", {})
        ids = (target.id, scan.id)
    yield factory, ids
    await engine.dispose()


async def test_upsert_merges_sources_and_keeps_status(ids):
    factory, (target_id, scan_id) = ids
    async with session_scope(factory) as session:
        repo = SubdomainRepository(session)
        await repo.upsert(target_id, scan_id, "a.example.com", ["crt.sh"], [], False)
        assert await repo.set_status(target_id, "A.example.com", "approved")
    async with session_scope(factory) as session:
        repo = SubdomainRepository(session)
        await repo.upsert(target_id, scan_id, "a.example.com", ["dns_wordlist"], ["1.2.3.4"], True)
        rows = await repo.list_for_target(target_id)
    assert len(rows) == 1
    assert rows[0].sources == ["crt.sh", "dns_wordlist"]
    assert rows[0].resolved_ips == ["1.2.3.4"]
    assert rows[0].status == "approved"  # re-discovery never resets the decision
    assert rows[0].in_scope is True


async def test_set_status_unknown_host_and_invalid_status(ids):
    factory, (target_id, _) = ids
    async with session_scope(factory) as session:
        repo = SubdomainRepository(session)
        assert await repo.set_status(target_id, "nope.example.com", "approved") is False
        with pytest.raises(ValueError):
            await repo.set_status(target_id, "nope.example.com", "bogus")
