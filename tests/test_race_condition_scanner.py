import httpx
import pytest

from app.core.http_client import SentinelHTTPClient
from app.core.rate_limiter import RateLimiter
from app.scanners.base import RaceConditionConfig, ScanTarget
from app.scanners.race_condition import RaceConditionScanner
from app.scope.engine import ScopeEngine


def _client(handler):
    scope = ScopeEngine(allow=["app.example.com"])
    rate_limiter = RateLimiter(requests_per_second=1000, concurrency=10, max_requests=1000)
    return SentinelHTTPClient(scope=scope, rate_limiter=rate_limiter, transport=httpx.MockTransport(handler))


@pytest.mark.asyncio
async def test_no_findings_when_not_on_allowlist():
    scanner = RaceConditionScanner()
    target = ScanTarget(url="https://app.example.com/redeem", method="POST", race_condition_config=None)
    findings = await scanner.scan(target, http_client=None)
    assert findings == []


@pytest.mark.asyncio
async def test_flags_more_successes_than_expected():
    def handler(request):
        # Vulnerable: every concurrent request succeeds, no server-side locking.
        return httpx.Response(200, content=b"redeemed")

    async with _client(handler) as client:
        scanner = RaceConditionScanner()
        target = ScanTarget(
            url="https://app.example.com/redeem",
            method="POST",
            race_condition_config=RaceConditionConfig(concurrency=5, max_expected_successes=1),
        )
        findings = await scanner.scan(target, client)

    assert len(findings) == 1
    assert findings[0].metadata["success_count"] == 5
    assert findings[0].metadata["max_expected_successes"] == 1
    assert findings[0].metadata["confidence"] == "low"
    assert findings[0].severity == "high"


@pytest.mark.asyncio
async def test_no_finding_when_within_expected_bound():
    call_count = {"n": 0}

    def handler(request):
        call_count["n"] += 1
        # Correctly serialized: only the first request succeeds.
        if call_count["n"] == 1:
            return httpx.Response(200, content=b"redeemed")
        return httpx.Response(409, content=b"already redeemed")

    async with _client(handler) as client:
        scanner = RaceConditionScanner()
        target = ScanTarget(
            url="https://app.example.com/redeem",
            method="POST",
            race_condition_config=RaceConditionConfig(concurrency=5, max_expected_successes=1),
        )
        findings = await scanner.scan(target, client)

    assert findings == []  # this is the correctly-serialized, non-vulnerable case


@pytest.mark.asyncio
async def test_no_finding_when_all_requests_fail():
    def handler(request):
        return httpx.Response(500, content=b"error")

    async with _client(handler) as client:
        scanner = RaceConditionScanner()
        target = ScanTarget(
            url="https://app.example.com/redeem",
            method="POST",
            race_condition_config=RaceConditionConfig(concurrency=5, max_expected_successes=1),
        )
        findings = await scanner.scan(target, client)

    assert findings == []
