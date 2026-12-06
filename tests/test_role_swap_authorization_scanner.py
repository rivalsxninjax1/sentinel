import httpx
import pytest

from app.core.auth_context import AuthenticationContext
from app.core.http_client import SentinelHTTPClient
from app.core.rate_limiter import RateLimiter
from app.scanners.base import ScanTarget
from app.scanners.role_swap_authorization import RoleSwapAuthorizationScanner
from app.scope.engine import ScopeEngine


def _client(handler):
    scope = ScopeEngine(allow=["app.example.com"])
    rate_limiter = RateLimiter(requests_per_second=1000, concurrency=5, max_requests=1000)
    return SentinelHTTPClient(scope=scope, rate_limiter=rate_limiter, transport=httpx.MockTransport(handler))


@pytest.mark.asyncio
async def test_no_findings_without_parameter():
    scanner = RoleSwapAuthorizationScanner()
    target = ScanTarget(url="https://app.example.com/accounts?id=123", auth_contexts=[])
    findings = await scanner.scan(target, http_client=None)
    assert findings == []


@pytest.mark.asyncio
async def test_no_findings_when_parameter_not_in_query_location():
    ctx_a = AuthenticationContext("user_a", "header", "Authorization", "SENTINEL_TEST_A", owned_id="123")
    ctx_b = AuthenticationContext("user_b", "header", "Authorization", "SENTINEL_TEST_B", owned_id="456")
    scanner = RoleSwapAuthorizationScanner()
    target = ScanTarget(
        url="https://app.example.com/accounts",
        parameter_name="id",
        parameter_location="form",
        auth_contexts=[ctx_a, ctx_b],
    )
    findings = await scanner.scan(target, http_client=None)
    assert findings == []


@pytest.mark.asyncio
async def test_no_findings_without_two_identities_declaring_owned_id():
    ctx_a = AuthenticationContext("user_a", "header", "Authorization", "SENTINEL_TEST_A", owned_id="123")
    ctx_b = AuthenticationContext("user_b", "header", "Authorization", "SENTINEL_TEST_B")  # no owned_id
    scanner = RoleSwapAuthorizationScanner()
    target = ScanTarget(
        url="https://app.example.com/accounts?id=123",
        parameter_name="id",
        parameter_location="query",
        auth_contexts=[ctx_a, ctx_b],
    )
    findings = await scanner.scan(target, http_client=None)
    assert findings == []


@pytest.mark.asyncio
async def test_no_findings_when_parameter_value_matches_no_known_identity():
    ctx_a = AuthenticationContext("user_a", "header", "Authorization", "SENTINEL_TEST_A", owned_id="123")
    ctx_b = AuthenticationContext("user_b", "header", "Authorization", "SENTINEL_TEST_B", owned_id="456")
    scanner = RoleSwapAuthorizationScanner()
    target = ScanTarget(
        url="https://app.example.com/accounts?id=999",  # not user_a's or user_b's
        parameter_name="id",
        parameter_location="query",
        auth_contexts=[ctx_a, ctx_b],
    )
    findings = await scanner.scan(target, http_client=None)
    assert findings == []


@pytest.mark.asyncio
async def test_flags_cross_identity_access_to_owned_object(monkeypatch):
    monkeypatch.setenv("SENTINEL_TEST_A", "token-a")
    monkeypatch.setenv("SENTINEL_TEST_B", "token-b")

    def handler(request):
        auth = request.headers.get("authorization", "")
        # Vulnerable app: ANY valid token can read account 123, regardless of owner.
        if auth in ("token-a", "token-b"):
            return httpx.Response(200, content=b'{"account_id": 123, "balance": 500}')
        return httpx.Response(401)

    ctx_a = AuthenticationContext("user_a", "header", "Authorization", "SENTINEL_TEST_A", owned_id="123")
    ctx_b = AuthenticationContext("user_b", "header", "Authorization", "SENTINEL_TEST_B", owned_id="456")

    async with _client(handler) as client:
        scanner = RoleSwapAuthorizationScanner()
        target = ScanTarget(
            url="https://app.example.com/accounts?id=123",
            method="GET",
            parameter_name="id",
            parameter_location="query",
            auth_contexts=[ctx_a, ctx_b],
        )
        findings = await scanner.scan(target, client)

    assert len(findings) == 1
    assert findings[0].metadata["owner_identity"] == "user_a"
    assert findings[0].metadata["accessing_identity"] == "user_b"
    assert findings[0].metadata["owned_id"] == "123"
    assert findings[0].metadata["confidence"] == "medium"
    assert findings[0].severity == "high"


@pytest.mark.asyncio
async def test_no_finding_when_other_identity_properly_denied(monkeypatch):
    monkeypatch.setenv("SENTINEL_TEST_A", "token-a")
    monkeypatch.setenv("SENTINEL_TEST_B", "token-b")

    def handler(request):
        auth = request.headers.get("authorization", "")
        if auth == "token-a":
            return httpx.Response(200, content=b'{"account_id": 123}')
        if auth == "token-b":
            return httpx.Response(403, content=b"forbidden")
        return httpx.Response(401)

    ctx_a = AuthenticationContext("user_a", "header", "Authorization", "SENTINEL_TEST_A", owned_id="123")
    ctx_b = AuthenticationContext("user_b", "header", "Authorization", "SENTINEL_TEST_B", owned_id="456")

    async with _client(handler) as client:
        scanner = RoleSwapAuthorizationScanner()
        target = ScanTarget(
            url="https://app.example.com/accounts?id=123",
            method="GET",
            parameter_name="id",
            parameter_location="query",
            auth_contexts=[ctx_a, ctx_b],
        )
        findings = await scanner.scan(target, client)

    assert findings == []  # correctly enforced authorization — the expected case


@pytest.mark.asyncio
async def test_no_finding_when_owner_baseline_itself_fails(monkeypatch):
    monkeypatch.setenv("SENTINEL_TEST_A", "token-a")
    monkeypatch.setenv("SENTINEL_TEST_B", "token-b")

    def handler(request):
        return httpx.Response(500, content=b"error")

    ctx_a = AuthenticationContext("user_a", "header", "Authorization", "SENTINEL_TEST_A", owned_id="123")
    ctx_b = AuthenticationContext("user_b", "header", "Authorization", "SENTINEL_TEST_B", owned_id="456")

    async with _client(handler) as client:
        scanner = RoleSwapAuthorizationScanner()
        target = ScanTarget(
            url="https://app.example.com/accounts?id=123",
            method="GET",
            parameter_name="id",
            parameter_location="query",
            auth_contexts=[ctx_a, ctx_b],
        )
        findings = await scanner.scan(target, client)

    assert findings == []
