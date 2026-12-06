import httpx
import pytest

from app.core.http_client import SentinelHTTPClient
from app.core.rate_limiter import RateLimiter
from app.scanners.base import ScanTarget
from app.scanners.information_exposure import InformationExposureScanner
from app.scope.engine import ScopeEngine


def _client(handler):
    scope = ScopeEngine(allow=["app.example.com"])
    rate_limiter = RateLimiter(requests_per_second=1000, concurrency=5, max_requests=1000)
    return SentinelHTTPClient(scope=scope, rate_limiter=rate_limiter, transport=httpx.MockTransport(handler))


@pytest.mark.asyncio
async def test_flags_exposed_sensitive_file():
    def handler(request):
        if str(request.url).endswith(".env"):
            return httpx.Response(200, content=b"DB_PASSWORD=secret")
        return httpx.Response(404, content=b"not found")

    async with _client(handler) as client:
        scanner = InformationExposureScanner()
        target = ScanTarget(url="https://app.example.com/")
        findings = await scanner.scan(target, client)

    assert len(findings) == 1
    assert ".env" in findings[0].title
    assert findings[0].severity == "medium"


@pytest.mark.asyncio
async def test_no_findings_when_everything_404s():
    def handler(request):
        return httpx.Response(404, content=b"not found")

    async with _client(handler) as client:
        scanner = InformationExposureScanner()
        target = ScanTarget(url="https://app.example.com/")
        findings = await scanner.scan(target, client)

    assert findings == []


@pytest.mark.asyncio
async def test_ignores_empty_200_response():
    def handler(request):
        return httpx.Response(200, content=b"")

    async with _client(handler) as client:
        scanner = InformationExposureScanner()
        target = ScanTarget(url="https://app.example.com/")
        findings = await scanner.scan(target, client)

    assert findings == []


@pytest.mark.asyncio
async def test_never_flags_benign_wellknown_security_txt():
    def handler(request):
        if "security.txt" in str(request.url):
            return httpx.Response(200, content=b"Contact: security@example.com")
        return httpx.Response(404, content=b"not found")

    async with _client(handler) as client:
        scanner = InformationExposureScanner()
        target = ScanTarget(url="https://app.example.com/")
        findings = await scanner.scan(target, client)

    assert findings == []


# --- soft-404 / catch-all page regression tests ---------------------------
# Real bug, found from a live scan report: a host (Netlify-hosted, SPA-style
# catch-all routing) returned HTTP 200 with the SAME page for every probed
# path, producing nine identical false-positive "exposed file" findings from
# one not-found page. These tests pin the fix.

@pytest.mark.asyncio
async def test_soft_404_catch_all_page_produces_no_findings():
    # Every path, including the scanner's own baseline probe, gets the exact
    # same 200 response — the signature of an SPA catch-all / soft-404 page.
    def handler(request):
        return httpx.Response(200, content=b"<html>Page not found</html>" + b"x" * 765)

    async with _client(handler) as client:
        scanner = InformationExposureScanner()
        target = ScanTarget(url="https://app.example.com/")
        findings = await scanner.scan(target, client)

    assert findings == []  # this is the exact bug pattern — must now be fully suppressed


@pytest.mark.asyncio
async def test_real_exposed_file_still_flagged_despite_soft_404_baseline():
    # The host ALSO has a soft-404 catch-all for most paths, but .env happens
    # to be a real, differently-sized exposed file. The baseline check must
    # not suppress genuinely different content.
    def handler(request):
        if str(request.url).endswith(".env"):
            return httpx.Response(200, content=b"DB_PASSWORD=supersecret123")
        return httpx.Response(200, content=b"<html>catch-all not-found page</html>")

    async with _client(handler) as client:
        scanner = InformationExposureScanner()
        target = ScanTarget(url="https://app.example.com/")
        findings = await scanner.scan(target, client)

    assert len(findings) == 1
    assert ".env" in findings[0].title


@pytest.mark.asyncio
async def test_preserves_non_standard_port_when_building_probe_urls():
    # Real bug found live: httpx.URL.host drops a non-default port, so probes
    # silently went to the wrong port entirely against any target like
    # https://app.example.com:8443/. Assert the actual requested URLs kept it.
    requested_urls = []

    def handler(request):
        requested_urls.append(str(request.url))
        return httpx.Response(404, content=b"not found")

    scope = ScopeEngine(allow=["app.example.com"])
    rate_limiter = RateLimiter(requests_per_second=1000, concurrency=5, max_requests=1000)
    async with SentinelHTTPClient(
        scope=scope, rate_limiter=rate_limiter, transport=httpx.MockTransport(handler)
    ) as client:
        scanner = InformationExposureScanner()
        target = ScanTarget(url="https://app.example.com:8443/")
        await scanner.scan(target, client)

    assert all(":8443" in url for url in requested_urls)


@pytest.mark.asyncio
async def test_proceeds_without_baseline_when_baseline_request_fails():
    # If the baseline probe itself errors, the scanner must still run (fail-open,
    # same as every other best-effort check in this codebase) rather than
    # silently producing zero findings or crashing.
    call_count = {"n": 0}

    def handler(request):
        call_count["n"] += 1
        if call_count["n"] == 1:
            raise httpx.ConnectError("simulated baseline failure")
        if str(request.url).endswith(".env"):
            return httpx.Response(200, content=b"DB_PASSWORD=secret")
        return httpx.Response(404, content=b"not found")

    async with _client(handler) as client:
        scanner = InformationExposureScanner()
        target = ScanTarget(url="https://app.example.com/")
        findings = await scanner.scan(target, client)

    assert len(findings) == 1
    assert ".env" in findings[0].title
