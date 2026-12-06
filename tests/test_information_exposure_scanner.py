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


_PROM = b"# HELP process_cpu_seconds_total CPU time\n# TYPE process_cpu_seconds_total counter\nprocess_cpu_seconds_total 1.2\n"


async def _scan(handler):
    async with _client(handler) as client:
        return await InformationExposureScanner().scan(ScanTarget(url="https://app.example.com/"), client)


@pytest.mark.asyncio
async def test_prometheus_metrics_endpoint_flagged_with_high_confidence():
    def handler(request):
        if request.url.path == "/metrics":
            return httpx.Response(200, content=_PROM, headers={"Content-Type": "text/plain"})
        return httpx.Response(404, content=b"nope")

    findings = await _scan(handler)
    assert len(findings) == 1
    assert "Prometheus" in findings[0].title
    assert findings[0].metadata["confidence"] == "high"
    assert findings[0].metadata["check"] == "content_signature"


@pytest.mark.asyncio
async def test_catch_all_spa_page_produces_no_signature_or_listing_findings():
    """The soft-404 regression, extended: a page that returns the same HTML for every
    path must not trigger the new content-validated checks."""
    page = b"<html><body><app-root></app-root></body></html>"

    def handler(request):
        return httpx.Response(200, content=page, headers={"Content-Type": "text/html"})

    assert await _scan(handler) == []


@pytest.mark.asyncio
async def test_metrics_like_path_without_signature_not_flagged():
    def handler(request):
        if request.url.path == "/metrics":
            return httpx.Response(200, content=b"<html>Our metrics dashboard</html>")
        return httpx.Response(404, content=b"nope")

    assert await _scan(handler) == []


@pytest.mark.asyncio
async def test_apache_style_directory_listing_flagged():
    def handler(request):
        if request.url.path == "/backup":
            return httpx.Response(200, content=b"<html><title>Index of /backup</title></html>")
        return httpx.Response(404, content=b"nope")

    findings = await _scan(handler)
    assert [f.title for f in findings] == ["Directory listing enabled: /backup"]
    assert findings[0].metadata["check"] == "directory_listing"


@pytest.mark.asyncio
async def test_robots_txt_disallow_paths_are_probed_for_listings():
    def handler(request):
        if request.url.path == "/robots.txt":
            return httpx.Response(
                200, content=b"User-agent: *\nDisallow: /ftp\nDisallow: /*.json$\nDisallow: /a?b=1\n",
                headers={"Content-Type": "text/plain"},
            )
        if request.url.path == "/ftp":
            return httpx.Response(200, content=b"<html><title>listing directory /ftp</title></html>")
        return httpx.Response(404, content=b"nope")

    findings = await _scan(handler)
    assert [f.matched_endpoint for f in findings] == ["https://app.example.com/ftp"]


@pytest.mark.asyncio
async def test_html_robots_response_ignored_and_plain_page_not_a_listing():
    def handler(request):
        if request.url.path == "/robots.txt":
            return httpx.Response(200, content=b"<html>Disallow: /secret</html>",
                                  headers={"Content-Type": "text/html"})
        if request.url.path in ("/uploads", "/secret"):
            return httpx.Response(200, content=b"<html><h1>Upload your photos</h1></html>")
        return httpx.Response(404, content=b"nope")

    assert await _scan(handler) == []


@pytest.mark.asyncio
async def test_robots_paths_are_capped():
    disallows = "\n".join(f"Disallow: /dir{i}" for i in range(100))
    seen: list[str] = []

    def handler(request):
        seen.append(request.url.path)
        if request.url.path == "/robots.txt":
            return httpx.Response(200, content=disallows.encode(), headers={"Content-Type": "text/plain"})
        return httpx.Response(404, content=b"nope")

    await _scan(handler)
    assert len([p for p in seen if p.startswith("/dir")]) == 15


@pytest.mark.asyncio
async def test_actuator_env_flagged_high():
    def handler(request):
        if request.url.path == "/actuator/env":
            return httpx.Response(200, content=b'{"activeProfiles":[],"propertySources":[]}')
        return httpx.Response(404, content=b"nope")

    findings = await _scan(handler)
    assert len(findings) == 1 and findings[0].severity == "high"
