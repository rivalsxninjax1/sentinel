"""Checks a small, fixed list of commonly-sensitive paths relative to the host root.

Deliberately bounded and non-exhaustive — this is NOT a content-discovery brute
force (that's ffuf's job, app/tools/ffuf.py, with an operator-supplied wordlist).
Requires SAFE mode: each request is benign (a plain GET), but probing for backup/
config files is still an active reconnaissance action, not purely passive.

SOFT-404 BASELINE CHECK (real bug found and fixed from live use): many hosts —
SPA catch-all routing, Netlify/Vercel-style static hosts, custom error pages —
return HTTP 200 with a real, non-empty body for literally ANY unmatched path,
including every path this scanner probes. Checking only `status == 200 and
len(content) > 0` against that kind of host flags every single sensitive path
as "exposed," all with identical evidence — nine false positives from one
catch-all page, confirmed from a real scan report. Before probing the fixed
path list, this scanner fetches ONE definitely-nonexistent path (a random
UUID-suffixed path no real deployment would ever serve) as a baseline; any
sensitive-path response whose (status_code, content length) exactly matches
that baseline is treated as the same catch-all page, not a real finding, and
is skipped. A genuinely exposed file (a real `.git/HEAD`, a real `.env`) has
real, path-specific content that essentially never happens to match a random
baseline path's length exactly, so this doesn't meaningfully risk suppressing
true positives. If the baseline request itself fails (network error, scope
violation), probing proceeds without a baseline comparison — same fail-open
behavior as every other best-effort check in this codebase; losing the
soft-404 filter is better than losing the scan.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Callable

import httpx

from app.core.http_client import SentinelHTTPClient
from app.scanners.base import DeterministicScanner, ScanTarget
from app.scope.engine import ScopeViolation
from app.tools.models import NormalizedFinding

_SENSITIVE_PATHS = [
    ".git/HEAD",
    ".env",
    ".DS_Store",
    "backup.zip",
    "backup.sql",
    "wp-config.php.bak",
    "config.php.bak",
    ".svn/entries",
    "web.config.bak",
    ".well-known/security.txt",  # informational only — presence is not a finding, see below
]

# Paths whose presence is normal/expected and should never be flagged even if found.
_BENIGN_PATHS = {".well-known/security.txt"}


def _has(*needles: str) -> Callable[[str], bool]:
    """Body must contain ALL needles (case-insensitive)."""
    lowered = [n.lower() for n in needles]
    return lambda body: all(n in body.lower() for n in lowered)


# Content-validated checks (added after benchmarking against OWASP Juice Shop showed an
# exposed Prometheus /metrics endpoint going unnoticed). Unlike _SENSITIVE_PATHS, a hit
# here requires a signature in the BODY, so a catch-all/soft-404 page can never match and
# confidence can be "high". (path, body signature, title, severity)
_SIGNATURE_CHECKS: list[tuple[str, Callable[[str], bool], str, str]] = [
    ("metrics", _has("# HELP ", "# TYPE "), "Prometheus metrics endpoint exposed", "medium"),
    ("actuator/prometheus", _has("# HELP ", "# TYPE "), "Prometheus metrics endpoint exposed", "medium"),
    ("actuator/env", _has("propertySources"), "Spring Boot actuator /env exposed", "high"),
    ("server-status", _has("Apache Server Status"), "Apache server-status page exposed", "medium"),
    ("phpinfo.php", _has("phpinfo()", "PHP Version"), "phpinfo() page exposed", "medium"),
    (".git/config", _has("[core]", "repositoryformatversion"), "Git repository config exposed", "high"),
    ("swagger.json", _has('"swagger"'), "API specification (Swagger) publicly readable", "low"),
    ("openapi.json", _has('"openapi"'), "API specification (OpenAPI) publicly readable", "low"),
    ("v2/api-docs", _has('"swagger"'), "API specification (Swagger) publicly readable", "low"),
]

# Directory listing: a listing is only reported when the page body says so, never on
# status code alone. Covers Apache/nginx autoindex, Node serve-index, Python http.server.
_LISTING_SIGNATURES = re.compile(
    r"<title>\s*index of /|<h1>\s*index of /|listing directory /|directory listing for /",
    re.IGNORECASE,
)
_LISTING_DIRS = [
    "ftp", "backup", "backups", "uploads", "files", "logs", "tmp", "old", "data", "dump",
    "db", "private", "internal", "admin/files",
]
_MAX_ROBOTS_PATHS = 15


class InformationExposureScanner(DeterministicScanner):
    name = "information_exposure"
    vulnerability_class = "information_exposure"
    required_mode = "safe"

    async def scan(
        self, target: ScanTarget, http_client: SentinelHTTPClient
    ) -> list[NormalizedFinding]:
        parsed = httpx.URL(target.url)
        # NOTE: parsed.host drops a non-default port (http://host:8080 ->
        # "host"), silently sending every probe in this scanner to the wrong
        # port on any non-standard-port target — confirmed live against a
        # real local test server while verifying the soft-404 fix above.
        # parsed.netloc is the authority exactly as given, port included when
        # present, so this reconstructs the root URL correctly either way.
        netloc = parsed.netloc.decode() if isinstance(parsed.netloc, bytes) else parsed.netloc
        root = f"{parsed.scheme}://{netloc}"
        findings: list[NormalizedFinding] = []

        baseline: tuple[int, int] | None = None
        baseline_path = f"__sentinel_baseline_check_{uuid.uuid4().hex[:16]}__"
        try:
            baseline_response = await http_client.get(f"{root}/{baseline_path}")
            baseline = (baseline_response.status_code, len(baseline_response.content))
        except (httpx.HTTPError, ScopeViolation):
            pass  # proceed without a baseline — see module docstring

        for path in _SENSITIVE_PATHS:
            if path in _BENIGN_PATHS:
                continue
            url = f"{root}/{path}"
            try:
                response = await http_client.get(url)
            except (httpx.HTTPError, ScopeViolation):
                continue
            if (response.status_code, len(response.content)) == baseline:
                continue  # same catch-all/soft-404 page as the baseline — not a real finding
            if response.status_code == 200 and len(response.content) > 0:
                findings.append(
                    NormalizedFinding(
                        tool_name=self.name,
                        tool_version=None,
                        title=f"Potentially exposed sensitive file: /{path}",
                        severity="medium",
                        matched_endpoint=url,
                        raw_output=f"status={response.status_code}, length={len(response.content)}",
                        metadata={
                            "path": path,
                            "vulnerability_class": self.vulnerability_class,
                            "confidence": "low",  # 200 + non-empty is suggestive, not proof
                        },
                    )
                )

        findings.extend(await self._signature_checks(root, http_client))
        findings.extend(await self._directory_listings(root, http_client))
        return findings

    async def _signature_checks(
        self, root: str, http_client: SentinelHTTPClient
    ) -> list[NormalizedFinding]:
        found: list[NormalizedFinding] = []
        for path, matches, title, severity in _SIGNATURE_CHECKS:
            url = f"{root}/{path}"
            try:
                response = await http_client.get(url)
            except (httpx.HTTPError, ScopeViolation):
                continue
            if response.status_code != 200 or not matches(response.text):
                continue
            found.append(
                NormalizedFinding(
                    tool_name=self.name,
                    tool_version=None,
                    title=f"{title}: /{path}",
                    severity=severity,
                    matched_endpoint=url,
                    raw_output=f"status=200, length={len(response.content)}, body signature matched",
                    metadata={
                        "path": path,
                        "vulnerability_class": self.vulnerability_class,
                        "confidence": "high",  # body signature, not just a status code
                        "check": "content_signature",
                    },
                )
            )
        return found

    async def _robots_disallowed_paths(
        self, root: str, http_client: SentinelHTTPClient
    ) -> list[str]:
        """Plain-path Disallow entries from robots.txt. Operators often list exactly the
        directories they did not mean to be browsable; reading robots.txt is what any
        crawler does. Wildcards/query strings are skipped; capped to stay bounded."""
        try:
            response = await http_client.get(f"{root}/robots.txt")
        except (httpx.HTTPError, ScopeViolation):
            return []
        if response.status_code != 200 or "html" in response.headers.get("content-type", ""):
            return []
        paths: list[str] = []
        for line in response.text.splitlines():
            match = re.match(r"\s*disallow:\s*(/[A-Za-z0-9._~/-]*)\s*$", line, re.IGNORECASE)
            if not match:
                continue
            path = match.group(1).strip("/")
            if path and path not in paths:
                paths.append(path)
            if len(paths) >= _MAX_ROBOTS_PATHS:
                break
        return paths

    async def _directory_listings(
        self, root: str, http_client: SentinelHTTPClient
    ) -> list[NormalizedFinding]:
        candidates = list(_LISTING_DIRS)
        for path in await self._robots_disallowed_paths(root, http_client):
            if path not in candidates:
                candidates.append(path)

        found: list[NormalizedFinding] = []
        for path in candidates:
            url = f"{root}/{path}"
            try:
                response = await http_client.get(url)
            except (httpx.HTTPError, ScopeViolation):
                continue
            if response.status_code != 200 or not _LISTING_SIGNATURES.search(response.text):
                continue
            found.append(
                NormalizedFinding(
                    tool_name=self.name,
                    tool_version=None,
                    title=f"Directory listing enabled: /{path}",
                    severity="medium",
                    matched_endpoint=url,
                    raw_output=f"status=200, length={len(response.content)}, listing signature matched",
                    metadata={
                        "path": path,
                        "vulnerability_class": self.vulnerability_class,
                        "confidence": "high",
                        "check": "directory_listing",
                    },
                )
            )
        return found
