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

import uuid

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

        return findings
