"""TestOrchestrator — the sole authority on whether a deterministic scanner actually
runs against a given endpoint/parameter/form.

Per docs/architecture.md §44/§5: AI recommendations (Phase 4 `Classification` rows)
may inform *which* parameters get extra scanner attention, but nothing in this class
takes instructions from the AI directly — it only ever reads scan configuration
(mode, configured auth identities, configured OOB client) and attack-surface facts
(parameter names, form fields) that the orchestrator itself decided were worth
checking. There is no code path from app/llm/ or app/intelligence/reasoning.py into
this file.
"""

from __future__ import annotations

from dataclasses import dataclass, field

import httpx

from app.core.auth_context import AuthenticationContext
from app.core.http_client import SentinelHTTPClient
from app.core.logging import get_logger
from app.oob.client import OOBClient
from app.scanners.base import DeterministicScanner, RaceConditionConfig, ScanTarget, mode_allows
from app.tools.models import NormalizedFinding

logger = get_logger(__name__)

_HOST_LEVEL_SCANNERS = {"security_headers", "information_exposure", "cors", "jwt_weakness"}
_FORM_LEVEL_SCANNERS = {"csrf", "file_upload", "xxe", "mass_assignment_candidate"}
_ENDPOINT_LEVEL_SCANNERS = {
    "graphql_introspection", "websocket_auth", "http_method_enum", "race_condition",
}
_REDIRECT_PARAM_HINTS = ("url", "redirect", "next", "return", "dest", "continue", "target")
_SSRF_PARAM_HINTS = ("url", "uri", "link", "src", "path", "target", "endpoint", "callback", "webhook", "fetch")


@dataclass(frozen=True)
class RaceConditionAllowlistEntry:
    """One operator-configured opt-in for race_condition.py, resolved from
    `app.config.settings.RaceConditionEndpointEntry` (docs/scanners.md).
    `path` must match a discovered endpoint's stored path exactly — no
    wildcards, see race_condition.py's module docstring for why."""

    path: str
    method: str
    concurrency: int
    max_expected_successes: int


@dataclass
class OrchestrationResult:
    findings: list[NormalizedFinding] = field(default_factory=list)
    scanners_run: int = 0
    scanners_skipped_mode: int = 0
    errors: list[str] = field(default_factory=list)
    # Per-NAME coverage, alongside the aggregate ints above (kept for backward
    # compatibility — existing code/tests reading .scanners_run as a count are
    # unaffected). Added because the aggregate counts alone can't answer "did
    # scanner X actually run against this scan at all?" — a real question an
    # operator configuring role_swap_authorization or race_condition for the
    # first time needs answered, since both no-op (return [] but still "ran")
    # without their required opt-in config, which looks identical to "ran and
    # found nothing" from the finding count alone. See `scan test`'s coverage
    # summary in app/cli/main.py, which aggregates these across every
    # host/endpoint/parameter/form-level call for the whole scan.
    scanner_names_run: set[str] = field(default_factory=set)
    scanner_names_skipped_mode: set[str] = field(default_factory=set)
    # Scanners that raised an uncaught exception (logged, added to .errors,
    # counted in neither of the two sets above). Tracked separately because
    # conflating "errored" with "never had a matching host/endpoint/parameter"
    # is actively misleading in a coverage summary — found live: security_headers,
    # cors, and jwt_weakness all lacked the try/except every other scanner in
    # this codebase has around its HTTP call, so a single connection failure
    # made them look like they'd never run at all rather than "ran, errored."
    # (All three now have that try/except too — see their scan() methods —
    # but this set stays as defense in depth for any future scanner that
    # raises instead of catching.)
    scanner_names_errored: set[str] = field(default_factory=set)


class TestOrchestrator:
    def __init__(
        self,
        scanners: list[DeterministicScanner],
        mode: str,
        auth_contexts: list[AuthenticationContext] | None = None,
        oob_client: OOBClient | None = None,
        scan_id: str | None = None,
        race_condition_allowlist: list[RaceConditionAllowlistEntry] | None = None,
    ) -> None:
        self._scanners = scanners
        self._mode = mode
        self._auth_contexts = auth_contexts or []
        self._oob_client = oob_client
        self._scan_id = scan_id
        self._race_condition_allowlist = race_condition_allowlist or []

    async def run_host_level(
        self, host_root_url: str, http_client: SentinelHTTPClient
    ) -> OrchestrationResult:
        result = OrchestrationResult()
        target = ScanTarget(url=host_root_url, method="GET")
        for scanner in self._scanners:
            if scanner.name not in _HOST_LEVEL_SCANNERS:
                continue
            await self._run_one(scanner, target, http_client, result)
        return result

    async def run_endpoint_level(
        self, endpoint_url: str, method: str, http_client: SentinelHTTPClient
    ) -> OrchestrationResult:
        result = OrchestrationResult()
        target = ScanTarget(
            url=endpoint_url,
            method=method,
            race_condition_config=self._resolve_race_condition_config(endpoint_url, method),
        )
        for scanner in self._scanners:
            if scanner.name not in _ENDPOINT_LEVEL_SCANNERS:
                continue
            await self._run_one(scanner, target, http_client, result)
        return result

    async def run_parameter_level(
        self,
        endpoint_url: str,
        method: str,
        parameter_name: str,
        parameter_location: str,
        http_client: SentinelHTTPClient,
    ) -> OrchestrationResult:
        result = OrchestrationResult()
        target = ScanTarget(
            url=endpoint_url,
            method=method,
            parameter_name=parameter_name,
            parameter_location=parameter_location,
            auth_contexts=self._auth_contexts,
            oob_client=self._oob_client,
            oob_scan_id=self._scan_id,
        )

        for scanner in self._scanners:
            if (
                scanner.name in _HOST_LEVEL_SCANNERS
                or scanner.name in _FORM_LEVEL_SCANNERS
                or scanner.name in _ENDPOINT_LEVEL_SCANNERS
            ):
                continue
            if scanner.name == "open_redirect" and not self._looks_like_redirect_param(parameter_name):
                continue
            if scanner.name == "ssrf" and not self._looks_like_ssrf_param(parameter_name):
                continue
            await self._run_one(scanner, target, http_client, result)

        return result

    async def run_form_level(
        self,
        endpoint_url: str,
        method: str,
        form_fields: list[dict],
        http_client: SentinelHTTPClient,
    ) -> OrchestrationResult:
        result = OrchestrationResult()
        target = ScanTarget(
            url=endpoint_url,
            method=method,
            form_fields=form_fields,
            oob_client=self._oob_client,
            oob_scan_id=self._scan_id,
        )
        for scanner in self._scanners:
            if scanner.name not in _FORM_LEVEL_SCANNERS:
                continue
            await self._run_one(scanner, target, http_client, result)
        return result

    async def _run_one(
        self,
        scanner: DeterministicScanner,
        target: ScanTarget,
        http_client: SentinelHTTPClient,
        result: OrchestrationResult,
    ) -> None:
        if not mode_allows(self._mode, scanner.required_mode):
            result.scanners_skipped_mode += 1
            result.scanner_names_skipped_mode.add(scanner.name)
            return
        try:
            findings = await scanner.scan(target, http_client)
            result.findings.extend(findings)
            result.scanners_run += 1
            result.scanner_names_run.add(scanner.name)
        except Exception as exc:
            logger.warning(
                "scanner_failed",
                scanner=scanner.name,
                url=target.url,
                parameter=target.parameter_name,
                error=str(exc),
            )
            result.errors.append(f"{scanner.name}@{target.url}:{target.parameter_name}: {exc}")
            result.scanner_names_errored.add(scanner.name)

    def _resolve_race_condition_config(
        self, endpoint_url: str, method: str
    ) -> RaceConditionConfig | None:
        try:
            path = httpx.URL(endpoint_url).path or "/"
        except Exception:
            return None
        for entry in self._race_condition_allowlist:
            if entry.path == path and entry.method.upper() == method.upper():
                return RaceConditionConfig(
                    concurrency=entry.concurrency,
                    max_expected_successes=entry.max_expected_successes,
                )
        return None

    @staticmethod
    def _looks_like_redirect_param(name: str) -> bool:
        lowered = name.lower()
        return any(hint in lowered for hint in _REDIRECT_PARAM_HINTS)

    @staticmethod
    def _looks_like_ssrf_param(name: str) -> bool:
        lowered = name.lower()
        return any(hint in lowered for hint in _SSRF_PARAM_HINTS)
