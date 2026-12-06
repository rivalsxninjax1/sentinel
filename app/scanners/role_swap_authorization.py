"""RoleSwapAuthorizationScanner — targeted cross-identity BOLA/IDOR testing using
operator-declared object ownership (docs/development.md's Phase 9b work item).

`IdentityAuthorizationScanner` (Phase 8, app/scanners/identity_authorization.py)
already tests "do multiple identities receive an indistinguishable response to
the same URL" — a useful but ownership-blind heuristic; it explicitly documents
that SENTINEL doesn't know which identity owns the object at a given URL.

This scanner closes that specific gap, but only where the operator has told
SENTINEL the ground truth: each `AuthenticationContext` may optionally declare
an `owned_id` (docs/scanners.md) — a value the operator asserts that identity
genuinely owns (an account ID, order ID, etc.). When a request's parameter
value matches a configured identity's `owned_id`, this scanner has real,
operator-provided ground truth about who should be allowed access — and can
test the classic role-swap/tenant-ID-swap technique directly: does a
*different* identity's own credentials succeed against a URL known to belong
to someone else?

This is a stronger signal than Phase 8's scanner (real declared ownership, not
inferred from response similarity across N identities), but it is still not
proof of exploitability at the application-logic level — the matched
`owned_id` is an operator assertion, not something SENTINEL independently
verified, and a coincidental 200 (e.g. a generic "item not found" page that
still returns 200) can't be fully ruled out by a status-code + non-empty-body
check alone. Confidence is capped at "medium" for exactly this reason — never
"high", and never "confirmed" (docs/architecture.md §21-22).

Only supports query-string parameters (`parameter_location == "query"`) — form-
encoded and JSON-body parameter values aren't recoverable from `target.url`
alone with the information this scanner has. Requires ACTIVE mode: this sends
real authenticated requests as multiple distinct identities against a specific
object URL, the same bar Phase 8's scanner already sets.
"""

from __future__ import annotations

import httpx

from app.core.auth_context import AuthenticationContext, MissingCredentialError
from app.core.http_client import SentinelHTTPClient
from app.core.logging import get_logger
from app.scanners.base import DeterministicScanner, ScanTarget
from app.scope.engine import ScopeViolation
from app.tools.models import NormalizedFinding

logger = get_logger(__name__)


def _extract_query_param_value(url: str, parameter_name: str) -> str | None:
    try:
        return httpx.URL(url).params.get(parameter_name)
    except Exception:
        return None


def _looks_like_success(response: httpx.Response) -> bool:
    return response.status_code == 200 and len(response.content) > 0


class RoleSwapAuthorizationScanner(DeterministicScanner):
    name = "role_swap_authorization"
    vulnerability_class = "idor_bola"
    required_mode = "active"

    async def scan(
        self, target: ScanTarget, http_client: SentinelHTTPClient
    ) -> list[NormalizedFinding]:
        if not target.parameter_name or target.parameter_location != "query":
            return []
        if not target.auth_contexts:
            return []

        contexts_with_ownership = [
            ctx for ctx in target.auth_contexts if ctx.owned_id
        ]
        if len(contexts_with_ownership) < 2:
            return []  # need >= 2 identities with declared ownership to swap between

        current_value = _extract_query_param_value(target.url, target.parameter_name)
        if current_value is None:
            return []

        owner = next(
            (ctx for ctx in contexts_with_ownership if ctx.owned_id == current_value),
            None,
        )
        if owner is None:
            return []  # this URL's parameter value isn't a known identity's own object

        other_identities = [
            ctx for ctx in contexts_with_ownership if ctx.label != owner.label
        ]
        if not other_identities:
            return []

        owner_response = await self._request_as(owner, target, http_client)
        if owner_response is None or not _looks_like_success(owner_response):
            # Can't establish that even the declared owner can successfully access
            # their own object — either credentials are missing/wrong, or this
            # simply isn't a normally-accessible object right now. Nothing sound
            # to compare against.
            return []

        findings: list[NormalizedFinding] = []

        for other in other_identities:
            other_response = await self._request_as(other, target, http_client)
            if other_response is None:
                continue
            if not _looks_like_success(other_response):
                continue  # properly denied — this is the expected, non-vulnerable case

            findings.append(
                NormalizedFinding(
                    tool_name=self.name,
                    tool_version=None,
                    title=(
                        f"Identity '{other.label}' accessed an object owned by "
                        f"'{owner.label}' (parameter '{target.parameter_name}')"
                    ),
                    severity="high",
                    matched_endpoint=target.url,
                    raw_output=(
                        f"Parameter '{target.parameter_name}={current_value}' is declared "
                        f"(operator-configured owned_id) as belonging to identity "
                        f"'{owner.label}'. Identity '{owner.label}' received "
                        f"{owner_response.status_code} (baseline, expected success). "
                        f"Identity '{other.label}', using its own distinct credentials, "
                        f"also received {other_response.status_code} against the SAME "
                        f"URL — a genuine cross-identity access, not merely a "
                        f"structural non-differentiation."
                    ),
                    metadata={
                        "parameter": target.parameter_name,
                        "vulnerability_class": self.vulnerability_class,
                        "confidence": "medium",
                        "owner_identity": owner.label,
                        "accessing_identity": other.label,
                        "owned_id": current_value,
                        "caveat": (
                            "ownership is an operator-declared assertion (owned_id), "
                            "not independently verified by SENTINEL; a coincidental 200 "
                            "(e.g. a generic non-error response) cannot be fully ruled "
                            "out from status code and body length alone"
                        ),
                    },
                )
            )

        return findings

    @staticmethod
    async def _request_as(
        ctx: AuthenticationContext, target: ScanTarget, http_client: SentinelHTTPClient
    ) -> httpx.Response | None:
        try:
            kwargs = ctx.apply({})
        except MissingCredentialError as exc:
            logger.info("auth_context_credential_missing", label=ctx.label, error=str(exc))
            return None
        try:
            return await http_client.request(target.method, target.url, **kwargs)
        except (httpx.HTTPError, ScopeViolation):
            return None
