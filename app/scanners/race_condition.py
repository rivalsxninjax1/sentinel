"""RaceConditionScanner — concurrent-request TOCTOU/race-condition detection
(docs/development.md's Phase 9b work item, second half).

Fires N concurrent requests at a state-changing endpoint and checks whether more
requests succeeded than the operator says should be possible if the endpoint
correctly serializes/locks around its state change (a "redeem this coupon
once" or "use this single-use invite" style operation). More 2xx successes than
`max_expected_successes` is suggestive of a race condition — not proof, since
this scanner has no visibility into the target's actual internal state (it
never checks whether N distinct real-world effects occurred, e.g. N separate
ledger entries; it only counts HTTP response codes). Confidence is capped at
"low" for exactly that reason, same discipline as every other candidate-only
scanner in this codebase.

DELIBERATELY OPT-IN, NOT A DEFAULT-ON HEURISTIC. Sending concurrent requests at
an arbitrary state-changing endpoint (money movement, inventory, coupons,
votes) is a meaningfully different risk than every other scanner's
single-request model — see the continuation prompt's explicit design
constraint for this feature. This scanner does nothing at all unless
`target.race_condition_config` is set, which only happens when TestOrchestrator
matches the endpoint against the operator's `target.race_condition_endpoints`
allowlist (docs/scanners.md) — an explicit, one-endpoint-at-a-time opt-in, not
a pattern or wildcard. `concurrency` is further hard-capped at 10 in
`app.config.settings.RaceConditionEndpointEntry`'s validator regardless of what
an operator configures.

HONEST LIMITATION: SENTINEL's `RateLimiter` (app/core/rate_limiter.py) paces
every outbound request through a shared `requests_per_second` interval by
design — a deliberate, centrally-enforced control that this scanner does not
and should not bypass. That means the N requests this scanner fires are not
delivered with true sub-millisecond simultaneity; they are spaced by roughly
`1 / requests_per_second` at minimum. This still catches races with a
meaningfully wide window (slow backend operations, e.g. a DB round-trip before
a state check), but an operator running a rigorous race-condition assessment
should temporarily raise `limits.requests_per_second` for that scan — this
scanner does not do that automatically, since changing the scan's global pacing
as a side effect of one endpoint's configuration would be a surprising, hard-to-
audit interaction with a control that exists for good reasons.

Requires ACTIVE mode.
"""

from __future__ import annotations

import asyncio

import httpx

from app.core.http_client import SentinelHTTPClient
from app.scanners.base import DeterministicScanner, ScanTarget
from app.scope.engine import ScopeViolation
from app.tools.models import NormalizedFinding


class RaceConditionScanner(DeterministicScanner):
    name = "race_condition"
    vulnerability_class = "race_condition"
    required_mode = "active"

    async def scan(
        self, target: ScanTarget, http_client: SentinelHTTPClient
    ) -> list[NormalizedFinding]:
        config = target.race_condition_config
        if config is None:
            return []  # not on the operator's allowlist — do nothing, see module docstring

        async def _fire() -> httpx.Response | None:
            try:
                return await http_client.request(target.method, target.url)
            except (httpx.HTTPError, ScopeViolation):
                return None

        responses = await asyncio.gather(*(_fire() for _ in range(config.concurrency)))
        completed = [r for r in responses if r is not None]
        if len(completed) < 2:
            return []  # not enough completed requests to draw any conclusion

        success_count = sum(1 for r in completed if 200 <= r.status_code < 300)

        if success_count <= config.max_expected_successes:
            return []  # within the operator-declared expected bound — nothing to flag

        status_summary = ", ".join(str(r.status_code) for r in completed)

        return [
            NormalizedFinding(
                tool_name=self.name,
                tool_version=None,
                title=(
                    f"Possible race condition: {success_count} of "
                    f"{len(completed)} concurrent requests succeeded "
                    f"(expected at most {config.max_expected_successes})"
                ),
                severity="high",
                matched_endpoint=target.url,
                raw_output=(
                    f"Fired {config.concurrency} concurrent {target.method} requests at "
                    f"{target.url}; {len(completed)} completed with statuses [{status_summary}]. "
                    f"{success_count} returned a 2xx status, exceeding the operator-declared "
                    f"max_expected_successes={config.max_expected_successes} for this endpoint."
                ),
                metadata={
                    "vulnerability_class": self.vulnerability_class,
                    "confidence": "low",
                    "concurrency": config.concurrency,
                    "success_count": success_count,
                    "max_expected_successes": config.max_expected_successes,
                    "caveat": (
                        "based on HTTP response codes only — SENTINEL has no visibility "
                        "into the target's actual internal state, and requests are paced "
                        "by the shared RateLimiter rather than delivered with true "
                        "sub-millisecond simultaneity; see module docstring"
                    ),
                },
            )
        ]
