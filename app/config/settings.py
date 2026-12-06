"""SENTINEL configuration.

Loads settings from a YAML file plus environment variable overrides. Secrets (e.g. an
Ollama API key, if one is ever used, or auth-context credentials) must come from
environment variables / a local secret store — never from the YAML file itself.

Phase 1 scope: target/scope, scan mode, rate limits, storage path, logging level.
The `llm` section is accepted here (schema only) so Phase 4 doesn't need a config
migration, but it is not used by anything yet.
"""

from __future__ import annotations

from enum import Enum
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class ScanMode(str, Enum):
    PASSIVE = "passive"
    SAFE = "safe"
    ACTIVE = "active"


class ScopeConfig(BaseModel):
    allow: list[str] = Field(default_factory=list)
    deny: list[str] = Field(default_factory=list)

    @field_validator("allow")
    @classmethod
    def must_have_at_least_one_allow_entry(cls, v: list[str]) -> list[str]:
        if not v:
            raise ValueError(
                "scope.allow must contain at least one entry — SENTINEL refuses to "
                "run with an unbounded (empty-allow-list) scope."
            )
        return v


class OOBConfig(BaseModel):
    """Out-of-band callback confirmation for blind SSRF/XXE (docs/architecture.md
    §27). Disabled by default — must be explicitly enabled, and requires a real
    listener the operator has started separately (`sentinel oob listen`) at a
    host/port reachable from the TARGET, not from SENTINEL. See docs/oob.md."""

    enabled: bool = False
    callback_base_url: str = ""
    wait_seconds: float = 4.0


class AuthContextEntry(BaseModel):
    """Declares a named identity for cross-identity authorization testing
    (docs/architecture.md §25/§26). `env_var` names an environment variable that
    must hold the actual credential value at scan time — the value itself is never
    written here, never persisted to the database, and never logged."""

    label: str
    kind: str = Field(pattern="^(header|cookie)$")
    name: str
    env_var: str
    owned_id: str | None = None
    """An identifier value (an account/order/user ID, etc.) that this identity
    genuinely owns in the target application — operator-supplied ground truth,
    never inferred. Optional; used only by `role_swap_authorization`
    (docs/scanners.md) to recognize when a URL parameter's value belongs to a
    specific configured identity, so it can test whether a *different*
    identity's own credentials can access it. Without at least two identities
    each declaring a distinct `owned_id`, that scanner finds nothing to do and
    returns no findings — the same graceful-degradation pattern as everything
    else auth-context-related."""


class RaceConditionEndpointEntry(BaseModel):
    """Explicit per-endpoint opt-in for `race_condition` (docs/scanners.md).
    Deliberately NOT a wildcard/pattern allowlist — `path` must match a
    discovered endpoint's stored path exactly. Firing concurrent requests at a
    state-changing endpoint (coupon redemption, fund transfer, vote, etc.) is a
    meaningfully different risk than every other scanner's single-request
    model, so nothing is race-tested unless the operator names it here
    explicitly, one endpoint at a time."""

    path: str
    method: str = "POST"
    concurrency: int = 5
    max_expected_successes: int = 1

    @field_validator("concurrency")
    @classmethod
    def concurrency_within_safe_bounds(cls, v: int) -> int:
        if not (1 <= v <= 10):
            raise ValueError(
                "race_condition concurrency must be between 1 and 10 — this is a "
                "hard safety cap, not a suggestion (see docs/scanners.md)."
            )
        return v

    @field_validator("max_expected_successes")
    @classmethod
    def max_expected_successes_must_be_positive(cls, v: int) -> int:
        if v < 1:
            raise ValueError("max_expected_successes must be >= 1")
        return v


class TargetConfig(BaseModel):
    name: str
    scope: ScopeConfig
    seed_urls: list[str] = Field(default_factory=list)
    auth_contexts: list[AuthContextEntry] = Field(default_factory=list)
    oob: OOBConfig = Field(default_factory=OOBConfig)
    race_condition_endpoints: list[RaceConditionEndpointEntry] = Field(default_factory=list)

    @field_validator("seed_urls")
    @classmethod
    def seed_urls_must_be_absolute(cls, v: list[str]) -> list[str]:
        for url in v:
            if not (url.startswith("http://") or url.startswith("https://")):
                raise ValueError(f"seed_urls entries must be absolute URLs, got: {url!r}")
        return v


class RateLimitConfig(BaseModel):
    requests_per_second: float = 5.0
    concurrency: int = 3
    max_requests: int = 10_000
    max_crawl_depth: int = 5


class ScanConfig(BaseModel):
    mode: ScanMode = ScanMode.PASSIVE


class LLMConfig(BaseModel):
    provider: str = "ollama"
    model: str = "unset"
    base_url: str = "http://localhost:11434"
    temperature: float = 0.0
    timeout: float = 60.0
    """Per-HTTP-call timeout (seconds) for each `/api/generate` request to
    Ollama — app/llm/ollama_provider.py's OllamaProvider can make up to
    `1 + max_repair_attempts` of these per endpoint/parameter classified.
    Separate from, and smaller than, `scan classify`'s overall subprocess
    budget (app/dashboard/quickscan.py's STAGE_TIMEOUTS, 1800s by default for
    quick-scan) — this bounds one model call, not the whole classify stage.
    Was hardcoded to 30.0 with no way to configure it until this was raised
    to a default of 60.0 and exposed here: 30s is routinely too short for a
    CPU-bound local model doing structured-JSON generation, which silently
    produced a classify stage that was almost entirely `source="fallback"`
    (one lucky fast call succeeding, everything else timing out) even though
    Ollama itself was reachable and working — confirmed from a real quick-scan
    run. Raise this further (e.g. 120-180) for a larger local model or
    weaker hardware."""
    classify_enabled: bool = False
    """Whether `scan classify` attempts AI classification at all. Defaults to
    OFF — found, across several real quick-scan reports in one session, to be
    slow and unreliable even after raising timeouts (app/config/settings.py's
    `timeout` above) and capping item count
    (app/dashboard/quickscan.py's DEFAULT_QUICKSCAN_CLASSIFY_MAX_ITEMS), AND,
    per docs/ollama.md, its output (risk_score/recommended_tests) isn't
    currently consumed by anything downstream — mode-gating and parameter-name
    heuristics decide what actually runs, independent of classification
    succeeding or failing. 0.18.0 added a strictly better-fitting use of the
    same reasoning engine instead: `scan report`'s post-scan analysis, ONE
    call over already-verified findings rather than up to 25 speculative calls
    over undiscovered endpoints (see docs/ollama.md's "Post-scan analysis"
    section for the full reasoning).

    When False (the default), `scan classify` never constructs an
    OllamaProvider or attempts a network call at all — every
    endpoint/parameter goes straight to fallback/heuristic classification,
    same shape of output, just source="fallback" for all of it, and the
    stage completes in roughly the time crawling/discovery takes, not
    minutes. Set to True to opt back in — the capability is fully intact,
    just off by default."""


class SentinelConfig(BaseSettings):
    """Top-level configuration object.

    Precedence: environment variables (prefixed SENTINEL_) override values loaded from
    the YAML file. Nothing here should ever hold a literal secret; auth-context
    credentials are referenced by name and resolved from the environment at use time
    (Phase 2+), never stored in this object or serialized to disk.
    """

    model_config = SettingsConfigDict(env_prefix="SENTINEL_", env_nested_delimiter="__")

    target: TargetConfig
    scan: ScanConfig = Field(default_factory=ScanConfig)
    limits: RateLimitConfig = Field(default_factory=RateLimitConfig)
    llm: LLMConfig = Field(default_factory=LLMConfig)

    storage_path: str = "sentinel.db"
    log_level: str = "INFO"

    @classmethod
    def from_yaml(cls, path: str | Path, **env_overrides: Any) -> SentinelConfig:
        """Load config from a YAML file, then apply env-var overrides via BaseSettings."""
        yaml_path = Path(path)
        if not yaml_path.is_file():
            raise FileNotFoundError(f"Config file not found: {yaml_path}")
        with yaml_path.open("r", encoding="utf-8") as f:
            raw: dict[str, Any] = yaml.safe_load(f) or {}
        return cls(**{**raw, **env_overrides})
