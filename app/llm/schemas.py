"""Structured-output schemas for every LLM interaction.

Per docs/architecture.md §7: Ollama never returns free-form text that SENTINEL acts
on. Every response is validated against one of these Pydantic models; anything that
doesn't validate is treated as no recommendation at all (see
app/intelligence/reasoning.py), never passed through partially or "best-effort"
parsed.

Enums constrain the vocabulary the model can use — this is deliberate: it keeps
`recommended_tests` mapped onto vulnerability classes SENTINEL actually knows how to
test for (see docs/architecture.md §13), rather than letting the model invent
categories downstream code doesn't understand.
"""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, Field


class ParameterSemantic(str, Enum):
    """Likely role of a parameter — see docs/architecture.md §12. Classification is
    informational and does NOT imply a vulnerability."""

    IDENTIFIER = "identifier"
    SEARCH = "search"
    FILTER = "filter"
    REDIRECT = "redirect"
    URL = "url"
    FILE = "file"
    PATH = "path"
    FILENAME = "filename"
    TEMPLATE = "template"
    COMMAND = "command"
    QUERY = "query"
    ROLE = "role"
    PERMISSION = "permission"
    PRICE = "price"
    QUANTITY = "quantity"
    TOKEN = "token"
    CALLBACK = "callback"
    UNKNOWN = "unknown"


class RecommendedTest(str, Enum):
    """Vulnerability classes the deterministic engines (Phase 6+) know how to test
    for. The AI recommends from this fixed vocabulary; it cannot invent new test
    types the orchestrator wouldn't recognize."""

    BOLA = "bola"
    IDOR = "idor"
    AUTHORIZATION = "authorization"
    SSRF = "ssrf"
    XXE = "xxe"
    SQLI = "sqli"
    XSS = "xss"
    SSTI = "ssti"
    PATH_TRAVERSAL = "path_traversal"
    OPEN_REDIRECT = "open_redirect"
    CSRF = "csrf"
    CORS = "cors"
    JWT = "jwt"
    COMMAND_INJECTION = "command_injection"
    INFORMATION_EXPOSURE = "information_exposure"
    NONE = "none"


class EndpointClassification(BaseModel):
    """One endpoint/parameter classification + test recommendation.

    Mirrors the example in docs/architecture.md §7 exactly (endpoint, parameter,
    classification, risk_score, recommended_tests, reason).
    """

    endpoint: str
    parameter: str | None = None
    classification: ParameterSemantic
    risk_score: int = Field(ge=0, le=10)
    recommended_tests: list[RecommendedTest] = Field(default_factory=list)
    reason: str


class RiskVerdict(str, Enum):
    """Overall risk read on a completed scan's aggregated findings — an opinion
    about the WHOLE result set, not any single finding's own severity/confidence
    (which remain exactly as the deterministic scanners/verification engine set
    them; this never changes or overrides those)."""

    CRITICAL = "critical"
    HIGH = "high"
    MODERATE = "moderate"
    LOW = "low"
    MINIMAL = "minimal"


class ScanAnalysis(BaseModel):
    """A single, holistic synthesis of a completed scan's already-verified,
    structured findings — one AI call summarizing N findings, not N AI calls
    guiding what to test (see app/intelligence/reasoning.py's
    analyze_scan_results and docs/ollama.md for why this is a better fit for
    AI than pre-test classification: a single bounded call against reliable,
    structured input, versus one call per endpoint/parameter against an
    unbounded, speculative target).

    Advisory narrative only, same discipline as EndpointClassification: this
    NEVER changes a finding's own severity, confidence, or disposition — those
    are fixed before this ever runs. overall_verdict is the model's reading of
    the aggregate picture, not a new, higher-authority confidence score."""

    overall_verdict: RiskVerdict
    executive_summary: str = Field(
        description="2-4 sentences a non-technical stakeholder could read and "
        "understand what state this target is in and why it matters."
    )
    prioritized_next_steps: list[str] = Field(
        default_factory=list,
        max_length=10,
        description="Concrete, ordered actions — fix X first because Y, then "
        "verify Z manually, etc. Not a restatement of every finding's own "
        "remediation text.",
    )
    key_themes: list[str] = Field(
        default_factory=list,
        max_length=6,
        description="Patterns connecting multiple findings, if any — e.g. "
        "'several findings suggest missing centralized input validation' — "
        "empty list if findings don't share an obvious root cause.",
    )
