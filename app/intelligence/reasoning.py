"""SecurityReasoningEngine — the only thing in SENTINEL allowed to ask an LLM for a
security opinion, and the boundary that guarantees that opinion is either a validated
`EndpointClassification` or nothing at all.

Per docs/architecture.md §7/§44: the AI's output is a recommendation, never a direct
trigger, and a missing/unreachable/misconfigured LLM must never block deterministic
scan progress — it just means no AI-prioritized recommendations get added, and every
consumer of this engine already has to handle that (`source="fallback"`) as a normal,
expected outcome, not an error path.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from app.core.logging import get_logger
from app.llm.provider import LLMProvider
from app.llm.schemas import EndpointClassification, ScanAnalysis

if TYPE_CHECKING:
    from app.reporting.models import ReportData

logger = get_logger(__name__)


@dataclass
class ClassificationOutcome:
    classification: EndpointClassification | None
    source: str  # "ai" | "fallback"


@dataclass
class ScanAnalysisOutcome:
    analysis: ScanAnalysis | None
    source: str  # "ai" | "unavailable"


# A finding's raw_output/evidence can be long (e.g. a full HTTP response
# snippet) — truncated per-finding so a scan with many findings still produces
# a prompt within a local model's typical context window, rather than growing
# unboundedly with finding count.
_MAX_EVIDENCE_CHARS_PER_FINDING = 200
_MAX_FINDINGS_IN_PROMPT = 60


def build_scan_analysis_prompt(report: "ReportData") -> str:
    """Converts a completed scan's structured ReportData into the plain-text
    form an LLM reads — literally "produce a text form of all output," per
    the design goal: every included finding's title, severity, confidence,
    disposition, CWE, and endpoint, plus scanner coverage, in one prompt. This
    is the ONLY place in SENTINEL that serializes a whole scan's findings into
    free text for a model to read; everywhere else, structured data stays
    structured."""
    lines = [
        "You are a web application security researcher. A scan has completed "
        "against an authorized target. Below are the scan's findings, exactly "
        "as the deterministic scanners and verification engine produced them — "
        "their severity, confidence, and disposition are already decided and "
        "fixed; do not change or re-score them. Your job is to synthesize an "
        "overall read of this result set: an executive summary, an overall "
        "risk verdict, prioritized next steps, and any patterns connecting "
        "multiple findings.",
        "",
        f"Target: {report.target_name}",
        f"Scan mode: {report.scan_mode}",
        f"Total findings: {len(report.findings)} included, "
        f"{len(report.excluded_false_positives)} excluded as false positives.",
        "",
    ]

    findings = report.findings[:_MAX_FINDINGS_IN_PROMPT]
    for i, finding in enumerate(findings, start=1):
        evidence_text = "; ".join(finding.evidence)[:_MAX_EVIDENCE_CHARS_PER_FINDING]
        lines.append(
            f"{i}. [{finding.disposition}] {finding.title} "
            f"(severity={finding.severity}, confidence={finding.confidence}, "
            f"cwe={finding.cwe_id or 'n/a'}) at {finding.matched_endpoint}"
            f"{f' — evidence: {evidence_text}' if evidence_text else ''}"
        )
    if len(report.findings) > _MAX_FINDINGS_IN_PROMPT:
        lines.append(
            f"... and {len(report.findings) - _MAX_FINDINGS_IN_PROMPT} more finding(s) "
            "not shown here due to length."
        )

    if report.scanner_coverage:
        never_attempted = [
            row.scanner_name for row in report.scanner_coverage
            if row.status == "never_attempted"
        ]
        if never_attempted:
            lines.append("")
            lines.append(
                "Scanners that never ran against this scan (no matching attack "
                "surface, NOT a sign of a clean result for these classes): "
                + ", ".join(sorted(never_attempted))
            )

    return "\n".join(lines)


def build_classification_prompt(
    endpoint_path: str,
    method: str,
    parameter_name: str | None,
    parameter_location: str | None,
    technologies: list[str] | None = None,
) -> str:
    lines = [
        "You are a web application security researcher performing reconnaissance "
        "analysis on an authorized target. Classify the following discovered "
        "endpoint/parameter and recommend which vulnerability classes are worth "
        "testing. Do not claim a vulnerability exists — you are prioritizing what a "
        "human/automated tester should look at next, not confirming any finding.",
        "",
        f"Method: {method}",
        f"Endpoint: {endpoint_path}",
    ]
    if parameter_name:
        lines.append(f"Parameter: {parameter_name} (location: {parameter_location or 'unknown'})")
    else:
        lines.append("Parameter: none (endpoint-level classification)")
    if technologies:
        lines.append(f"Known technologies on this host: {', '.join(technologies)}")
    return "\n".join(lines)


class SecurityReasoningEngine:
    def __init__(self, provider: LLMProvider | None) -> None:
        self._provider = provider

    @property
    def ai_enabled(self) -> bool:
        return self._provider is not None

    async def classify_endpoint_parameter(
        self,
        endpoint_path: str,
        method: str,
        parameter_name: str | None = None,
        parameter_location: str | None = None,
        technologies: list[str] | None = None,
    ) -> ClassificationOutcome:
        if self._provider is None:
            return ClassificationOutcome(classification=None, source="fallback")

        prompt = build_classification_prompt(
            endpoint_path, method, parameter_name, parameter_location, technologies
        )

        try:
            result = await self._provider.complete_structured(prompt, EndpointClassification)
        except Exception as exc:  # defensive: provider bugs must not crash the scan
            logger.warning(
                "llm_classification_failed", endpoint=endpoint_path, error=str(exc)
            )
            return ClassificationOutcome(classification=None, source="fallback")

        if result is None:
            return ClassificationOutcome(classification=None, source="fallback")

        return ClassificationOutcome(classification=result, source="ai")

    async def analyze_scan_results(self, report: "ReportData") -> ScanAnalysisOutcome:
        """One AI call synthesizing a completed scan's findings into an
        executive summary, an overall verdict, and prioritized next steps —
        see build_scan_analysis_prompt's docstring and docs/ollama.md for why
        this, not pre-test classification, is this project's best use of AI:
        one bounded call against reliable, already-structured input, rather
        than one call per discovered endpoint against an unbounded,
        speculative target. Same fallback discipline as
        classify_endpoint_parameter: an unavailable/misconfigured/misbehaving
        LLM never blocks report generation — the report just has no AI
        analysis section, same as it already has no AI classification source
        when that fails."""
        if self._provider is None:
            return ScanAnalysisOutcome(analysis=None, source="unavailable")

        prompt = build_scan_analysis_prompt(report)

        try:
            result = await self._provider.complete_structured(prompt, ScanAnalysis)
        except Exception as exc:  # defensive: provider bugs must not crash reporting
            logger.warning("llm_scan_analysis_failed", scan_id=report.scan_id, error=str(exc))
            return ScanAnalysisOutcome(analysis=None, source="unavailable")

        if result is None:
            return ScanAnalysisOutcome(analysis=None, source="unavailable")

        return ScanAnalysisOutcome(analysis=result, source="ai")
