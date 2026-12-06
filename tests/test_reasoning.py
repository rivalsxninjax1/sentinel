from datetime import UTC, datetime

import pytest

from app.intelligence.reasoning import SecurityReasoningEngine, build_scan_analysis_prompt
from app.llm.provider import LLMProvider
from app.llm.schemas import EndpointClassification, RiskVerdict, ScanAnalysis
from app.reporting.models import ReportData, ReportFinding


class _StubProvider(LLMProvider):
    def __init__(self, result=None, raise_error: bool = False):
        self._result = result
        self._raise_error = raise_error

    async def complete_structured(self, prompt, schema):
        if self._raise_error:
            raise RuntimeError("boom")
        return self._result

    async def check_availability(self) -> bool:
        return True


def _finding(**overrides) -> ReportFinding:
    defaults = dict(
        id="f1", title="Reflected XSS in search", vulnerability_class="reflected_xss",
        severity="high", confidence="high", verification_status="verified",
        disposition="Likely", matched_endpoint="https://app.example.com/search?q=1",
        description="desc", metadata={}, evidence=["payload reflected unescaped"],
        created_at=datetime.now(UTC), cwe_id="CWE-79",
    )
    defaults.update(overrides)
    return ReportFinding(**defaults)


def _report(**overrides) -> ReportData:
    defaults = dict(
        scan_id="scan-1", target_name="app.example.com", scan_mode="active",
        generated_at=datetime.now(UTC), findings=[_finding()],
    )
    defaults.update(overrides)
    return ReportData(**defaults)


@pytest.mark.asyncio
async def test_no_provider_returns_fallback():
    engine = SecurityReasoningEngine(provider=None)
    outcome = await engine.classify_endpoint_parameter("/api/users/{id}", "GET", "id", "path")
    assert outcome.source == "fallback"
    assert outcome.classification is None
    assert engine.ai_enabled is False


@pytest.mark.asyncio
async def test_provider_success_returns_ai_outcome():
    classification = EndpointClassification(
        endpoint="/api/users/{id}",
        parameter="id",
        classification="identifier",
        risk_score=9,
        recommended_tests=["bola"],
        reason="Object identifier",
    )
    engine = SecurityReasoningEngine(provider=_StubProvider(result=classification))
    outcome = await engine.classify_endpoint_parameter("/api/users/{id}", "GET", "id", "path")
    assert outcome.source == "ai"
    assert outcome.classification is not None
    assert outcome.classification.risk_score == 9
    assert engine.ai_enabled is True


@pytest.mark.asyncio
async def test_provider_returning_none_falls_back():
    engine = SecurityReasoningEngine(provider=_StubProvider(result=None))
    outcome = await engine.classify_endpoint_parameter("/api/users/{id}", "GET")
    assert outcome.source == "fallback"
    assert outcome.classification is None


@pytest.mark.asyncio
async def test_provider_exception_falls_back_without_raising():
    engine = SecurityReasoningEngine(provider=_StubProvider(raise_error=True))
    outcome = await engine.classify_endpoint_parameter("/api/users/{id}", "GET")
    assert outcome.source == "fallback"
    assert outcome.classification is None


# --- analyze_scan_results / build_scan_analysis_prompt ----------------------

def test_prompt_includes_target_and_finding_details():
    report = _report()
    prompt = build_scan_analysis_prompt(report)
    assert "app.example.com" in prompt
    assert "active" in prompt
    assert "Reflected XSS in search" in prompt
    assert "CWE-79" in prompt
    assert "Likely" in prompt


def test_prompt_truncates_long_evidence():
    long_evidence = "x" * 5000
    report = _report(findings=[_finding(evidence=[long_evidence])])
    prompt = build_scan_analysis_prompt(report)
    # must be truncated, not dumped in full
    assert len(prompt) < 5000


def test_prompt_notes_findings_count_when_over_cap():
    many_findings = [_finding(id=f"f{i}") for i in range(70)]
    report = _report(findings=many_findings)
    prompt = build_scan_analysis_prompt(report)
    assert "more finding(s) not shown" in prompt


def test_prompt_flags_never_attempted_scanners():
    from app.reporting.models import ScannerCoverageSummary

    report = _report(
        scanner_coverage=[
            ScannerCoverageSummary(scanner_name="race_condition", status="never_attempted"),
            ScannerCoverageSummary(scanner_name="reflected_xss", status="ran"),
        ]
    )
    prompt = build_scan_analysis_prompt(report)
    assert "race_condition" in prompt
    assert "never ran" in prompt


@pytest.mark.asyncio
async def test_analyze_scan_results_no_provider_returns_unavailable():
    engine = SecurityReasoningEngine(provider=None)
    outcome = await engine.analyze_scan_results(_report())
    assert outcome.source == "unavailable"
    assert outcome.analysis is None


@pytest.mark.asyncio
async def test_analyze_scan_results_success():
    analysis = ScanAnalysis(
        overall_verdict=RiskVerdict.HIGH,
        executive_summary="Several high-severity issues found, prioritize XSS remediation.",
        prioritized_next_steps=["Fix reflected XSS in /search", "Add CSP header"],
        key_themes=["Input validation gaps across multiple endpoints"],
    )
    engine = SecurityReasoningEngine(provider=_StubProvider(result=analysis))
    outcome = await engine.analyze_scan_results(_report())

    assert outcome.source == "ai"
    assert outcome.analysis is not None
    assert outcome.analysis.overall_verdict == RiskVerdict.HIGH
    assert len(outcome.analysis.prioritized_next_steps) == 2


@pytest.mark.asyncio
async def test_analyze_scan_results_provider_returns_none():
    engine = SecurityReasoningEngine(provider=_StubProvider(result=None))
    outcome = await engine.analyze_scan_results(_report())
    assert outcome.source == "unavailable"
    assert outcome.analysis is None


@pytest.mark.asyncio
async def test_analyze_scan_results_provider_exception_does_not_raise():
    engine = SecurityReasoningEngine(provider=_StubProvider(raise_error=True))
    outcome = await engine.analyze_scan_results(_report())
    assert outcome.source == "unavailable"
    assert outcome.analysis is None
