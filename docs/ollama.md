# Local Ollama Reasoning Layer

## Architecture

```
LLMProvider (ABC)               app/llm/provider.py
    └── OllamaProvider          app/llm/ollama_provider.py
```

`LLMProvider.complete_structured(prompt, schema)` either returns a validated Pydantic
instance of `schema`, or `None`. There is no third outcome — callers never see a raw
string or a partially-validated object.

`SecurityReasoningEngine` (`app/intelligence/reasoning.py`) is the only thing allowed
to call an `LLMProvider`. It wraps every call so that:

- a missing/unreachable/misconfigured LLM (`provider=None`, or `check_availability()`
  returning False) always results in `ClassificationOutcome(classification=None,
  source="fallback")` — never an exception, never a blocked scan.
- any exception the provider raises is caught and also turned into a fallback outcome.
- the only way a `ClassificationOutcome` has `source="ai"` is if the provider returned
  a schema-validated `EndpointClassification`.

## Structured output enforcement

`OllamaProvider` uses Ollama's `format: "json"` request mode as a first line of
defense (guarantees parseable JSON), then independently validates the parsed JSON
against the requested Pydantic schema (guarantees it's the *right* JSON). If
validation fails, one repair attempt is made: the model is re-prompted with its
invalid output and the schema, and asked to try again. If that also fails,
`complete_structured()` returns `None`.

## Configuration

```yaml
llm:
  provider: ollama
  model: "llama3"                      # any locally pulled Ollama model
  base_url: "http://localhost:11434"
  temperature: 0
  timeout: 60.0                        # per-call timeout, seconds
  classify_enabled: false              # see "What Ollama is used for" below
```

`SentinelConfig.llm` accepts this shape from Phase 0 onward; Phase 4 is the first
phase that actually uses it.

## What Ollama is used for (Phase 4) — AI classification, OFF by default since 0.18.1

Endpoint/parameter classification + test-class recommendation
(`EndpointClassification` — see `app/llm/schemas.py`), via
`sentinel scan classify <scan_id>`. Roles are constrained to a fixed enum
(`ParameterSemantic`) and recommended tests to a fixed enum (`RecommendedTest`) mapped
onto vulnerability classes the deterministic engines (Phase 6+) will actually know how
to test for — the model cannot recommend a test type SENTINEL doesn't understand.

**`llm.classify_enabled` defaults to `false`.** Across several real quick-scan
reports in one operator session, this step was reliably slow (up to 25 sequential
Ollama calls, even after capping item count and raising per-call timeouts) and its
output wasn't actually consumed by anything downstream anyway — see "What Ollama is
NOT used for" below. When disabled (the default), `scan classify` never constructs
an `OllamaProvider` or attempts a network call at all: every item goes straight to
fallback/heuristic classification, and the stage completes in roughly the time
crawling/discovery takes, not minutes. Confirmed live: a full `scan quickstart` run
(crawl through report) completed in 14 seconds with this disabled, versus repeatedly
exceeding a 1800-second classify-stage timeout before. Set `llm.classify_enabled:
true` to opt back in — the capability is fully intact, just off by default.

Classification results are persisted (`Classification` table) with `source` set to
either `"ai"` or `"fallback"` regardless of whether AI was attempted, so it's always
possible to tell, per scan, how much of the prioritization was actually AI-assisted
versus default/no-opinion — and `scan classify`'s terminal output states plainly
when AI was disabled by config versus unreachable versus misconfigured (three
distinct diagnostic messages, app/cli/main.py).

## What Ollama is NOT used for

- Never issues or approves an actual security test — see docs/architecture.md §44 ("AI
  should not control the whole system"). `scan classify` only writes `Classification`
  rows; nothing currently reads them to trigger a test (that wiring is Phase 5+ once
  tool adapters exist to act on recommendations).
- Never gets shell or network access of its own.
- Never has its raw text output stored or displayed — only the validated
  `EndpointClassification` fields.

## Post-scan analysis — a second, better-fitting use of the same reasoning engine

`SecurityReasoningEngine.analyze_scan_results(report)` (`app/intelligence/reasoning.py`)
is a second entry point into the same "only thing allowed to call an LLM" class,
added because pre-test classification (`classify_endpoint_parameter`, above) and
post-scan analysis are fundamentally different shapes of problem for an LLM, and
this project had been treating them the same way.

**Pre-test classification**: one call per discovered endpoint/parameter (up to
`max_items`, default 200 for `scan classify`, capped to 25 for quick-scan since
0.17.2) asking the model to speculate about what an endpoint *might* do, before
any testing has happened. Unbounded call count scaling with attack-surface size,
speculative input, and — per "What Ollama is NOT used for" above — its output
(`risk_score`, `recommended_tests`) isn't currently consumed by anything
downstream; mode-gating and parameter-name heuristics decide what actually runs,
independent of classification succeeding or failing.

**Post-scan analysis**: exactly ONE call per scan, reading already-verified,
structured `ReportData` — each finding's title, severity, confidence,
disposition, and CWE, already decided by the deterministic scanners and
verification engine before this ever runs. The model's job is synthesis
(executive summary, overall verdict, prioritized next steps, cross-finding
patterns), not speculation — a much easier, more bounded task, and its output
is exactly what a report's reader wants first.

Same fallback discipline as classification: `provider=None`,
`check_availability()` returning False, a thrown exception, or the provider
returning `None` after its own retry logic all result in
`ScanAnalysisOutcome(analysis=None, source="unavailable")` — never an
exception, never a blocked report. `scan report` only attempts this when there
is at least one finding to synthesize (an empty finding set doesn't need an
AI-generated "no issues found" paragraph a template string says for free) and
can be skipped outright with `--no-ai-analysis`.

`build_scan_analysis_prompt(report)` is the one place in SENTINEL that
serializes a whole scan's findings into free text for a model to read —
truncated per-finding evidence and a capped finding count (60) keep the prompt
bounded regardless of how many findings a scan produced, the same "don't let
input size scale unboundedly" lesson 0.17.2's `classify_max_items` cap already
applied to classification.

**Off by default specifically within quick-scan** (`sentinel scan quickstart`
and the dashboard's quick-start form), via `run_remaining_pipeline`'s
`ai_analysis` parameter (default `False`) passing `--no-ai-analysis` to the
report stage's subprocess call. Found as a real, reported gap: disabling
per-endpoint classification (`llm.classify_enabled`, above) did NOT stop
quick-scan from still making this separate, one-call AI attempt at the very
end, since `scan report`'s own CLI default is `True` and quick-scan wasn't
overriding it — an operator who explicitly disabled AI classification for
speed still saw an "AI analysis" step running via the dashboard. Standalone
`scan report`, run directly (not via quick-scan), keeps its own default of
`True` unchanged — that remains the deliberate, patient path for when an
operator wants the verdict. Quick-scan's `scan quickstart` CLI command
exposes `--ai-analysis` to opt back into it for that one run.

Rendered in all three report formats (JSON gets it for free via
`dataclasses.asdict` recursing into the new `AIAnalysisSummary` dataclass;
Markdown and HTML each got a dedicated "AI Analysis" section, placed first,
before the finding-by-finding detail) — but NOT in the dashboard's live
`/scans/{id}/findings` page, deliberately: that route re-renders on every page
load, and triggering a fresh LLM call on every visit would reintroduce exactly
the unbounded-latency problem 0.16.1/0.17.2 spent real effort fixing for
classification. Persisting analysis results to the database (same pattern as
`ScannerCoverage`, 0.17.1) so the dashboard could show a cached version without
a live call is a reasonable, well-scoped future addition if wanted.

## Testing without a running Ollama instance

`OllamaProvider` accepts an injectable `httpx` transport (same pattern as
`SentinelHTTPClient`), so its full request/response/repair/validation logic is unit
tested with `httpx.MockTransport` — no real Ollama process required. The
`check_availability()` unreachable path is also tested by pointing a config at a port
nothing listens on (`http://127.0.0.1:1`), which is exactly what happens automatically
if you run `scan classify` without Ollama installed: it degrades to `source="fallback"`
for everything and still completes.
