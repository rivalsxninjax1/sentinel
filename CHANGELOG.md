# Changelog

All notable changes to this project are documented here.
Format loosely follows Keep a Changelog; versions are pre-1.0 during phased development.

## [0.22.3] - Docs
### Changed
- README, benchmark history and Juice Shop truth notes updated with the measured 57% (4/7) and the reason for each remaining miss.

## [0.22.2] - Browser discovery on pages that never go network-idle
### Fixed
- `BrowserEngine.discover` waited for `networkidle`; apps holding a long-poll/websocket open
  (Juice Shop's socket.io) never idle, so the timeout discarded every observed request and no
  browser-sourced endpoints were stored. It now waits for `load`, treats idle as best-effort,
  and keeps what it saw. Found by inspecting the stored endpoints of a real Juice Shop scan.

## [0.22.1] - Juice Shop re-run: 57% recall (4/7)
### Fixed
- SQLi error-based scanner now recognises Node/Sequelize `SQLITE_ERROR` responses.

## [0.22.0] - Fixes driven by the first real Juice Shop benchmark (29% recall)
Measured on v0.21.1: 2/7 detected, 0 false positives (see docs/benchmarks.md).
### Added
- Directory-listing detection (common dirs + `robots.txt` Disallow paths), body-signature validated.
- Content-validated exposure checks: Prometheus metrics, actuator `/env`, server-status, phpinfo,
  `.git/config`, Swagger/OpenAPI.
- Benchmark fixture + truth extended (metrics, listing, robots-only listing, clean `/uploads`
  look-alike); `docs/benchmarks.md` results history.
### Fixed
- **Browser discovery and JS routes dropped query strings**: an observed `/rest/products/search?q=a`
  was stored as a bare path with no parameters, so parameter scanners (SQLi, XSS...) never tested
  it. Parameters are now persisted (cache-busted static assets excluded). Regression test included.
### Not fixed (honest)
- DOM XSS needs JS execution; open redirect needs the `to` parameter to be observed (not linked
  from the SPA); SQLi on Juice Shop needs browser discovery (Playwright extra). Not re-measured.

## [0.21.2] - Type-checker robustness
### Fixed
- `mypy app` failed (14 errors) with the newest `beautifulsoup4` 4.15 / SQLAlchemy 2.1 typing
  on a fresh install, which would have failed CI. HTML parser now narrows elements with
  `isinstance(..., Tag)`; `list_scans_with_targets` unpacks rows explicitly.
- Silenced the pytest-asyncio `asyncio_default_fixture_loop_scope` deprecation warning.

## [0.21.1] - CI hygiene: lint, type-check and CI environment now green
CI was already failing on v0.19.0 (84 ruff + 31 mypy findings). Verified in a fresh venv with
only the CI extras installed: `ruff check .` clean, `mypy app` clean (96 files), 507 tests pass.

### Changed
- `pyproject.toml`: explicit `[tool.ruff.lint] select = ["E","F","I","UP","B"]` (ruff is unpinned
  and its *default* rule set changed in newer releases, which silently broke CI); `E501` and
  `UP042` ignored with reasons. mypy overrides for optional, lazily-imported dependencies;
  `types-PyYAML` added to the `dev` extra.
- CI installs `.[dev,dashboard]` (dashboard tests need FastAPI/Jinja2).

### Fixed (found by the type checker)
- `raise ... from None` inside `except` blocks (B904); unused variables removed.
- HTML parser now normalises BeautifulSoup multi-valued attributes (`str | list`) in one helper.
- SSRF/XXE OOB paths guard `oob_client is None` / missing parameter name instead of assuming.
- `findings_to_persist` annotated with its real 4-tuple shape.

## [0.21.0] - Benchmark harness, crawler fix, README rewrite
### Added
- `app/benchmark/` + `sentinel benchmark score` — scores a finished scan against a ground-truth
  YAML: recall, precision, strict precision, per-class detection, misses with notes. CI gates:
  `--min-recall`, `--max-false-positives`.
- `benchmarks/fixtures/vulnapp.py` — stdlib-only intentionally vulnerable app (10 vulnerabilities,
  6 correct `/safe/` twins); `benchmarks/truth/{fixture,juice-shop}.yaml`; `scripts/benchmark.sh`.
- CI `benchmark` job (localhost fixture only, recall >= 0.9). `docs/benchmarks.md`.
- README rewritten (it still said "Phase 0 — no scanning functionality exists yet").

### Fixed
- **Crawler dropped query parameters of non-HTML responses**, so endpoints like
  `/download?file=x` (text/plain, JSON, binary) never reached parameter-level scanners.
  Found by the fixture benchmark (path traversal was the single miss, 9/10 -> 10/10).
- `findings_to_persist` type annotation in `scan test` matched its real 4-tuple shape.

### Known
- CI lint step was already failing on v0.19.0 (84 ruff, 31 mypy findings); not addressed here.
- Juice Shop numbers must be produced on a machine with Docker.
- DVWA needs authenticated crawling (not implemented).

## [0.20.0] - Phase 9c: tech-version advisories + subdomain candidates; non-default port fix
### Fixed
- **Non-default ports were dropped from stored hosts.** `httpx.URL(...).host`
  has no port, so a target on `localhost:8080` was stored as `localhost` and
  host-level scanners (security headers, CORS, information exposure, JWT)
  probed port 80/443 instead of the real origin. New
  `app.discovery.url_normalizer.host_key()` keeps non-default ports; used by
  `scan crawl`, `scan discover-js` and the crawler. Scope matching is
  unchanged (hostname only).
- `oob listen` help text no longer says "Phase 12".

### Added
- `app/intelligence/advisories.py` — offline, curated end-of-life /
  unmaintained-version rules (PHP < 8.2, Apache < 2.4, nginx < 1.22, IIS < 10,
  Drupal < 10) applied to already-fingerprinted technologies during
  `scan test`. Findings use class `outdated_component` (CWE-1104), severity
  capped at medium, confidence capped at medium, and say explicitly that a
  banner is not proof (distro backports). No CVE lookups, no network.
- `app/discovery/subdomains.py` + `scan subdomains` / `scan subdomains-review`:
  passive certificate-transparency (crt.sh) and optional DNS wordlist
  discovery, wildcard-DNS detection, new `subdomain_candidates` table.
  Candidates are never scanned and never added to scope; approving one prints
  the `target.scope.allow` line for the operator to add themselves.
- Tests: 40 new (496 total).

### Not done / limitations
- Advisory table is small and hand-maintained; it is not a vulnerability
  database. Subdomain commands are CLI-only (not in the dashboard).

## [0.19.0] - Full feature testing from the dashboard — no CLI required
Direct operator request: "make all the changes in dashboard so I can test
the system from dashboard itself." The dashboard's quick-scan form already
covered most scanners, but three things were still CLI-only: re-enabling AI
classification/analysis per-run, and — more significantly —
`role_swap_authorization` and `race_condition`, which need structured,
operator-asserted config (which object an identity owns; which exact
endpoint is safe to race-test) that only existed as a hand-written YAML
file.

### Added
- `app/dashboard/quickscan.py` — `build_temp_config` gains two new
  parameters: `classify_enabled: bool = False` (writes `llm.classify_enabled`
  into the generated config) and `extra_target_yaml: str | None = None` (a
  free-form YAML string parsed and merged into the generated config's
  `target:` section). `name`, `scope`, and `seed_urls` are stripped from the
  merge before it's applied, regardless of what the extra YAML contains —
  the form's own validated URL/hostname always wins, so a malformed or
  malicious paste into this field can't widen scope to a different host.
  Invalid YAML or a non-mapping top-level value raises `QuickScanError`
  with a specific message rather than silently corrupting the generated
  config or crashing.
- `app/dashboard/app.py`'s `quick_start` route gains three new form fields:
  `ai_classify`, `ai_analysis` (checkboxes, both default unchecked/off), and
  `advanced_config` (the YAML textarea), threaded straight into
  `build_temp_config` and `run_remaining_pipeline`.
- `app/dashboard/templates.py` — the quick-scan form's Advanced options now
  has two checkboxes ("Enable AI classification", "Enable AI analysis
  verdict") and a monospace textarea ("Advanced target config (YAML)") with
  an inline example and an explanation of what it's for and what it can't
  override.
- `docs/dashboard.md` — new section documenting how to exercise every
  scanner, including `role_swap_authorization` and `race_condition`, from
  the browser alone.
- Tests: 8 new cases in `tests/test_quickscan.py` (`classify_enabled`
  default/override, extra YAML merging, scope-override protection,
  invalid/non-mapping YAML rejection, blank input ignored), 1 new case in
  `tests/test_dashboard.py` confirming the new fields render on the home
  page, 2 new end-to-end route tests confirming form submissions actually
  reach `build_temp_config` with the right values (both the "everything
  enabled" and the "everything left at default" cases).
- **Live-verified beyond the test suite**: launched the real dashboard,
  submitted a real quick-scan with `race_condition_endpoints` pasted into
  the new textarea, and confirmed from the resulting scan's own
  `scanner_coverage` table that `race_condition` showed `ran` — not
  `never_attempted` — proving the config genuinely reached the scanner
  through the full real HTTP → background-task → subprocess chain, not just
  that the generated YAML file looked right. 456 tests passing overall (was
  447), 0 failing.

### Notes
- `auth_contexts`/`race_condition_endpoints` remain deliberately NOT exposed
  as individual form fields — both are inherently structured, multi-
  identity/multi-endpoint data that doesn't fit a simple form well, and
  neither can be safely auto-generated from a URL alone (see
  docs/scanners.md). The YAML textarea is the general-purpose escape hatch
  for this and any future scanner with the same shape of requirement, rather
  than building bespoke dynamic-row UI per scanner.

## [0.18.2] - Fix: quick-scan still ran post-scan AI analysis after 0.18.1
Direct operator follow-up, same day as 0.18.1: "when I did from the
dashboard, it is still doing the AI analysis." Root cause: 0.18.1 disabled
per-endpoint classification by default, but `scan report`'s own, separate
post-scan AI call (0.18.0) was never gated by quick-scan at all — its CLI
default is `True`, and neither `run_remaining_pipeline` (dashboard) nor
`scan quickstart` (CLI) was passing `--no-ai-analysis` to override it. So
disabling classification correctly stopped ~25 calls, but quick-scan still
made one more, unasked, at the very end. Live-traced through the dashboard's
actual request path (not assumed) before concluding this was the gap, not a
bug in the 0.18.1 fix itself — classify_enabled was confirmed working
identically via CLI and dashboard.

### Fixed
- `app/dashboard/quickscan.py` — `run_remaining_pipeline` gains an
  `ai_analysis: bool = False` parameter; when `False` (the default), the
  report stage's subprocess call now includes `--no-ai-analysis`. This is
  the actual fix the dashboard needed, since dashboard quick-start always
  goes through this function.
- `app/cli/main.py`'s `scan quickstart` gains a matching
  `--ai-analysis/--no-ai-analysis` flag (default `False`) and passes it
  through the same way to its own report-stage subprocess call.
- Standalone `scan report`, run directly rather than via quick-scan, is
  UNCHANGED — its own default stays `True`. This is specifically a
  quick-scan default, matching `classify_enabled`'s same "fast unattended
  path defaults off, deliberate direct command defaults on" split.
- `docs/ollama.md` — documents this as quick-scan-specific, not a change to
  `scan report`'s own default.
- Tests: 3 new cases in `tests/test_quickscan.py` (`--no-ai-analysis` passed
  to the report stage by default, absent when `ai_analysis=True`, confirmed
  absent from every OTHER stage's args so the flag isn't accidentally
  leaking onto crawl/classify/test/verify).
- **Live-verified with real subprocess chains, not just mocked unit
  tests** (monkeypatching doesn't reach a spawned subprocess, so this needed
  an actual run): `scan quickstart` against a real local target now shows
  `AI analysis: skipped` and a real generated `report.json` with
  `"ai_analysis": null` by default; `--ai-analysis` confirmed to remove the
  suppression flag from the real subprocess call. 444 tests passing overall
  (unchanged from 0.18.1 — these are new assertions within existing-sized
  test files), 0 failing.

### Notes
- Quick-scan (`scan quickstart`, dashboard quick-start) now makes ZERO AI
  calls by default, end to end — neither per-endpoint classification nor
  post-scan analysis. Both remain fully available, off by default,
  re-enabled independently (`llm.classify_enabled: true` in config for the
  former, `--ai-analysis` for the latter) or by running `scan classify`/
  `scan report` directly outside the quick-scan wrapper.

## [0.18.1] - Pre-test AI classification OFF by default
Direct operator follow-up after 0.18.0: even with Ollama confirmed running
and reachable, pre-test classification was still the slow part of every
scan — "0 via AI, 25 fallback" again. Explicit request: stop attempting
per-endpoint classification entirely and rely on the final-report verdict
instead. 0.18.0's own investigation had already established the
justification (classification's output isn't consumed by anything
downstream) — this release acts on it.

### Changed
- `app/config/settings.py` — `LLMConfig` gains `classify_enabled: bool =
  False`. When `False` (the default, including when no `llm:` section is
  present in a config at all), `scan classify` never constructs an
  `OllamaProvider` or attempts a single network call — every
  endpoint/parameter goes straight to fallback/heuristic classification.
  `scan report`'s post-scan analysis (0.18.0) is entirely unaffected by this
  flag and still runs — it's a separate call, gated by its own availability
  check, not by this one.
- `app/cli/main.py`'s `scan classify` now has three distinct, clearly-worded
  diagnostic states instead of two: disabled by config (new, calm,
  informational — "AI classification is disabled... same as intended"),
  unreachable (existing, a real "[!]" warning), and misconfigured model name
  (existing). Previously, "disabled" didn't exist as a state and would have
  been indistinguishable from "unreachable."
- The capability is NOT removed from the codebase — deliberately kept as an
  opt-in (`llm.classify_enabled: true`) rather than deleted outright, so it
  remains available without a code change for anyone with fast-enough local
  hardware who still wants it. Explained plainly to the operator as the
  reasoning for not performing a harder, less reversible deletion.
- `docs/ollama.md`, `configs/example.yaml` — updated to document the new
  default and point to `scan report`'s post-scan analysis as where AI
  actually adds value now.
- Tests: 2 new cases in `tests/test_settings.py` (default False,
  configurable True), 1 new case in `tests/test_cli_smoke.py` — the one that
  actually matters here — confirming `OllamaProvider.__init__` is never even
  called when nothing overrides the default, via a monkeypatch that raises
  if it is. The existing `tmp_config_unreachable_llm` fixture (shared by
  other tests exercising the "LLM configured but unreachable" path) gained
  an explicit `classify_enabled: true` so those tests keep exercising what
  they were written to test.
- **Live-verified with real timing, not just unit tests**: ran a full `scan
  quickstart` (crawl through report) against a real local target with
  nothing in `llm:` configured — completed in **14 seconds** end to end,
  correctly reporting "0 via AI, 3 fallback — AI classification disabled."
  Previously this same pipeline shape was reported exceeding a 1800-second
  classify-stage timeout. 444 tests passing overall (was 441), 0 failing.

## [0.18.0] - Post-scan AI analysis: one call synthesizing the whole finding set
Prompted directly by an operator question after yet another classify
reliability report (0 of 25 items succeeded via AI even after 0.17.2's cap):
"is there a better place to use AI in this project?" The honest answer, found
by re-reading this project's own docs/ollama.md: pre-test classification's
output (`risk_score`, `recommended_tests`) isn't even consumed by anything
downstream yet (mode-gating and parameter heuristics decide what runs,
independent of it) — so its reliability problems were costing real time for
close to zero functional payoff. Post-scan synthesis is a fundamentally
better fit: one bounded call over already-verified, structured data, instead
of up to 25+ speculative calls over an unbounded, discovered attack surface.

### Added
- `app/llm/schemas.py` — new `ScanAnalysis` (`overall_verdict`,
  `executive_summary`, `prioritized_next_steps`, `key_themes`) and
  `RiskVerdict` enum. Same structured-output discipline as
  `EndpointClassification`: Ollama's JSON mode + independent Pydantic
  validation + one repair attempt, never raw/unvalidated model text.
- `app/intelligence/reasoning.py` — `SecurityReasoningEngine.analyze_scan_results(report)`,
  a second entry point on the same "only thing allowed to call an LLM" class.
  `build_scan_analysis_prompt(report)` converts a completed scan's `ReportData`
  into the plain-text form the model reads — the one place in SENTINEL that
  serializes a whole finding set into free text, with per-finding evidence
  truncated and a 60-finding cap so prompt size doesn't scale unboundedly with
  finding count (same lesson 0.17.2 already applied to classification's item
  count). Same fallback discipline as classification: unavailable/erroring/
  invalid-output LLM always degrades to `ScanAnalysisOutcome(analysis=None,
  source="unavailable")`, never an exception, never a blocked report.
- `app/reporting/models.py` — new `AIAnalysisSummary` dataclass; `ReportData`
  gains an `ai_analysis` field (defaults to `None`).
- `app/cli/main.py`'s `scan report` now attempts this (one call, only when
  there's at least one finding to synthesize) unless `--no-ai-analysis` is
  passed, using the same `OllamaProvider`/availability-check pattern
  `classify` already uses. Terminal output states the verdict or explicitly
  says "skipped."
- All three renderers updated: JSON gets it for free via `dataclasses.asdict`;
  Markdown and HTML each gained an "AI Analysis" section, placed FIRST (before
  finding-by-finding detail) since it's meant to be the first thing a reader
  sees. HTML renderer escapes every AI-generated field — defense in depth,
  since the prompt that produced them includes finding evidence, which is
  target-controlled.
- Deliberately NOT wired into the dashboard's live `/scans/{id}/findings`
  page — that route re-renders on every page load, and a live LLM call per
  visit would reintroduce the unbounded-latency problem 0.16.1/0.17.2 already
  spent real effort fixing. Noted in docs/ollama.md as a reasonable,
  well-scoped future addition (persist to DB like `ScannerCoverage`) if
  wanted.
- `docs/ollama.md` — new section contrasting pre-test classification and
  post-scan analysis as fundamentally different-shaped problems for an LLM,
  and why the latter fits this project's actual needs better.
- Tests: 8 new cases in `tests/test_reasoning.py` (prompt building — target/
  finding details included, long evidence truncated, finding-count cap noted,
  never-attempted scanners flagged; `analyze_scan_results` — no provider,
  success, provider returns None, provider raises), 9 new cases in
  `tests/test_report_renderers.py` (all three formats, included/omitted,
  HTML-escaping of AI-generated text), 2 new CLI integration tests
  (`--no-ai-analysis` skips the availability check entirely, confirmed via a
  monkeypatch that raises if called; a mocked-success path confirmed
  end-to-end through the real CLI command into the actual written report.md
  file, not just at the reasoning-engine level). Live-verified in a genuinely
  unmocked environment (no Ollama reachable here): ran a real scan end-to-end,
  confirmed the terminal said "AI analysis: skipped (unavailable or
  disabled)" and the real generated report.json had `"ai_analysis": null`.
  441 tests passing overall (was 424), 0 failing.

### Notes
- Pre-test classification (`scan classify`) is unchanged and still runs as
  before — this is an addition, not a replacement. Its reliability issues on
  slow local hardware remain a separate, open question (see the operator's
  live reports this session); diagnosing that further needs the operator's
  own server logs (`ollama_request_failed` vs `ollama_invalid_output` vs
  `ollama_gave_up` — app/llm/ollama_provider.py) to distinguish a timeout
  problem from a model-output-quality problem, which aren't distinguishable
  from the dashboard/report alone.

## [0.17.2] - Fix: classify stage still timing out even at 1800s
Reported live, again: even after 0.16.1 raised the classify stage's timeout
from 300s to 1800s, it was STILL exceeded on a real ~30-endpoint target. That
ruled out "not enough timeout budget" as the actual problem — the real
bottleneck is per-call latency (one sequential Ollama call per
endpoint/parameter, up to 200 of them by default) multiplied by item count.
No timeout increase fixes that for a large-enough target or a slow-enough
model; only classifying less does.

### Fixed
- `app/dashboard/quickscan.py` — new `DEFAULT_QUICKSCAN_CLASSIFY_MAX_ITEMS =
  25`. Both `run_remaining_pipeline` (dashboard's background pipeline) and
  `app/cli/main.py`'s `scan quickstart` loop now pass `--max-items 25` to the
  classify subprocess call, instead of relying on `scan classify`'s own
  default of 200. `scan classify`'s 200 default is unchanged — it's meant for
  a deliberate, patient, cancellable run; quick-scan's unattended,
  stage-timeout-wrapped context is a fundamentally different situation and
  gets a fundamentally smaller, predictable cap.
- `run_remaining_pipeline` gains an optional `classify_max_items` parameter
  (default `DEFAULT_QUICKSCAN_CLASSIFY_MAX_ITEMS`); `scan quickstart` gains a
  matching `--classify-max-items` CLI flag to override it per-run. Both fully
  backward compatible — existing callers/tests that don't pass it get the new
  default automatically.
- `scan quickstart`'s terminal output now states the cap explicitly at the
  classify stage, and points to running `scan classify --max-items N`
  directly afterward (no stage timeout) for full coverage.
- `docs/dashboard.md` — new section explaining why this is capped, the
  reasoning for 25, and what to do if classification is still slow even at a
  low item count (raise `llm.timeout`, or use a faster local model).
- **Live-verified, not just unit-tested**: built a real 41-page local test
  site, ran `scan quickstart` end-to-end, confirmed the terminal output
  stated the 25-item cap and the database held exactly 25 classification
  records afterward — not 41, not 200.
- Tests: 3 new cases in `tests/test_quickscan.py` (classify gets `--max-items
  25` by default, every other stage does NOT get that flag, the cap is
  overridable via `classify_max_items`). 424 tests passing overall (was 421),
  0 failing.

### Notes
- This is the second fix attempt at the same underlying symptom (the first,
  0.16.1, raised the stage timeout from 300s to 1800s and was reported
  insufficient). Documented here plainly rather than treating the earlier fix
  as if it had been sufficient — raising a timeout is only the right fix when
  the work itself is actually bounded; here it wasn't, until now.

## [0.17.1] - Persist scanner coverage — visible in dashboard and generated reports
0.17.0's per-scanner coverage summary was CLI-stdout only, invisible from the
dashboard (the primary interface for several real scans this session) and
from the generated report files themselves. Prompted directly by an operator
asking how to confirm full scanner coverage "in one scan, one go" — stdout
alone didn't satisfy that for anyone not watching the terminal live.

### Added
- `app/storage/models.py` — new `ScannerCoverage` table: one row per
  (scan, scanner) pair, status one of `ran`/`errored`/`skipped_mode`/
  `never_attempted`. A NEW table, deliberately, not a new column on the
  existing `scans` table — this codebase has no migration framework
  (`Base.metadata.create_all` only creates tables/columns that don't yet
  exist), so a new table is added automatically to an existing database file
  on the next `init_db()` call, while a new column would not be and would
  break every pre-existing `.db` file instead. Verified directly: a
  dedicated regression test creates a database, populates it, closes it,
  reopens it with a fresh engine (simulating an operator upgrading and
  pointing at their existing file), and confirms both that prior data is
  untouched AND that the new table works immediately with no separate step.
- `app/storage/repository.py` — new `ScannerCoverageRepository`
  (`record_coverage`, `list_for_scan`).
- `app/cli/main.py`'s `scan test` now writes coverage to this table (same
  sets it already computed for the CLI summary — no duplicate computation),
  and `scan report` passes `ScannerCoverageRepository` into `ReportBuilder`.
- `app/reporting/models.py` — new `ScannerCoverageSummary`; `ReportData`
  gains a `scanner_coverage` field (defaults to `[]`).
- `app/reporting/builder.py` — `ReportBuilder` takes an optional
  `coverage_repo` param (default `None`, fully backward compatible — every
  pre-existing call site keeps working with an empty `scanner_coverage`).
- All three renderers updated: JSON gets it for free (`dataclasses.asdict`
  recurses into the new nested dataclass automatically, zero renderer
  changes needed); Markdown and HTML each gained a "Scanner Coverage"
  section/table, matching the CLI summary's wording.
- Dashboard: scan overview page (`/scans/{id}`) now shows a "Scanner
  Coverage" table — color-coded status chips, present only when coverage
  was recorded for that scan (older scans or ones that haven't reached the
  test stage simply omit the section, no empty table).
- `docs/scanners.md` — documents that coverage is now persisted and visible
  in both the dashboard and every generated report format, not just CLI
  stdout.
- Tests: 3 new cases in `tests/test_scanner_coverage_repository.py`
  (including the pre-existing-database-file scenario above), 2 new cases in
  `tests/test_dashboard.py`, 2 new cases in `tests/test_report_builder.py`
  (backward-compat default + populated-when-provided), 7 new cases in
  `tests/test_report_renderers.py` (coverage included/omitted across all
  three formats, plus an HTML-escaping check). Live-verified end-to-end
  against a real local scan: confirmed all 21 scanners appear correctly in
  `report.json`'s `scanner_coverage` array, in `report.md`'s rendered table,
  and in the dashboard's scan overview page — not just unit-tested in
  isolation. 421 tests passing overall (was 407), 0 failing.

### Notes
- This release's work was interrupted partway through by a sandbox
  environment reset (files wiped, mid-implementation) — a previously
  documented, known instability in this project's build environment.
  Reconstructed from the six prior release tarballs (which survived the
  reset in a separate output directory) plus redoing the in-progress
  coverage-persistence work from scratch, then re-verifying everything
  exactly as if nothing had happened. Noted here per this project's standing
  practice of being transparent about this specific failure mode rather than
  silently re-doing the work.

## [0.17.0] - Per-scanner coverage summary + 2 more real bugs found while building it
Prompted by an operator question: "how do I verify every feature is actually
being tested against a real target?" The honest answer was that SENTINEL
couldn't answer that before this release — `scan test` only reported
aggregate counts ("8 scanner runs, 2 skipped"), never which of the 21
registered scanners actually ran. Building the fix surfaced two more real,
previously-invisible bugs.

### Added
- `OrchestrationResult` (`app/core/test_orchestrator.py`) now tracks
  per-NAME coverage — `scanner_names_run`, `scanner_names_skipped_mode`,
  `scanner_names_errored` — alongside the existing aggregate int counters
  (kept, unchanged, for backward compatibility).
- `scan test` prints a full per-scanner coverage summary at the end, one line
  per registered scanner, with one of four explicit statuses: `ran`,
  `ran, but errored every time`, `skipped (mode too low)`, or
  `never attempted (no matching host/endpoint/parameter/form)`. Also prints
  targeted notes for `role_swap_authorization` and `race_condition`
  specifically — both can show `ran` while still producing zero findings
  purely from missing opt-in config, easy to mistake for "target is clean."
- `docs/scanners.md` — new section explaining each status, plus a complete
  example config + command sequence for exercising every scanner against one
  real target (auth_contexts with owned_id, race_condition_endpoints, OOB —
  none of which `scan quickstart` exposes, so a hand-written config is the
  documented path to full coverage).

### Fixed
- **Real bug, found live while verifying the new coverage summary**:
  `security_headers`, `cors`, and `jwt_weakness` were the only three scanners
  in the entire codebase that didn't catch `httpx.HTTPError`/`ScopeViolation`
  around their HTTP call — every other scanner does. A single connection
  failure made them raise uncaught, which the orchestrator correctly isolated
  (per-scanner exception handling already existed), but with no per-name
  error tracking yet, this showed up as the misleading "never attempted"
  rather than "ran, hit an error." All three now follow the same
  try/except-and-return-`[]` pattern as every other scanner.
- **Second real bug, found in the same live pass**: the new
  `race_condition` guidance note was written to fire on mode-skip, but in the
  most common real scenario (active mode, scanner genuinely executes as a
  no-op because `target.race_condition_config` is unset) it shows `ran`, not
  `skipped` — so the note essentially never printed when operators needed it
  most. Fixed: the note now fires whenever `race_condition` shows `ran`
  (mirroring how `role_swap_authorization`'s note already worked
  correctly), with a separate, distinct message for the genuine mode-skip
  case.
- `scanner_names_errored` added to `OrchestrationResult` specifically to make
  "ran but errored" a real, trackable third category distinct from both `ran`
  and the fallback `never attempted` bucket — the root fix underlying both
  bugs above.
- Tests: 1 new case in `tests/test_test_orchestrator.py` (errored scanner is
  tracked distinctly from run/skipped), 14 existing scanner tests re-run
  unchanged to confirm the try/except additions didn't regress
  `security_headers`/`cors`/`jwt_weakness`, 1 new case in
  `tests/test_cli_smoke.py` (race_condition's note fires correctly in active
  mode when it ran as a no-op), 1 existing `test_cli_smoke.py` assertion
  updated for the corrected mode-skip message. Both live-verified against a
  real local server reproducing the exact scenario before and after each fix
  (not just unit-tested). 407 tests passing overall (was 406), 0 failing.

### Notes
- This is the second time in this project's history that building a
  diagnostic/visibility feature immediately surfaced a real bug the feature
  was designed to help find (the first was the soft-404 baseline check in
  0.16.2) — treated as a feature of the process, same as this project's
  established practice of documenting bugs the test suite catches, not hiding
  them.

## [0.16.3] - Fix: intermittent aiosqlite thread-exception warning in test suite
### Fixed
- The long-documented, "known minor issue, not a priority"
  `PytestUnhandledThreadExceptionWarning: RuntimeError('Event loop is
  closed')` from aiosqlite's background connection-worker thread — observed
  by the operator in a real `pytest -q` run (403 passed, 1 warning). Actually
  root-caused rather than left as accepted noise: `app/storage/db.py`'s
  `get_engine()` was using SQLAlchemy's default pooled async engine, which
  keeps a persistent aiosqlite connection (and its own background worker
  thread) alive between uses. That thread could still be mid-cleanup when
  pytest-asyncio closed a test's event loop immediately after the test
  function returned, racing `call_soon_threadsafe()` against an
  already-closed loop.
- Fixed with `poolclass=NullPool` on the async engine — every checkout opens
  a fresh connection, every checkin closes it immediately, so there's no
  long-lived worker thread left to race a closing loop. Confirmed this
  actually fixes it, not just reduces the odds: 8 repeated full-suite runs
  clean, including 3 with the warning explicitly promoted to a hard error via
  `-W error::pytest.PytestUnhandledThreadExceptionWarning`.
- Verified safe: every engine in this codebase points at a real file path
  (grepped for `:memory:` — none found), so NullPool's "fresh connection per
  checkout" can't lose data the way it would against an in-memory database.
  New `tests/test_db.py` pins this directly — a write in one session is still
  visible in a later session against the same engine.
- `docs/testing.md` — new section documenting the root cause and fix, so a
  future "why did I see a thread warning" doesn't need re-investigating from
  scratch.
- Tests: 3 new cases in `tests/test_db.py` (engine actually uses NullPool,
  cross-session write visibility preserved, `engine.dispose()` doesn't raise).
  406 tests passing overall (was 403), 0 failing, 0 warnings.

## [0.16.2] - Three real bugs found from a live scan report
A real scan report against a real target (shared by the operator) surfaced
three separate, genuine bugs — none were frontend/display issues, all were
backend logic. Found by actually reading the scanner/provider source, not by
guessing, and every fix below is backed by both a unit regression test and a
live, non-mocked network verification against a real local server.

### Fixed
- **`information_exposure` scanner had zero soft-404 detection.** A host that
  returns HTTP 200 with the same catch-all page for any unmatched path (SPA
  routing, Netlify/Vercel-style static hosts, custom error pages) produced one
  false-positive "exposed sensitive file" finding per probed path — nine
  identical findings (`status=200, length=793`) from one not-found page,
  exactly as seen in the reported scan. Fixed with a baseline check
  (`app/scanners/information_exposure.py`): before probing the fixed
  sensitive-path list, fetch one definitely-nonexistent path once; any
  sensitive-path response whose `(status_code, content length)` exactly
  matches that baseline is now skipped as the same catch-all page, not a
  finding. A genuinely exposed file (real, path-specific content) essentially
  never happens to match a random baseline path's length exactly, so this
  doesn't risk suppressing true positives — confirmed live: a real `.env`
  exposure was still correctly flagged (exactly 1 finding) even on a host
  whose other 8 probed paths all hit the same catch-all baseline.
- **Same scanner also dropped non-default ports when building probe URLs** —
  `httpx.URL.host` excludes the port, so `root = f"{parsed.scheme}://
  {parsed.host}"` silently sent every probe to the target's default port
  (80/443) instead of the port actually specified in the scan target. Found
  while live-verifying the soft-404 fix above (probes went to a dead port,
  producing misleadingly "clean" results for the wrong reason). Fixed by
  reconstructing the root URL from `parsed.netloc` (the full authority,
  port included when present) instead of `parsed.host` alone.
- **`OllamaProvider`'s per-call timeout was hardcoded at 30.0s with no way to
  configure it**, and `scan classify` never passed one through to the
  constructor at all. 30s is routinely too short for a CPU-bound local model
  doing structured-JSON generation — with `max_repair_attempts=1`, a single
  classification can need two sequential 30s-capped round-trips. This
  produced a classify stage where nearly every call silently fell back
  (`source="fallback"`) even though Ollama itself was reachable and working —
  confirmed from the reported scan's classification table (1 AI success out
  of ~30 endpoints, the rest fallback). Fixed: `LLMConfig` gains a real,
  configurable `timeout` field (`app/config/settings.py`, default raised to
  60.0), and `scan classify` (`app/cli/main.py`) now actually passes
  `cfg.llm.timeout` through to `OllamaProvider`. Distinct from (and smaller
  than) the classify-stage *subprocess* timeout fixed in 0.16.1 — that one
  bounds the whole stage across all endpoints; this one bounds a single model
  call.
- Tests: 4 new cases in `tests/test_information_exposure_scanner.py` (soft-404
  catch-all produces zero findings, a real exposure still flagged despite a
  catch-all baseline, fail-open when the baseline probe itself errors,
  non-default port preserved in probe URLs), 2 new cases in
  `tests/test_settings.py` (timeout default, timeout configurability), 1 new
  case in `tests/test_cli_smoke.py` (confirms `scan classify` actually passes
  `cfg.llm.timeout` through to `OllamaProvider`'s constructor, via a spy on
  `__init__`). All existing tests for the affected files still pass unchanged.
  403 tests passing overall (was 402), 0 failing.

### Notes
- None of these three were visible from the unit test suite alone — all three
  came from actually reading the source against a real, reported scan result
  and, for the two scanner-level bugs, re-verifying with real (non-mocked)
  local HTTP servers reproducing the exact reported pattern, since a
  MockTransport-based unit test can silently hide a bug like "wrong port" if
  the mock doesn't check what URL it was actually called with.

## [0.16.1] - Fix: quick-scan `classify` stage timing out at 300s
### Fixed
- **Real bug, reported from live use**: a quick-scan against a real target
  with local Ollama running reliably timed out at the `classify` stage —
  `"... scan classify ... exceeded 300.0s timeout"`. Root cause: `scan
  classify` makes one sequential Ollama inference call per discovered
  endpoint/parameter pair (up to `max_items`, default 200), so its real
  wall-clock cost scales with both attack-surface size and local model
  latency — a flat 300s subprocess timeout, fine for `crawl`/`discover-js`,
  was routinely too short for it on anything but a tiny target, especially on
  CPU-only local inference.
- `app/dashboard/quickscan.py` — new `STAGE_TIMEOUTS` dict replaces the flat
  `300.0` passed to every stage's subprocess call: `classify` now gets 1800s,
  `test` gets 600s (same scaling concern, hasn't been reported as a problem
  but shares the pattern), `crawl`/`discover-js`/`verify`/`report` keep the
  original 300s.
- **Also fixed a code-duplication bug this surfaced**: the same flat `300.0`
  existed in three separate places — once in `quickscan.py`'s
  `run_remaining_pipeline` (used by the dashboard) and twice more, duplicated,
  in `app/cli/main.py`'s `scan quickstart` command (added in 0.15.1, before
  this inconsistency was visible). All three now read from the same
  `STAGE_TIMEOUTS` dict, imported into `main.py` rather than hardcoded
  separately, so a future timeout adjustment only needs to happen in one
  place.
- `scan quickstart`'s terminal output now notes, specifically for the
  `classify` stage, that it can take a while on a large target or slow local
  model — so a long wait there doesn't look like a hang.
- Documented remaining escape hatch for exceptionally large targets or
  unusually slow models: `scan classify <id> --config <path>` run directly
  from the terminal has no timeout of its own at all — only this
  subprocess-orchestration wrapper imposes one.
- Tests: 3 new regression cases in `tests/test_quickscan.py` — asserts
  `classify`'s timeout exceeds `crawl`'s, asserts every pipeline stage has an
  entry in `STAGE_TIMEOUTS`, and asserts `run_remaining_pipeline` actually
  passes the per-stage value through to the runner (not just that the dict
  exists). 396 tests passing overall (was 393), 0 failing.

## [0.16.0] - Dashboard usability pass: hero UI + live progress bar
### Added
- `app/dashboard/templates.py` — full visual redesign: modern dark theme
  (gradient-accented, card-based), and a home page rebuilt around a single
  "paste a URL and go" hero (large URL input + Scan button). Mode and the
  Ollama model override remain real form fields (still required by existing
  tests and by operators who need them) but are now tucked into a collapsed
  `<details>` "Advanced options" block instead of shown by default. Defaults
  to `mode=passive`.
- `app/dashboard/progress_store.py` — new, deliberately in-memory (not
  persisted) per-process module tracking which CLI pipeline stage a
  quick-started scan is currently running. Exists because the database's own
  `ScanState` can't distinguish `discover-js` from `classify` while either is
  running (`scans.status` stays `"discovery"` for both — only `classify`
  advances it, at the very end); this fills that gap without adding any new
  persisted state or touching `app/core/lifecycle.py`, which remains the sole
  source of truth for actual scan state.
- `app/dashboard/quickscan.py` — `run_remaining_pipeline` gains an optional
  `progress_cb: Callable[[str, str], None] | None = None` parameter, called
  `(stage, "running")` before each stage and `(stage, "done")` /
  `(stage, "failed")` after. Fully backward compatible — default `None`,
  every existing caller/test unchanged.
- `app/dashboard/app.py` — new `GET /scans/{scan_id}/progress` route returning
  `{stage, stage_status, label, percent, is_terminal}` JSON. Two-tier: prefers
  the live `progress_store` entry, falls back to a new
  `_derive_stage_from_db_status` mapping (coarser, but always returns
  something sensible — e.g. for scans run entirely via the CLI, or after a
  dashboard restart). `is_terminal` is always decided from the database's real
  `ScanState` (COMPLETE/STOPPED), never from progress_store alone.
- Scan overview page: shows a live, auto-polling (`fetch()` every ~1.2s, plain
  JS, no new dependency, no websockets) progress bar with a spinner and a row
  of stage chips (crawl / discover-js / classify / test / verify / report)
  for any non-terminal scan, reloading once `is_terminal` is true to reveal
  the original static counts/links view — unchanged for already-terminal
  scans.
- **Real bug found and fixed during implementation**: embedding
  `json.dumps(scan_id)` into the progress script block through Jinja2's
  default `autoescape=True` HTML-escaped the JSON's quote characters,
  producing broken JavaScript, not just cosmetically wrong output. Fixed by
  wrapping that one value in `Markup()` — safe specifically because `scan_id`
  is SENTINEL's own generated UUID, never target-controlled, unlike every
  other interpolation in this template module. Caught by a new regression
  test (`test_scan_overview_shows_progress_bar_for_non_terminal_scan`)
  asserting the raw scan ID string appears in the rendered output.
- `docs/dashboard.md` — new section documenting the redesign, the two-tier
  progress data source, and the autoescape bug/fix.
- Tests: `tests/test_progress_store.py` (11), 4 new cases in
  `tests/test_quickscan.py` covering `progress_cb` wiring (running/done
  sequence, failure reporting, exception handling, backward-compat without
  the callback), 5 new cases in `tests/test_dashboard.py` covering the
  `/progress` route (live entry, DB fallback, 404) and the overview page's
  conditional progress-bar rendering. Verified live end-to-end against a
  real local scan: polled `/progress` through actual crawl -> discover-js ->
  test -> report stage transitions, confirmed `percent` increases
  monotonically to 100 and `is_terminal` flips to `true` exactly when the
  scan reaches `COMPLETE`. 393 tests passing overall (was 373), 0 failing.

### Notes
- This was a usability-focused pass requested ahead of further feature work
  (9c remains the next item in the Phase 9 work queue) — no scanner or
  detection logic changed in this release.

## [0.15.1] - `scan quickstart` CLI command
### Added
- `app/cli/main.py` — new `sentinel scan quickstart <url>` command: runs the
  entire lifecycle (create -> crawl -> discover-js -> classify -> test ->
  verify -> report) from nothing but a URL, in one synchronous terminal
  command with per-stage progress output. Reuses the exact same, already-
  tested code path as the dashboard's quick-scan
  (`app/dashboard/quickscan.py`'s `parse_target_input`/`build_temp_config`/
  `run_scan_create`) rather than duplicating any config-generation or scope-
  narrowing logic — nothing about scope enforcement, mode gating, or
  lifecycle transitions is bypassed or special-cased for this command.
  Defaults to `--mode passive`. Unlike the dashboard's background-task
  version, this command runs synchronously (a terminal invocation is
  naturally something the operator waits on) and does not delete the
  generated temp config afterward, so individual stages can be re-run by hand
  if something needs re-investigation.
- Verified with a live end-to-end run against a local loopback test server
  (not just unit tests): `scan quickstart` correctly created a scan, crawled
  pages, discovered a form and its parameters, classified them (gracefully
  falling back since no Ollama was reachable in the verification
  environment — the existing Phase 4 fallback path, unchanged), ran
  passive-mode scanners, verified/correlated, and generated all three report
  formats (JSON/Markdown/HTML) with correct content.
- **Pre-existing issue observed during this verification, NOT introduced by
  this change**: `scan test`'s host-level URL reconstruction
  (`f"{default_scheme}://{host.hostname}/"`) drops a non-standard port when
  the stored hostname doesn't include one, causing host-level scanners
  (`security_headers`, etc.) to fail against a target on a port other than
  80/443. Doesn't affect ordinary `https://example.com`-style targets. Not
  fixed here — flagged for a future, separately-scoped fix.
- 373 tests still passing (no test changes needed for this command — it's a
  thin composition of already-tested functions; see the file's own docstring
  for what it does and does not add).
- Bump version to 0.15.1.

## [0.15.0] - Role-Swap Authorization + Race Condition Detection (Phase 9b)
### Added
- `app/scanners/role_swap_authorization.py` — `RoleSwapAuthorizationScanner`:
  closes a gap `IdentityAuthorizationScanner` (Phase 8) explicitly documents —
  SENTINEL didn't know which identity owns the object at a given URL, so it
  could only detect "no differentiation across identities," never a genuine
  cross-identity access to a *known* object. New optional field
  `AuthenticationContext.owned_id` (threaded through
  `AuthContextConfig`/`AuthContextEntry`) lets the operator declare which
  object ID a given identity genuinely owns. When a request's query parameter
  value matches a configured identity's `owned_id`, the scanner tests the
  classic role-swap technique directly: does a *different* identity's own
  credentials also succeed against that exact URL? Confirms the declared
  owner's own baseline access first, so a broadly-broken endpoint never
  produces a false positive. Confidence capped at `"medium"` (stronger than
  Phase 8's `"low"` — real declared ownership, not response-similarity
  inference — but `owned_id` is still an operator assertion SENTINEL doesn't
  independently verify). Requires ACTIVE mode and
  `parameter_location == "query"` (form/JSON-body values aren't recoverable
  from the URL alone — documented limitation). Registered as a parameter-level
  scanner (no orchestrator dispatch-set changes needed).
- `app/scanners/race_condition.py` — `RaceConditionScanner`: fires N
  concurrent requests at a state-changing endpoint and flags it when more
  requests succeed than the operator declares possible for a
  correctly-serialized operation. **Strictly opt-in** — per this project's
  explicit design constraint for this feature (a meaningfully different risk
  than every other scanner's single-request model), this scanner does nothing
  at all unless the exact endpoint is named in the new
  `target.race_condition_endpoints` config list
  (`RaceConditionEndpointEntry`: `path` + `method`, exact match, no
  wildcards). `concurrency` is hard-capped at 10 by a Pydantic validator
  regardless of what's configured. `TestOrchestrator.run_endpoint_level` now
  resolves this allowlist (new `RaceConditionAllowlistEntry`,
  `_resolve_race_condition_config`) and attaches the match onto
  `ScanTarget.race_condition_config` (new field — every other scanner ignores
  it, same pattern as `form_fields`); `"race_condition"` added to
  `_ENDPOINT_LEVEL_SCANNERS`. Confidence capped at `"low"` (response-code
  counting only, no visibility into actual target state); severity `"high"`
  when it fires. Requires ACTIVE mode.
- **Honest, documented limitation for race_condition**: SENTINEL's shared
  `RateLimiter` paces every outbound request by design, so this scanner's
  concurrent requests aren't delivered with true sub-millisecond
  simultaneity — spaced by roughly `1 / requests_per_second` at minimum. Noted
  plainly in the module docstring and `docs/scanners.md` rather than
  overselling detection strength; an operator running a rigorous
  race-condition assessment should temporarily raise
  `limits.requests_per_second` for that scan (this scanner does not do so
  automatically — silently changing global scan pacing as a side effect of
  one endpoint's config would be a surprising interaction with a control that
  exists for good reasons).
- `app/reporting/knowledge_base.py` — new `"race_condition"` entry (CWE-362).
  `role_swap_authorization` reuses the existing `"idor_bola"` entry (CWE-639) —
  same vulnerability class as `IdentityAuthorizationScanner`.
- `configs/example.yaml` — new commented-out examples for `owned_id` and
  `race_condition_endpoints`, disabled by default (consistent with every other
  optional feature in this file).
- `docs/scanners.md` — new sections for both scanners.
- Tests: `tests/test_role_swap_authorization_scanner.py` (7),
  `tests/test_race_condition_scanner.py` (4), two new cases in
  `tests/test_test_orchestrator.py` covering allowlist resolution, seven new
  cases in `tests/test_settings.py` covering `owned_id` and
  `race_condition_endpoints` parsing/validation. Three pre-existing
  `test_test_orchestrator.py` assertions updated for the new
  `role_swap_authorization` scanner's parameter-level scanner-count
  contribution (it's active-mode-only, so safe-mode skip counts also moved).
  373 tests passing overall (was 353), 0 failing.

### Notes
- Phase 9b's original scope also mentioned tenant-ID/Host-header swapping as
  an alternative technique; this implementation uses query-parameter value
  substitution against operator-declared `owned_id` instead, since it's the
  more broadly applicable and directly testable version of the same
  underlying idea (a URL parameter is far more commonly how object IDs are
  addressed than a Host-header-encoded tenant). Host-header-based
  multi-tenancy testing remains a possible future extension if an operator's
  target needs it specifically.
- Remaining Phase 9-adjacent work queue item: 9c (subdomain enum + tech-version
  advisory flagging) — see the continuation prompt's work queue.

## [0.14.0] - JavaScript Secret Scanning (Phase 9a)
### Added
- `app/intelligence/secrets.py` — `scan_js_for_secrets()`: regex-based detection
  of hardcoded-secret-shaped patterns in JavaScript source text (AWS access key
  IDs, Google API keys, Stripe live/publishable keys, GitHub tokens, Slack
  tokens, PEM private key headers, JWT-shaped literals, and three generic
  patterns for quoted `api_key`/`secret_key`/`access_token`/`client_secret`
  assignments, quoted `password` assignments, and `Bearer <token>` literals).
  Same philosophy as Phase 3's `app/intelligence/javascript.py`: pattern
  matching, not a JS parser, deliberate false negatives on obfuscated/
  dynamically-built secrets accepted as a tradeoff for zero external
  dependencies and predictable behavior. A small denylist filters common
  placeholder values (`your_api_key_here`, `changeme`, etc.) that would
  otherwise trip the generic patterns on every `.env.example`-shaped file.
- **Redaction is enforced at the module boundary, not left to callers.**
  `SecretMatch` never carries the full matched value — only `.redacted` (a
  short kind-specific prefix plus asterisks). This is the same "credentials
  are never stored, only referenced" principle from `AuthenticationContext`
  (Phase 1) applied to scan *output*: a real credential found in a target's
  shipped JS is never written to SENTINEL's own database in plaintext.
- Matches are deduplicated within a single file by `(kind, redacted)` — a
  bundled/minified script referencing the same constant dozens of times
  produces one finding, not dozens.
- `app/cli/main.py`'s `scan discover-js` command now runs
  `scan_js_for_secrets()` against every inline `<script>` block and every
  fetched external script, alongside the existing route/GraphQL/WebSocket
  extraction it already did. Each source script (or inline-script page) that
  produces matches gets one `Test` row (`scanner_name="js_secret_scan"`,
  `vulnerability_class="information_exposure"`) reusing the same
  `get_or_create_endpoint(..., source="javascript")` pattern route extraction
  already uses, and one `Finding`/`Evidence` pair per matched secret via the
  existing `FindingsRepository.create_finding_from_normalized` — no new
  persistence pathway, reusing Phase 1's repository layer exactly as detection
  scanners (Phase 6+) do. Confidence: `"high"` only for the unambiguous PEM
  private-key header, `"medium"` for vendor-specific key shapes (the format
  itself is a strong signal), `"low"` for everything else — consistent with
  every other scanner's confidence discipline (docs/architecture.md §21-22: max
  automated confidence is `"high"`, and here almost nothing reaches even that).
  The command's final summary line now reports a redacted-secret count
  alongside its existing route/graphql/websocket/source-map counts.
- `docs/scanners.md` — new "JavaScript secret scanning" section: pattern
  classes, confidence rationale, redaction guarantee, and known limitations
  (no entropy-based detection, no AST/constant-folding, `process.env`-sourced
  secrets are correctly invisible since there's no literal to match).
- Tests: `tests/test_secrets.py` — 14 tests covering each pattern class,
  placeholder filtering, redaction (asserts the full secret value is never
  present in `SecretMatch.redacted`), deduplication, and confidence-level
  validity. 353 tests passing overall (was 339), 0 failing.

### Notes
- This is the accepted, narrow alternative to the declined "auto-generate
  exploits" work (see the standing boundary in this project's continuation
  prompt, §7) applied to a different concern: it flags a *lead* (a secret
  might be exposed) for human follow-up, exactly like `idor_candidate`'s
  "here's a candidate, not a confirmed finding" pattern — it never attempts to
  validate whether a matched credential is live, never calls out to a
  third-party API to check, and never does anything with a matched value
  beyond redacting and reporting its shape.
- `scan_js_for_secrets()` is intentionally *not* a `DeterministicScanner` — it
  has no `ScanTarget`, doesn't run during `scan test`, and isn't gated by scan
  mode. It's a content-inspection pass over JavaScript SENTINEL already fetched
  during discovery, not a new class of request against the target, so passive/
  safe/active mode gating (`app/scanners/base.py`'s `mode_allows()`) doesn't
  apply to it the way it applies to scanners that make new requests.
- Remaining Phase 9a-adjacent work queue items (9b: business-logic/authz
  role-swapping + race conditions, 9c: subdomain enum + tech-version advisory
  flagging) are still open — see the continuation prompt's work queue.

## [0.13.0] - OOB Callback System
### Added
- `app/oob/client.py` — `OOBClient`: generates unguessable correlation IDs
  (`secrets.token_hex`, not `uuid4` — these go into URLs sent to a third-party
  target), registers them before sending a payload, waits, and checks for a
  matching interaction. Opens its own short-lived DB connection per call rather
  than threading a session through every scanner.
- `app/oob/listener.py` — `OOBListener`: standalone, dependency-free HTTP
  listener built on raw `asyncio` sockets (not a framework — needs to accept
  literally any request an arbitrary target HTTP client sends). Started via
  `sentinel oob listen`, logs every request whose path matches
  `/oob/<correlation_id>` to the same SQLite file a scan uses.
- `app/storage/models.py` — `OOBCorrelation`, `OOBInteraction` tables.
- `app/storage/repository.py` — `OOBRepository`.
- `app/scanners/ssrf.py`, `xxe.py` — both scanners now run TWO independent
  techniques when `target.oob_client` is configured: the original
  reflection-based check (low confidence, catches only non-blind cases) plus a
  new OOB-based check (high confidence, direct network proof, catches BLIND
  SSRF/XXE for the first time). XXE's OOB payload points the external entity at
  the callback URL instead of `file:///etc/passwd` — a more universal technique
  since it doesn't depend on any particular file existing.
- `app/scanners/base.py` — `ScanTarget.oob_client`/`oob_scan_id` fields.
- `app/core/test_orchestrator.py` — `oob_client`/`scan_id` constructor
  parameters, threaded into parameter-level (SSRF) and form-level (XXE) scans.
- `app/config/settings.py` — `target.oob` (disabled by default — must be
  explicitly enabled per docs/architecture.md §27).
- CLI: `sentinel oob listen --host --port --storage-path` — standalone listener
  process. `scan test` now builds an `OOBClient` and passes it to the
  orchestrator when `target.oob.enabled` is true.
- `docs/oob.md` — full architecture, enabling instructions, and explicit
  documented limitations (HTTP-only, no DNS-level confirmation, no wildcard
  subdomains, adds real wall-clock time, no listener authentication).
- Tests: `test_oob_listener.py` (11 tests — pure parsing logic plus real-socket
  integration tests including a malformed-request resilience check),
  `test_oob_client.py` (5 tests — including a full realistic sequence with a
  real running listener and a concurrent simulated callback),
  `test_ssrf_oob.py`, `test_xxe_oob.py` (10 tests combined — stub-based,
  verifying both detection paths run correctly, findings compose when both
  confirm, and existing Phase 7 behavior is fully preserved when OOB isn't
  configured) — 26 new tests.

### Notes
- This is the direct answer to a gap every prior phase since Phase 7 explicitly
  flagged in code and docs: "blind SSRF/XXE requires OOB infrastructure, not
  built yet." It's now built, with its own honestly-documented limitations
  (HTTP-only, no DNS confirmation) rather than overclaiming completeness.
- Existing SSRF/XXE reflection-based behavior is completely unchanged when
  `target.oob` isn't configured — this is purely additive.
- The listener is a genuinely separate long-running process the operator must
  start themselves, pointed at the same database file. This is a different
  operational model than every other SENTINEL component (which run as one-shot
  CLI commands) — worth understanding before relying on it for a real scan.

## [0.11.0] - Phase 11 - Dashboard
### Added
- `app/dashboard/app.py` — `create_dashboard_app()`: a FastAPI app with five
  read-only routes (scan list, scan overview, findings, attack surface,
  classifications). No route creates, modifies, or deletes anything — every
  mutation still happens exclusively through `scan ...` CLI commands.
  FastAPI/uvicorn/jinja2 are optional dependencies (`pip install -e
  ".[dashboard]"`), same graceful-unavailable pattern as Playwright (Phase 3) and
  `websockets` (Phase 8): `DashboardUnavailable` is raised with a clear
  pip-install hint rather than a bare `ImportError`.
- `app/dashboard/templates.py` — Jinja2 templates with `autoescape=True` for
  every page except `/findings`, which directly reuses Phase 10's
  `html_renderer.render()` output instead of re-implementing findings display
  with a second escaping mechanism.
- `app/storage/repository.py` — `ScanRepository.list_all_with_target()`,
  `IntelligenceRepository.list_for_scan_with_context()` (joins Classification with
  Endpoint/Parameter for human-readable display).
- CLI: `sentinel dashboard --config ... [--host 127.0.0.1] [--port 8000]` — binds
  to localhost by default, prints an explicit stderr warning (not a refusal) if
  `--host` is set to anything else, since this server has no authentication.
- `docs/dashboard.md` — routes table, security posture (no auth — read this before
  running anywhere but your own machine), the double-escaping bug found and fixed
  during this phase, and explicit scope limitations.
- Tests: `tests/test_dashboard.py` — all five routes, 404 handling for unknown
  scans, empty-state handling (no scans / no classifications), and a dedicated
  hostile-endpoint-path test that caught a real double-escaping bug during
  development — 9 new tests (288 total, all passing). Also manually verified with
  a real running `uvicorn` server (not just the test client) hit via `curl`.

### Notes
- **Real bug found and fixed during this phase, not simulated:** the outer page
  layout initially re-escaped each page's already-escaped sub-template output,
  corrupting `&lt;` into `&amp;lt;` instead of displaying it correctly. The
  hostile-endpoint-path test failed on the very first run with output that
  contained neither the raw payload nor the expected escaped form — exactly the
  double-escaping signature. Fixed by wrapping pre-rendered body content in
  `markupsafe.Markup()` before handing it to the outer layout template. Kept as a
  permanent regression test, not just a one-off fix.
- No authentication on the dashboard server — a deliberate, clearly-documented
  scope boundary for this phase, not an oversight. See docs/dashboard.md before
  considering any deployment beyond localhost.
- No live/streaming updates — every page queries the database fresh per request;
  refresh to see new data from an in-progress or newly-completed scan stage.
- Verified this phase against a real running server via `curl`, in addition to the
  usual `httpx.ASGITransport`-based test suite — the one phase so far where "no
  live target available in my sandbox" doesn't apply, since the dashboard serves
  SENTINEL's own database, not a scanned target.

## [0.10.0] - Phase 10 - Reporting
### Added
- `app/reporting/disposition.py` — `disposition()`: maps
  `(verification_status, confidence)` onto the report-facing categories
  docs/architecture.md §40 requires (Confirmed/Likely/Potential/Informational/
  Requires Manual Verification). The "Confirmed" mapping exists for
  completeness only — nothing in this codebase ever produces `confidence ==
  "confirmed"`, matching Phase 9's hard cap. `approximate_cvss()`: a clearly-labeled
  severity-based estimate, not a real CVSS vector calculation.
- `app/reporting/knowledge_base.py` — static CWE ID / impact / remediation text
  for all 18 vulnerability classes SENTINEL's scanners produce. A dedicated test
  greps every scanner file for its `vulnerability_class` and asserts full
  knowledge-base coverage, so a future scanner with no matching entry fails CI
  rather than silently shipping blank guidance.
- `app/reporting/models.py` — `ReportData`/`ReportFinding`/`CorrelationSummary`
  dataclasses; the single shape all three renderers consume.
- `app/reporting/builder.py` — `ReportBuilder`: assembles `ReportData` from
  Findings/Evidence/Correlations for a scan. **Excludes `false_positive` findings
  from the main report entirely** (moved to `excluded_false_positives`, shown only
  in a clearly-labeled appendix) rather than downgrading them to a low disposition
  — matching the non-negotiable rule against reporting speculative results.
- `app/reporting/renderers/{json,markdown,html}_renderer.py` — three renderers
  over the same `ReportData`. The HTML renderer runs every target-originated string
  (titles, evidence, matched_endpoint, target name) through `html.escape()` before
  writing it — a malicious target could otherwise inject markup into a report a
  human later opens. Dedicated tests inject `<script>`/`<img onerror=...>` payloads
  into every such field and assert none appear unescaped in the output.
- CLI: `sentinel scan report <scan_id> --format {json,markdown,html,all}
  --output-dir <dir>` — writes `<output-dir>/<scan_id>/report.{json,md,html}`.
  Advances `CORRELATING` -> `REPORTING` -> `COMPLETE`, the final lifecycle stage.
- `docs/reporting.md` — full pipeline writeup: disposition mapping table, why
  "Confirmed" never appears, false-positive exclusion, CWE coverage guarantee,
  approximate-CVSS caveat, HTML escaping rationale.
- Tests: `test_disposition.py`, `test_knowledge_base.py` (including the
  scan-every-scanner-file coverage guard), `test_report_renderers.py` (JSON
  round-trip, Markdown structure/ordering, and — critically — HTML escaping of
  hostile titles/evidence/endpoint/target-name), `test_report_builder.py`
  (false-positive exclusion, disposition computation, summary counts, knowledge
  base population, unknown-scan error handling), extended `test_cli_smoke.py`
  (full `scan report` run writing real files to a temp directory, verifying JSON/
  Markdown/HTML content and the scan reaching the final COMPLETE state) — 27 new
  tests (279 total, all passing).

### Notes
- This phase closes the lifecycle loop: a scan can now go
  `CREATED → ... → TESTING → VERIFYING → CORRELATING → REPORTING → COMPLETE` end
  to end through the CLI alone (`scan create` → `scan crawl` → `scan discover-js`
  → `scan classify` → `scan test` → `scan verify` → `scan report`).
- No PDF renderer (HTML can be printed to PDF by any browser) and no cross-scan
  trend/regression reporting — both are reasonable future work, the latter
  explicitly slated for Phase 12 per the roadmap, not omissions from this phase's
  scope.
- Same "no live target" caveat as Phases 6-9: renderers and the builder are
  verified against hand-constructed `ReportData`/database fixtures, not output
  from a real scan against a real vulnerable application.

## [0.9.0] - Phase 9 - Verification & Correlation
### Added
- `app/scanners/util.py` — centralized `TRAVERSAL_INDICATORS` constant (previously
  duplicated identically in `path_traversal.py` and `xxe.py`) and new
  `strip_query_param()` helper (removes a query parameter entirely — used to build
  a "no payload at all" baseline URL from an already payload-bearing test URL).
  `path_traversal.py`/`xxe.py` now import the shared constant; behavior unchanged.
- `app/verification/engine.py` — `VerificationEngine`: baseline/differential
  analysis for `xss`/`ssti`/`sqli`/`path_traversal`/`xxe`/`ssrf` (re-fetches the
  endpoint with the payload-bearing parameter removed, re-applies the original
  scanner's own signature check to the baseline response — signature present in
  baseline too means false positive, absent means verified and confidence
  upgraded one step). Objective/factual classes (`security_headers`,
  `information_exposure`, `cors`, `http_method_enumeration`) are marked verified
  without a baseline request. Everything else is marked `needs_manual_review`.
  **Hard-capped at confidence `"high"` — no code path in this engine (or anywhere
  else in SENTINEL) sets `"confirmed"`.**
- `app/verification/correlation.py` — `CorrelationEngine`: groups findings by
  `(endpoint, vulnerability_class)`, requires 2+ findings from 2+ distinct
  scanner/tool names to correlate at all (same scanner twice isn't independent
  corroboration), produces `agreement`/`conflicting_evidence`/
  `insufficient_correlation` groups with a `combined_confidence`. Deliberately
  does NOT mutate individual `Finding` rows — correlation is an additive
  read-model, not a silent overwrite of each source's own assessment.
- `app/storage/models.py` — `Finding.verification_status` column (defaults to
  `"unverified"`); new `Correlation` table.
- `app/storage/repository.py` — `FindingsRepository.update_verification()`,
  `list_findings_with_source_for_scan()` (joins `Test` to expose `endpoint_id` +
  `scanner_name` as plain dicts for the database-agnostic `CorrelationEngine`),
  `create_correlation()`, `list_correlations_for_scan()`.
- CLI: `sentinel scan verify <scan_id>` — runs verification then correlation,
  advances `TESTING` -> `VERIFYING` -> `CORRELATING`.
- `docs/verification.md` — full architecture writeup: the three verification
  paths, the confidence-cap rationale, the correlation table, what Phase 9
  explicitly does NOT do (timing analysis, DOM differential analysis, re-running
  tool adapters for verification).
- Tests: `test_verification_engine.py` (all six baseline-checkable classes, the
  confidence-upgrade-capped-at-high case, baseline-fetch-failure fallback,
  missing-parameter-metadata fallback), `test_correlation_engine.py` (agreement,
  conflict, insufficient-correlation, same-tool-twice non-corroboration,
  different-endpoint/different-vulnerability-class non-grouping, and an explicit
  "never produces confirmed" assertion), extended
  `test_attack_surface_repository.py` and `test_cli_smoke.py` (full `scan verify`
  run against an intentionally-unreachable target, proving the
  verify-then-correlate-then-advance pipeline degrades gracefully to
  `needs_manual_review` when the baseline fetch itself fails, the same fail-safe
  pattern already proven for `scan test`/`scan classify`) — 21 new/updated tests
  (252 total, all passing).

### Notes
- **The confidence cap is the single most important design decision in this
  phase, stated plainly rather than left implicit:** SENTINEL will not
  automatically claim a vulnerability is "confirmed," no matter how much evidence
  accumulates through baseline checks and multi-source agreement. `"confirmed"`
  is reserved for a human sign-off step that doesn't exist in this codebase — if
  one is added in a later phase, it should be the only thing permitted to write
  that value.
- Tool-adapter (Phase 5) findings currently fall into the
  `needs_manual_review` bucket during verification, since their
  `vulnerability_class` values aren't in `VerificationEngine`'s baseline-check
  table — they're marked with a status, but not differentially re-tested.
  Extending baseline checks to tool-adapter output is reasonable future work, not
  an oversight (it would need per-tool-adapter signature knowledge this engine
  doesn't have yet).
- No timing-based or DOM-based differential analysis — only response-content
  differential analysis (docs/architecture.md §23 lists timing/DOM as additional
  techniques; both are explicitly out of scope for this phase, see
  docs/verification.md's closing section).
- Same "no live target" caveat as Phases 6-8: verified against
  `httpx.MockTransport` simulated baseline/test response pairs, not a real
  vulnerable application.

## [0.8.0] - Phase 8 - API Security
### Added
- `app/core/auth_context.py` — `AuthenticationContext`/`AuthContextConfig`:
  named identities for cross-identity authorization testing. Credential VALUES are
  never stored in config, the database, or logs — only an environment variable NAME
  is configured; the value is resolved from the environment at request time.
  `MissingCredentialError` lets callers treat an unconfigured identity as
  unavailable rather than fatal.
- `app/config/settings.py` — `AuthContextEntry` + `TargetConfig.auth_contexts`
  (defaults to empty list — fully backward compatible with every existing config).
- `app/scanners/identity_authorization.py` — **`IdentityAuthorizationScanner`, the
  real upgrade to Phase 7's honestly-limited `idor_candidate`.** With 2+ configured
  auth contexts, fetches the same URL as every identity and flags when all receive
  indistinguishable 200 responses (the exact anomaly pattern from
  docs/architecture.md §25). Without auth contexts configured, degrades to zero
  findings — `idor_candidate` remains registered and keeps running regardless, so
  behavior is unchanged for anyone not using this feature.
- `app/scanners/graphql_introspection.py` (safe, endpoint-level) — minimal
  introspection query against any endpoint with "graphql" in its URL.
- `app/scanners/websocket_auth.py` (safe, endpoint-level) — anonymous WS handshake
  attempt against `ws://`/`wss://` endpoints; `websockets` is an optional dependency
  with the same graceful-degradation pattern as Playwright (Phase 3).
- `app/scanners/http_method_enum.py` (safe, endpoint-level) — OPTIONS-only method
  enumeration via the Allow header. **Never sends PUT/DELETE/PATCH** to check if
  they're accepted (would risk real data modification) — a dedicated test asserts
  only OPTIONS is ever sent.
- `app/scanners/mass_assignment_candidate.py` (active, form-level) — submits a
  form's real fields plus one extra `role=admin` field, flags if reflected back.
- `app/scanners/base.py` — `ScanTarget.auth_contexts` field.
- `app/core/test_orchestrator.py` — new `run_endpoint_level()` category (for
  scanners needing just a URL/method, no parameter or form) and `auth_contexts`
  constructor parameter threaded through to every parameter-level scan.
- `app/cli/main.py` (`scan test`) — **bug fix + new pass**: endpoints whose `path`
  stores a full URL (WebSocket/absolute-URL routes discovered via Phase 3's JS
  intelligence) were being double-prefixed with scheme+host, producing garbage URLs
  like `https://app.example.comwss://...`; now detected and used as-is. Also loads
  `target.auth_contexts` from config and wires them into the orchestrator, and adds
  the endpoint-level scanner pass alongside the existing host/parameter/form passes.
- `pyproject.toml` — new `websocket` optional-dependency group (`websockets`).
- `docs/scanners.md` — coverage table extended; IDOR/BOLA limitation section
  rewritten to describe the conditional real-testing upgrade; new "Multi-identity
  authorization testing" section with full config example.
- Tests: `test_auth_context.py`, `test_identity_authorization_scanner.py` (including
  the exact anomaly-vs-normal-pattern distinction — flags when both identities get
  200, does NOT flag when one is denied, does NOT flag when response bodies differ
  substantially), `test_graphql_introspection_scanner.py`,
  `test_websocket_auth_scanner.py` (URL-gating and library-unavailable paths tested
  directly; a monkeypatched fake WS module tests the handshake-success path since a
  real WS server isn't available in this sandbox), `test_http_method_enum_scanner.py`
  (including an explicit assertion that only OPTIONS is ever sent),
  `test_mass_assignment_candidate_scanner.py`, rewritten `test_test_orchestrator.py`
  (updated counts for the now-19-scanner registry, new endpoint-level dispatch
  coverage), extended `test_settings.py` — 33 new/updated tests (231 total, all
  passing).

### Notes
- **The endpoint-URL bug this phase found and fixed was real, not hypothetical** —
  Phase 3's discover-js command stores full URLs (not paths) for WebSocket/absolute
  routes in `Endpoint.path`, and Phase 6/7's `scan test` command was unconditionally
  concatenating `scheme://host + path` for every endpoint, silently producing
  malformed URLs for that subset. Every scanner run against those endpoints was
  therefore hitting a URL that never existed and getting harmless-looking connection
  errors — not a crash, just quietly wrong. Worth specifically re-testing
  `discover-js` -> `scan test` against a real JS-heavy target now that this is fixed.
- `identity_authorization` and `idor_candidate` are BOTH registered and BOTH run —
  the new scanner doesn't replace the old one, it adds a stronger signal that only
  activates when the operator has actually configured credentials.
- Same "no live target" caveat as Phases 6-7: every new scanner verified against
  simulated responses via `httpx.MockTransport` (including simulated distinct-vs-
  identical authenticated response bodies for the identity comparison logic) or,
  for WebSocket, a monkeypatched fake module — not a real vulnerable application or
  a real WS server.

## [0.7.0] - Phase 7 - Advanced Detection
### Added
- Eight new scanners, each `DeterministicScanner`:
  - `ssrf.py` (active, parameter-level) — cloud-metadata/internal-service probes,
    reflected-response signature match. **Explicitly cannot catch blind SSRF**
    without real OOB infrastructure (docs/architecture.md §27, not built) — this
    limitation is stated in the module docstring and in every finding's metadata
    (`known_gap`), not just in docs.
  - `ssti.py` (active, parameter-level) — 5 template-engine-syntax probes
    (`{{7*7}}`/`${7*7}`/`<%= 7*7 %>`/`#{7*7}`/`*{7*7}`), requires the *evaluated*
    result to appear (and the literal payload to NOT appear) to avoid confusing
    evaluation with mere reflection.
  - `idor_candidate.py` (safe, parameter-level) — **honestly limited**: flags
    object-identifier-shaped parameter names as informational candidates only.
    Explicitly does not perform real IDOR/BOLA testing, which needs a multi-identity
    `AuthenticationContext` system (docs/architecture.md §25-26) that doesn't exist
    in any phase built so far — documented as the single biggest gap in current
    coverage rather than glossed over.
  - `cors.py` (safe, host-level) — spoofed-Origin reflection check, severity scales
    with `Access-Control-Allow-Credentials`.
  - `jwt_weakness.py` (safe, host-level) — passive JWT discovery + structural
    analysis: `alg: none` detection, HS256 signature verification against ~10
    well-known weak secrets (legitimate local HMAC check, never forges/replays a
    token against the server), missing `exp` claim.
  - `csrf.py` (safe, form-level — new orchestration category) — anti-CSRF token
    field-name check for state-changing forms, SameSite cookie attribute check.
  - `file_upload.py` (active, form-level) — only on upload-hinting forms; uploads a
    benign marker file with a double extension, fetches it back, checks
    Content-Type for signs of server-side execution. **Never uploads executable
    content of any kind**, and the test file is **not automatically cleaned up** —
    flagged in every finding's metadata (`cleanup_required`) and in docs/scanners.md.
  - `xxe.py` (active, form-level) — local-file-read XXE payload as raw POST/PUT body
    to form-bearing endpoints, traversal-indicator signature match (same technique
    as Phase 6's `path_traversal`).
- `app/scanners/base.py` — `ScanTarget` extended with optional `form_fields` for the
  three new form-aware scanners.
- `app/core/test_orchestrator.py` — new `run_form_level()` method and category;
  host-level set grew to include `cors`/`jwt_weakness`; `ssrf` gated by a
  URL-hinting parameter-name heuristic (mirrors `open_redirect`'s existing pattern).
- `app/scanners/registry.py` — all 14 scanners now registered.
- CLI: `sentinel scan test` now also runs the form-level pass against every
  discovered form.
- `docs/scanners.md` — full coverage table extended, with explicit, prominent
  "not automatically detectable" callouts for blind SSRF, real IDOR/BOLA, JWT
  forgery/replay, and file-upload exploitation — matching docs/architecture.md §13's
  required "automatically detectable vs. requires X" distinction.
- Tests: one file per new scanner (`test_ssrf_scanner.py`, `test_ssti_scanner.py`,
  `test_idor_candidate_scanner.py`, `test_cors_scanner.py`,
  `test_jwt_weakness_scanner.py` — including real HMAC-SHA256 verification against
  fabricated tokens, not just string matching — `test_csrf_scanner.py`,
  `test_file_upload_scanner.py`, `test_xxe_scanner.py`), rewritten
  `test_test_orchestrator.py` (updated counts for the expanded registry, new
  form-level dispatch coverage), extended `test_cli_smoke.py` (the existing
  unreachable-target `scan test` smoke test now also seeds a form, exercising the
  new form-level pass's graceful-failure path) — 38 new/updated tests (198 total,
  all passing).

### Notes
- **IDOR/BOLA is the phase's most important documented limitation, not an
  afterthought**: `idor_candidate` is explicitly informational-only. Building real
  IDOR/BOLA detection requires the `AuthenticationContext` multi-identity system
  from docs/architecture.md §26, which no phase has built yet — that's reasonable
  future work, not something to fake with a heavier-sounding scanner name.
- SSRF detection is reflection-based only; blind SSRF requires the OOB system from
  §27, also not built yet. Both gaps are stated in code (module docstrings, finding
  metadata) as well as docs — the goal is that nobody downstream mistakes a
  candidate finding for a confirmed one just because the docs weren't in front of
  them.
- File upload testing leaves a benign test file on the target if the form actually
  accepts uploads — no automated cleanup exists. Worth being aware of before running
  `scan test` in ACTIVE mode against a target where you can't easily remove
  `sentinel_test.jpg.php` yourself afterward.
- Same "no live target in my sandbox" caveat as Phase 6: every new scanner is
  verified against realistic simulated responses (fabricated JWTs with real HMAC
  signatures, simulated CORS/upload/XXE response shapes) via `httpx.MockTransport`,
  not a real vulnerable application.

## [0.6.0] - Phase 6 - Detection
### Added
- `app/scanners/base.py` — `DeterministicScanner` interface + `mode_allows()` (single
  source of truth for PASSIVE < SAFE < ACTIVE gating).
- `app/scanners/util.py` — `inject_query_param()`, shared by every parameter-level
  scanner instead of six slightly-different implementations.
- Six scanners, each `DeterministicScanner`:
  - `security_headers.py` — passive; missing CSP/X-Frame-Options/
    X-Content-Type-Options/HSTS/Referrer-Policy + Server/X-Powered-By banner
    disclosure. Confidence `high` (absence of a header is a fact, not a guess).
  - `information_exposure.py` — safe; fixed list of ~9 sensitive paths
    (`.git/HEAD`, `.env`, backup files), explicitly never flags
    `.well-known/security.txt` (a benign/expected file).
  - `open_redirect.py` — safe; single request per candidate parameter with an
    external test domain, checks `Location` header.
  - `reflected_xss.py` — safe; unique-marker raw-reflection heuristic. Explicitly
    documented as the "cheap first pass," complementing (not replacing) the
    context-aware `xsstrike` tool adapter from Phase 5.
  - `path_traversal.py` — active; `../../etc/passwd`-style payloads,
    `root:x:0:0` indicator match.
  - `sqli_error_based.py` — active; single-quote injection + known DB
    error-signature grep. Complements the `sqlmap` tool adapter for real
    boolean/time/UNION-based coverage.
- `app/scanners/registry.py` — `build_default_scanners()`.
- `app/core/test_orchestrator.py` — `TestOrchestrator`: the sole authority on
  whether a scanner runs, gated by scan mode; runs host-level scanners once per
  host, parameter-level scanners once per parameter (with a redirect-name heuristic
  additionally gating `open_redirect`); isolates and records scanner exceptions
  without aborting the run. No code path from `app/llm/`/`app/intelligence/` into
  this file — matches the same AI-advisory-only boundary from Phase 4.
- `app/storage/models.py` — `Test`, `Finding`, `Evidence` tables (the remaining
  entities from docs/architecture.md §8's schema, populated for the first time).
  `Finding.confidence` is never set to `"confirmed"` anywhere in this phase — reserved
  for Phase 9's Verification Engine.
- `app/storage/repository.py` — `FindingsRepository`
  (`create_test`/`create_finding_from_normalized`/`list_findings_for_scan`/
  `list_evidence_for_finding`). `create_finding_from_normalized` accepts the same
  `NormalizedFinding` shape tool adapters (Phase 5) already produce — scanners and
  tool adapters write to the same table through the same method.
- CLI: `sentinel scan test <scan_id>` — runs the full orchestration pass across every
  host/endpoint/parameter (capped by `--max-parameters`, default 200), persists
  results, advances INTELLIGENCE -> PRIORITIZED -> TESTING.
- `docs/scanners.md` filled in properly (was a Phase 0 stub) — full coverage table,
  explicit "not automatically detectable" list, confidence discipline explanation.
- Tests: `test_scanners_base.py`, `test_scanners_util.py`, one test file per scanner
  (mocked `SentinelHTTPClient` via `httpx.MockTransport` — same proven pattern from
  Phases 2-3), `test_test_orchestrator.py` (mode-gating, redirect-heuristic gating,
  exception isolation), extended `test_attack_surface_repository.py` and
  `test_cli_smoke.py` (full `scan test` run against an intentionally-unreachable
  target, proving every scanner's error handling and the full
  orchestration-through-lifecycle-transition pipeline work even with zero successful
  HTTP responses) — 34 new tests (160 total, all passing).
- `pyproject.toml` — `python_classes` restricted in pytest config so pytest doesn't
  try (and fail) to collect application classes named `Test*` (e.g.
  `TestOrchestrator`, the `Test` ORM model) as test classes.

### Notes
- `Classification` rows from Phase 4 (AI-recommended tests) are not yet read by
  `TestOrchestrator` — it runs its fixed scanner set against every parameter, subject
  to mode. Using AI recommendations to prioritize/narrow that set is reasonable
  future work, not required for "detection exists and works."
- Host-level findings (`security_headers`, `information_exposure`) are attached to a
  synthetic `/` GET endpoint (`source="scanner"`) since `Test`/`Finding` both require
  a real `endpoint_id` and these scanners aren't tied to one specific discovered
  endpoint.
- Same scheme-reconstruction limitation already flagged in Phase 3's discover-js:
  `scan test` derives scheme from `target.seed_urls[0]`, not per-host — fine for the
  common single-scheme case, a real limitation for mixed-scheme targets.
- I have no live target to test scanners against for real true/false positive rates
  in my sandbox — every scanner is verified against realistic *simulated* responses
  via `httpx.MockTransport` (e.g. an app that echoes a query param unescaped, an app
  that returns a MySQL error string), not a real vulnerable application. The `lab/`
  directory (mandatory per docs/architecture.md §41) still doesn't exist — building
  it against these six scanners would be a natural next step whenever you want real
  regression coverage rather than simulated coverage.

## [0.5.0] - Phase 5 - Tool Orchestration
### Added
- `app/tools/base.py` — `SecurityToolAdapter` ABC: `run()` provides shared,
  non-overridable lifecycle plumbing (scope enforcement -> availability check ->
  config validation -> command build -> timeout-bound subprocess execution -> parse
  -> normalize). No adapter can skip the scope check — it happens once, centrally.
- `app/tools/process.py` — injectable `ProcessRunner` + `default_process_runner`
  (real `asyncio.create_subprocess_exec`, timeout-bound, raises `ToolTimeoutError`).
- `app/tools/models.py` — `NormalizedFinding`, the one shape every adapter's output
  collapses to.
- `app/tools/registry.py` — `ToolRegistry` + `build_default_registry()`
  (availability/version report, no execution).
- Six adapters, each `SecurityToolAdapter` subclass:
  - `httpx.py` — ProjectDiscovery httpx (JSON-lines probing). **Discovered and
    documented a real naming collision**: the Python `httpx` package installs its own
    CLI script also named `httpx`, which can shadow the Go binary on PATH. Fails
    safely (zero findings, not garbage), and `sentinel tools list` now actively warns
    about it — see docs/tools.md.
  - `nuclei.py` — template-based scanning, severity-restricted to info/low in SAFE
    mode, requires SAFE or ACTIVE (never PASSIVE).
  - `ffuf.py` — content discovery/fuzzing, requires an explicit wordlist path (never
    auto-selected) and SAFE/ACTIVE mode.
  - `katana.py` — supplementary crawler, JSON-lines parsing.
  - `xsstrike.py` — XSS testing; no stable JSON output mode exists, so parsing is an
    explicitly-documented line-heuristic, requires ACTIVE mode, findings marked
    `confidence: low` in metadata pending Phase 9 verification.
  - `sqlmap.py` — SQL injection detection; same line-heuristic caveat as XSStrike,
    requires ACTIVE mode, and `build_command()` is hard-documented to never include
    `--dump`/`--os-shell`/`--os-pwn`/`--sql-shell` (enforced by a dedicated test that
    asserts these flags are absent from every built command).
- CLI: `sentinel tools list` — availability + version report for all six adapters,
  runs nothing.
- Tests: `test_tools_process.py` (real subprocess execution, no mocking — timeout
  path included), `test_tools_base.py` (full lifecycle incl. scope/availability/
  config-error/timeout paths via a test-only fake adapter), `test_tools_registry.py`,
  and one test file per adapter (build_command flag correctness, parse/normalize
  against realistic sample output, and a full `run()` happy path via injected runner
  + monkeypatched `shutil.which`) — 44 new tests (126 total, all passing).

### Notes
- **Real bug caught during this phase, not simulated:** running `sentinel tools list`
  in the dev environment surfaced the httpx naming collision described above — kept
  as a permanent documented gotcha in docs/tools.md rather than a one-off fix, since
  anyone with the Python httpx package installed (which SENTINEL itself depends on)
  can hit this.
- Adapters are NOT wired into scan execution yet — nothing currently decides *when*
  to run one based on a scan's Phase 4 classifications. That orchestration/decision
  logic is Phase 6+, deliberately deferred (see docs/tools.md's closing note).
- I have no real installations of nuclei/ffuf/katana/XSStrike/sqlmap in this sandbox
  (no network access to fetch them here), so `build_command`/`parse`/`normalize` are
  verified against each tool's documented output format and an injected fake process
  runner, not a live binary. `httpx` was the one adapter I could partially
  cross-check against a real installed binary — and that check is exactly what
  surfaced the naming collision. Worth running `sentinel tools list` on your Mac with
  real tools installed before trusting the live paths for the other five.

## [0.4.0] - Phase 4 - Ollama Intelligence
### Added
- `app/llm/provider.py` — `LLMProvider` ABC: `complete_structured(prompt, schema) ->
  T | None`, `check_availability() -> bool`. Provider-agnostic by design (per
  docs/architecture.md §8); Ollama is the first and only implementation.
- `app/llm/ollama_provider.py` — `OllamaProvider`: calls Ollama's `/api/generate`
  with `format: "json"`, validates the result against the requested Pydantic schema,
  makes one bounded repair attempt (re-prompts with the validation failure) before
  giving up and returning `None`. Accepts an injectable `httpx` transport for testing
  without a real Ollama instance.
- `app/llm/schemas.py` — `EndpointClassification` (endpoint, parameter,
  classification, risk_score 0-10, recommended_tests, reason), with `classification`
  and `recommended_tests` constrained to fixed enums (`ParameterSemantic`,
  `RecommendedTest`) so the model can't recommend a test class SENTINEL doesn't
  recognize.
- `app/intelligence/reasoning.py` — `SecurityReasoningEngine`: the sole caller of
  `LLMProvider`. Every path — no provider configured, provider unreachable, provider
  returns `None`, provider raises — collapses to
  `ClassificationOutcome(classification=None, source="fallback")`. There is no path
  by which unvalidated or missing AI output reaches anything else.
- `app/storage/models.py`, `repository.py` — `Classification` table +
  `IntelligenceRepository` (records both AI and fallback outcomes, so it's always
  possible to audit how much of a scan's prioritization was actually AI-assisted).
- CLI: `sentinel scan classify <scan_id>` — classifies every discovered
  endpoint/parameter (capped by `--max-items`, default 200), persists results,
  advances the scan DISCOVERY -> INTELLIGENCE. Does this even when Ollama is
  completely unreachable — advisory AI failure never blocks scan progress.
- `docs/ollama.md` filled in properly (was a Phase 0 stub).
- Tests: `test_llm_schemas.py`, `test_ollama_provider.py` (mocked transport, covers
  success/repair/give-up/schema-mismatch/availability paths), `test_reasoning.py`,
  extended `test_attack_surface_repository.py` and `test_cli_smoke.py` (the latter
  seeds a scan directly via the repository layer, points config at an unreachable
  port, and asserts `scan classify` still exits 0, reports fallback, and advances the
  scan to INTELLIGENCE) — 18 new tests (82 total, all passing).

### Notes
- Classification results aren't consumed by anything yet — no test-triggering logic
  exists until tool adapters do (Phase 5+). This phase only proves the AI reasoning
  pipeline is safe and observable end to end; wiring recommendations into actual test
  execution is explicitly future work, not an oversight.
- I could not run this against a real local Ollama instance in my sandbox (no network
  access to install/run Ollama here), so `OllamaProvider` is verified via
  `httpx.MockTransport` against Ollama's documented API shape rather than a live
  instance — worth a real run with `ollama serve` + a pulled model on your Mac before
  fully trusting the live path.

## [0.3.0] - Phase 3 - JavaScript Intelligence
### Added
- `app/intelligence/javascript.py` — `extract_from_js()`: regex-based extraction of
  API routes, GraphQL endpoints, WebSocket endpoints, and source-map references
  (`//# sourceMappingURL=...`) from JS source text. Ignores cross-origin absolute
  URLs (not routes of the app being tested).
- `app/crawler/html_parser.py`, `models.py` — `PageExtraction` now also captures
  external `<script src>` URLs and inline `<script>` contents.
- `app/crawler/browser.py` — `BrowserEngine` (Playwright-based dynamic discovery):
  navigates a seed URL in headless Chromium, records every network request the page
  issues while its JS runs, classifies each against `ScopeEngine` before reporting.
  Optional dependency — `is_available()` reports False and callers skip gracefully if
  Playwright (or its browser binaries) aren't installed; this is unit-tested via
  monkeypatching since real browser launch needs binaries not installable in CI/this
  sandbox.
- `app/storage/models.py`, `repository.py` — `JavaScriptAsset` table (URL,
  has_source_map, source_map_url) + `AttackSurfaceRepository.add_javascript_asset()`
  (dedup by host+url).
- CLI: `sentinel scan discover-js <scan_id>` — re-crawls seed URLs, fetches every
  discovered script (in-scope only), extracts routes/GraphQL/WebSocket endpoints and
  source-map refs, persists them as `Endpoint`s with `source="javascript"`, runs
  browser discovery if available (`source="browser"`). Requires the scan to be in
  DISCOVERY; does not advance the lifecycle (JS/browser discovery is an additional
  discovery substep, not a new stage — Phase 4 owns the DISCOVERY -> INTELLIGENCE
  transition).
- `pyproject.toml` — new `browser` optional-dependency group (`playwright`), kept out
  of the base install since it pulls in a full browser binary.
- Tests: `test_javascript.py`, `test_browser.py`, expanded `test_html_parser.py` and
  `test_attack_surface_repository.py` — 15 new tests (64 total, all passing).

### Notes
- `discover-js` re-crawls the seed URLs rather than reusing `scan crawl`'s results,
  since page HTML isn't currently persisted between commands. This duplicates some
  HTTP work; a raw-page cache/queue table is a reasonable future optimization but
  isn't needed for correctness (every request still goes through
  scope+rate-limit-enforced `SentinelHTTPClient`), so it's deferred rather than
  gold-plated now.
- **Known architecture gap, documented explicitly rather than hidden:** Playwright's
  browser issues its own network requests outside `SentinelHTTPClient`, so SENTINEL's
  `RateLimiter` does not pace them. Every request is still scope-checked before being
  reported, but the browser can fire requests faster than our rate limit would allow
  before SENTINEL can react. `docs/architecture.md` §28 already flagged "browser when
  necessary" as the guiding principle — this is the concrete tradeoff that implies.
  Acceptable for Phase 3 (opt-in, few seed URLs); worth revisiting if browser
  discovery scope grows in a later phase.
- JS regex extraction has expected false negatives for obfuscated/dynamically-built
  URLs (e.g. `"/api/" + id`) — this is why browser-based discovery exists as a
  complement, not a replacement.

## [0.2.0] - Phase 2 - Reconnaissance
### Added
- `app/discovery/url_normalizer.py` — canonical URL form (scheme/host case, default
  ports, sorted query params, trailing slash, dropped fragment) for crawl dedup.
- `app/crawler/models.py`, `html_parser.py` — BeautifulSoup-based extraction of links,
  forms (method/action/fields), and query parameters from a page.
- `app/crawler/crawler.py` — `Crawler`: BFS traversal bounded by `max_crawl_depth` and
  `max_pages`, using `SentinelHTTPClient` (so scope + rate limiting apply to every
  request automatically), skips/continues past out-of-scope links.
- `app/intelligence/technology.py` — deterministic technology fingerprinting from
  response headers, cookies, and body markers (Server/X-Powered-By headers, framework
  session-cookie names, WordPress/Drupal/React body markers, `<meta name=generator>`),
  each detection carries a confidence level.
- `app/storage/models.py` — added `Host`, `Endpoint`, `Parameter`, `Form`,
  `Technology` tables (the attack-surface subset of docs/architecture.md §8).
- `app/storage/repository.py` — `AttackSurfaceRepository` (get-or-create + dedup for
  hosts/endpoints/parameters/forms/technologies).
- `app/core/http_client.py` — `SentinelHTTPClient` now accepts an injectable
  `transport` (used by tests via `httpx.MockTransport`; scope/rate-limit enforcement
  is unaffected either way).
- `app/config/settings.py` — added `target.seed_urls` (validated as absolute URLs).
- CLI: `sentinel scan crawl <scan_id>` — runs the crawler against `target.seed_urls`,
  persists the attack surface, advances the scan RECON -> DISCOVERY.
- Tests: `test_url_normalizer.py`, `test_html_parser.py`, `test_technology.py`,
  `test_crawler.py` (mocked HTTP transport, verifies scope enforcement + form/tech
  extraction end-to-end), `test_attack_surface_repository.py` — 25 new tests
  (49 total, all passing).

### Notes
- Traditional (non-JS-executing) crawling only, per plan — SPA/JS-driven discovery is
  Phase 3.
- `httpx`/`Katana` CLI adapters are intentionally *not* integrated yet: the
  `SecurityToolAdapter` interface they should implement doesn't exist until Phase 5.
  Phase 2's crawler instead uses SENTINEL's own scope-and-rate-limit-enforcing HTTP
  client, which is fully testable without external binaries and will happily coexist
  with the httpx/Katana adapters once Phase 5 lands (both feed the same
  `AttackSurfaceRepository`).
- Technology fingerprinting is a small explicit signature set, not a Wappalyzer
  replacement — see `docs/scanners.md` (unchanged this phase, filled in properly at
  Phase 6+).

## [0.1.0] - Phase 1 - Core Foundation
### Added
- `app/config/settings.py` — `SentinelConfig` (Pydantic Settings): YAML + env-var
  loading, refuses an empty scope allow-list at load time.
- `app/core/logging.py` — structlog setup with automatic secret-key redaction.
- `app/scope/engine.py` — `ScopeEngine`: exact-host / wildcard-subdomain / URL-prefix
  allow+deny rules, `deny` always wins, `enforce()` raises `ScopeViolation`.
- `app/core/rate_limiter.py` — `RateLimiter`: RPS pacing, concurrency cap, global
  request budget (`RequestBudgetExceeded`), single `throttle()` context manager.
- `app/core/http_client.py` — `SentinelHTTPClient`: httpx wrapper that forces every
  request through `ScopeEngine.enforce()` and `RateLimiter.throttle()`.
- `app/storage/models.py`, `db.py`, `repository.py` — SQLAlchemy async models
  (`Target`, `Scan` — Phase 1 subset only), SQLite engine/session helpers, repository
  layer.
- `app/core/lifecycle.py` — `ScanLifecycle` state machine
  (CREATED → SCOPE_VALIDATED → ... → COMPLETE, plus STOPPED from any state).
- `app/cli/main.py` — Typer CLI: `sentinel init-db`, `sentinel scan create`,
  `sentinel scan status`.
- Tests: `test_scope_engine.py`, `test_rate_limiter.py`, `test_lifecycle.py`,
  `test_settings.py`, `test_cli_smoke.py` — 24 tests, all passing.
- Dependencies pinned in `pyproject.toml`.

### Notes
- `scan create` only validates config-level scope and advances to
  `SCOPE_VALIDATED` — no recon/discovery logic exists yet (Phase 2).
- Only `Target` and `Scan` tables exist; the remaining entities from
  `docs/architecture.md` §8 are added when the phases that populate them land.

## [0.0.1] - Phase 0 - Architecture
### Added
- Repository skeleton (`app/`, `tests/`, `lab/`, `docs/`, `configs/`, `scripts/`,
  `.github/workflows/`, `.vscode/`).
- `docs/architecture.md` — system architecture, threat model, DB design, scan lifecycle,
  scan modes, tool integration strategy, Ollama architecture.
- `docs/setup.md`, `docs/development.md`, `docs/tools.md`, `docs/ollama.md`,
  `docs/scanners.md`, `docs/testing.md`, `docs/lab.md`, `docs/github-workflow.md` (stubs
  to be filled in as their respective phases land).
- `pyproject.toml` project metadata (dependencies unpinned — Phase 1).
- `CONTRIBUTING.md`, `SECURITY.md`, `.gitignore`, `LICENSE` placeholder.
- `.github/workflows/ci.yml` placeholder (lint/type-check/test, no live scanning).
- `.vscode/` debug/task scaffolding.

### Notes
- No scanning logic, tool adapters, database, or LLM integration exist yet — by design.
