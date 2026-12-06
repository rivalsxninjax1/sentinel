# Dashboard (Phase 11)

## What it is

A local, read-only web UI over the scan database — scan status, attack surface
(hosts/endpoints/parameters/technologies), findings (reusing Phase 10's report
renderer), and AI reasoning (Phase 4's classifications). Per
docs/architecture.md §11's roadmap entry, this is the human-facing view of
everything the CLI has already produced — it does not run scans, does not trigger
scanners, and does not write to the database anywhere.

```bash
pip install -e ".[dashboard]"
sentinel dashboard --config configs/example.yaml
# -> SENTINEL dashboard running at http://127.0.0.1:8000
```

## Routes

| Route | Shows |
|---|---|
| `GET /` | Every scan: target, mode, status, start time, link to detail |
| `GET /scans/{scan_id}` | Overview: attack-surface counts, findings-by-disposition counts, AI classification counts, links to sub-pages |
| `GET /scans/{scan_id}/findings` | Full findings report — **literally calls `app.reporting.builder.ReportBuilder` + `html_renderer.render()` from Phase 10**, not a separate reimplementation |
| `GET /scans/{scan_id}/attack-surface` | Every host, its technologies, and every endpoint with its parameters |
| `GET /scans/{scan_id}/classifications` | Every AI classification (Phase 4): endpoint, parameter, classification, risk score, recommended tests, reasoning, source (ai/fallback) |

## Why FastAPI/Jinja2 are optional dependencies

Same pattern as Playwright (Phase 3) and `websockets` (Phase 8):
`app/dashboard/app.py` wraps the imports in a try/except and exposes
`is_available()`; `create_dashboard_app()` raises a clear `DashboardUnavailable`
(caught by the CLI, printed as a `pip install` hint) rather than crashing with a
bare `ImportError` if the `dashboard` extra isn't installed. The base SENTINEL
install stays lightweight for anyone who only needs the CLI/scanning pipeline.

## Security posture — read this before running it anywhere but your own machine

**There is no authentication on this server.** Anyone who can reach the bound
host/port can view every scan's findings, including reflected content from the
target application. The CLI:

- binds to `127.0.0.1` by default,
- prints an explicit warning to stderr if you pass `--host` set to anything else
  (it does not refuse — the operator may have a legitimate reason, e.g. an
  already-firewalled internal network — but it will not let you do so silently).

Do not bind this to `0.0.0.0` or otherwise expose it beyond localhost without
adding an authentication layer first. That is explicitly out of scope for this
phase; if the dashboard needs to be shared with a team, adding auth (even HTTP
basic auth in front via a reverse proxy) should happen before wider deployment,
not be assumed unnecessary because "it's just a dashboard."

## Escaping discipline

Everything the dashboard displays that originates from the *scanned target*
(endpoint paths, parameter names, technology names/versions, AI classification
reasoning text which may itself quote target content) is potentially hostile —
exactly the same threat model as Phase 10's HTML report. `app/dashboard/templates.py`
uses a Jinja2 `Environment(autoescape=True)`, so every `{{ variable }}`
interpolation is HTML-escaped automatically, rather than relying on manually
remembering to call `html.escape()` at each call site the way Phase 10's static
renderer does.

**One real bug this caught during development:** the outer page layout
(`render_page()`) initially re-escaped the already-escaped output of each page's
own sub-template, corrupting entities like `&lt;` into `&amp;lt;` instead of
displaying them correctly. Fixed by wrapping the pre-rendered, already-safe body
in `markupsafe.Markup()` before handing it to the outer layout template — Jinja2
autoescaping only escapes strings it doesn't already consider safe, and
`Markup()` is exactly how you tell it "this is already-escaped, trusted output,
don't touch it again." `tests/test_dashboard.py`'s hostile-endpoint-path test
caught this the first time it ran (the raw payload wasn't in the output, but
neither was the expected escaped form — it was double-escaped) — kept as a
permanent regression test.

The `/findings` route sidesteps this whole question by directly returning Phase
10's `html_renderer.render(report)` output as its own complete page (not wrapped
in the dashboard's layout) — reusing already-tested manual-escaping logic rather
than re-implementing findings display with a second escaping mechanism.

## Usability pass: hero UI + live progress bar

A later pass (after Phase 11) redesigned the home page and scan overview page
around one goal: paste a URL, click Scan, watch it happen — no config file, no
manual page refreshing to check progress.

**Home page**: the quick-scan form is now a single prominent URL input + Scan
button (`app/dashboard/templates.py`'s `_QUICKSCAN_FORM`). Mode and the Ollama
model override still exist as real form fields (`name="mode"`,
`name="ollama_model"`) — required by existing tests and by operators who need
them — but are tucked into a collapsed `<details>` "Advanced options" block
rather than shown by default. Defaults to `mode=passive` (the conservative
default, matching `scan quickstart`'s CLI default).

**Live progress bar**: `GET /scans/{scan_id}/progress` (new route,
`app/dashboard/app.py`) returns JSON — `{stage, stage_status, label, percent,
is_terminal}` — that the scan overview page polls every ~1.2s via plain
`fetch()` (no websockets, no new dependency) to animate a progress bar and a
row of stage chips (crawl / discover-js / classify / test / verify / report),
swapping to the normal static overview once `is_terminal` is true.

Two-tier data source, both in `app/dashboard/app.py`'s `scan_progress` route:
1. **`app/dashboard/progress_store.py`** — a new, deliberately in-memory
   (non-persisted) per-process dict, updated via a `progress_cb` callback
   threaded through `app/dashboard/quickscan.py`'s `run_remaining_pipeline`
   (optional parameter, default `None` — fully backward compatible, no
   existing caller or test needed to change). This is the *only* way to tell
   `discover-js` and `classify` apart while either is running: the database's
   own `ScanState` (`app/core/lifecycle.py`) leaves `scans.status` at
   `"discovery"` for both commands' entire duration — only `classify` advances
   it, at the very end (see `app/cli/main.py`). progress_store fills that gap
   without adding any new persisted state or touching the lifecycle state
   machine, which remains the single source of truth for actual scan state.
2. **DB-status fallback** (`_derive_stage_from_db_status` in `app.py`) — used
   whenever progress_store has no live entry (dashboard process restarted
   mid-scan, or the scan was run entirely via the CLI rather than quick-start).
   Coarser — can't distinguish `discover-js`/`classify` — but always returns
   something sensible for any valid scan ID.

`is_terminal` is always decided from the database's real `ScanState`
(`COMPLETE`/`STOPPED`), never from progress_store alone, since that's the
authoritative signal that polling should stop.

One real bug this surfaced and fixed during implementation: embedding
`json.dumps(scan_id)` into the progress script block through Jinja2's default
`autoescape=True` HTML-escapes the JSON's quote characters, producing broken
JavaScript (`var scanId = &#34;...&#34;;`), not merely cosmetically wrong
output. Fixed by wrapping that one value in `Markup()` — safe specifically
because `scan_id` is SENTINEL's own generated UUID
(`app/storage/models.py`'s `_uuid` default), never target-controlled, unlike
every other interpolation in this module.

## What Phase 11 does NOT do

- No authentication/authorization (see above).
- No websocket-pushed live updates — the progress bar above is implemented as
  plain polling (`fetch()` every ~1.2s against a small JSON endpoint), not a
  persistent connection. Simpler, and sufficient for a single-operator local
  tool; every other page (findings, attack surface, classifications) is still
  a fresh query against the current database state at request time with no
  live-refresh behavor of its own — navigate back to them (or wait for the
  overview's auto-reload on completion) to see new data.
- No tool-run history table (Phase 5's adapters aren't wired into scan execution
  yet, so there's nothing scan-specific to show beyond what `Test`/`Finding`
  already capture from deterministic scanners).
- No JS-asset listing on the attack-surface page (Phase 3 only added
  `add_javascript_asset` with get-or-create dedup, no `list_javascript_assets_for_host`
  query yet) — noted as a small gap rather than silently omitted.

## Quick-scan's classify stage is intentionally capped, not exhaustive

`scan classify`'s own default (`--max-items 200`) is meant for a deliberate,
patient run an operator watches or can cancel. Quick-scan (both the
dashboard's form and `sentinel scan quickstart`) is the opposite case —
unattended, one subprocess call per stage with a hard timeout — so
classifying 200 items there means total wall-clock time scales with BOTH
attack-surface size AND local model latency, with no bound visible until the
whole stage times out.

Confirmed live, twice: raising the classify stage's timeout (300s, then
1800s) was not enough on real targets, because the bottleneck isn't a
generous-enough budget — it's per-call latency times item count. On a
sufficiently large target or a slow local model, no timeout increase alone
fixes this; only classifying fewer items does.

`app/dashboard/quickscan.py`'s `DEFAULT_QUICKSCAN_CLASSIFY_MAX_ITEMS` (25)
caps this for quick-scan specifically — both the dashboard's background
pipeline and `scan quickstart`'s CLI loop pass `--max-items 25` to the
classify subprocess call. Verified live against a 41-endpoint test site:
classification stopped at exactly 25, not 41. `scan quickstart` exposes
`--classify-max-items` to override this per-run.

For full, exhaustive classification coverage: run `scan classify --max-items
200` (or higher) directly against a hand-written config afterward — outside
quick-scan's stage-timeout wrapper entirely, so there's no artificial ceiling
and you can watch it progress or cancel it yourself.

If classification is still slow or mostly falling back even with a small
`max_items`, the bottleneck is per-call latency specifically — raise
`llm.timeout` in your config (`app/config/settings.py`'s `LLMConfig`, default
60s) to match what your local model/hardware actually needs, or try a
smaller/faster Ollama model.

## Testing the full feature set from the dashboard — no CLI required

The quick-scan form's Advanced options now expose everything needed to
exercise every scanner from the browser alone:

- **Enable AI classification** — off by default (see above); check this to
  re-enable per-endpoint AI classification for this one run.
- **Enable AI analysis verdict** — off by default for quick-scan (see
  docs/ollama.md); check this to get `scan report`'s one-call executive
  summary/verdict for this run.
- **Advanced target config (YAML)** — a free-form textarea merged into the
  generated config's `target:` section. This is how `role_swap_authorization`
  and `race_condition` get exercised from the dashboard: both need
  structured, multi-field, operator-asserted data (which object a specific
  identity owns; which exact endpoint is safe to fire concurrent requests at)
  that can't be meaningfully auto-generated from a URL alone, and isn't a
  good fit for bespoke per-field form inputs. Paste the same
  `auth_contexts:`/`race_condition_endpoints:` shape documented in
  docs/scanners.md directly into this box. `name`, `scope`, and `seed_urls`
  in this field are ignored (not merged) — pasting a different scope here
  can't widen what the scan is actually allowed to touch beyond the URL
  already typed into the main field above.

Verified live: submitted a real quick-scan with
`race_condition_endpoints` in this field and confirmed, from the resulting
scan's own `scanner_coverage` table, that `race_condition` showed `ran` —
not `never_attempted` — proving the pasted config actually reached the
scanner, not just the generated YAML file.
