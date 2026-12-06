# Development Workflow

## Phase discipline

SENTINEL is built phase-by-phase (see the roadmap below). Each phase must be functional
and tested before the next one starts. No phase jumps ahead into later functionality.

## Roadmap

| Phase | Name | Status |
|---|---|---|
| 0 | Architecture | ✅ |
| 1 | Core Foundation | ✅ |
| 2 | Recon | ✅ |
| 3 | JavaScript Intelligence | ✅ |
| 4 | Ollama Intelligence | ✅ |
| 5 | Tool Orchestration | ✅ |
| 6 | Detection (XSS, SQLi, path traversal, open redirect, headers, info exposure) | ✅ |
| 7 | Advanced Detection (SSRF, SSTI, XXE, upload, CSRF, CORS, IDOR/BOLA, JWT) | ✅ |
| 8 | API Security (REST, GraphQL, WebSockets, authZ matrix) | ✅ |
| 9 | Verification & Correlation | ✅ |
| 10 | Reporting | ✅ |
| 11 | Dashboard | ✅ |
| — | Benchmark harness — ground-truth scoring, vulnerable fixture, CI recall gate (`app/benchmark/`) | ✅ v0.21.0 |
| 12 | Research / Advanced Intelligence | ⏳ next |

## Post-roadmap work (after Phase 12 was set as "next")

The numbered roadmap above is the original plan. The items below were built
after it, at the operator's request, tracked outside the numbered table since
they don't displace Phase 12 (still pending — see below):

| Item | Name | Status |
|---|---|---|
| — | OOB (out-of-band) callback system — blind SSRF/XXE confirmation via real interaction, `app/oob/` | ✅ |
| — | Dashboard quick-scan UI — URL input, mode select, background pipeline | ✅ |
| 9a | JavaScript secret scanning — `app/intelligence/secrets.py`, wired into `scan discover-js` | ✅ |
| 9b | Role-swap authorization (`app/scanners/role_swap_authorization.py`) + race condition detection (`app/scanners/race_condition.py`) | ✅ |
| — | `sentinel scan quickstart <url>` CLI command — full pipeline from one command | ✅ |
| — | Dashboard usability pass — hero "paste a URL" UI, live polling progress bar (`app/dashboard/progress_store.py`) | ✅ |
| 9c | Subdomain enumeration + tech-version advisory flagging | ✅ v0.20.0 |
| 12 | Research / Advanced Intelligence (attack-surface graph, adaptive test prioritization, cross-endpoint correlation, scan history comparison/regression detection) | ⏳ next |

Current scanner count: 21 (`app/scanners/registry.py`'s `build_default_scanners()`).
Current test count: see `CHANGELOG.md`'s most recent entry for the exact
number — it's updated every release; don't rely on a number copied into this
file, since it will go stale the same way the paragraph above it did.

## Per-phase checklist

1. Inspect current implementation and dependencies before changing anything.
2. Run existing tests before making changes.
3. Make the smallest reasonable change to reach the phase goal.
4. Run tests again.
5. Update relevant `docs/*.md`.
6. Update `CHANGELOG.md` and bump version if applicable.
7. Commit using conventional commit style (`feat:`, `fix:`, `refactor:`, `test:`, `docs:`).
8. Push only after tests pass.
9. Produce a phase-completion summary (goal, implemented, files changed, tests, known
   limitations, git checkpoint, next phase).

## Commands (`continue` / `fix` / `major change`)

- **"continue"** — inspect current project state, resume from the latest completed
  phase.
- **"fix"** — targeted fix only; do not touch unrelated code.
- **"major change"** — analyze architectural consequences first, explain impact, update
  architecture doc + tests + changelog, then implement.
