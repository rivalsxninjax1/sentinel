# SENTINEL

[![CI](https://github.com/rivalsxninjax1/sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/rivalsxninjax1/sentinel/actions/workflows/ci.yml)

**AI-Assisted Context-Aware Web Application Security Testing and Vulnerability
Verification Platform.**

SENTINEL orchestrates specialized security tools (XSStrike, sqlmap, Nuclei, ffuf,
Katana, httpx) against **explicitly authorized** targets, uses a local Ollama model for
recon reasoning and test prioritization (never for unsupervised execution), and runs
every candidate finding through a verification and false-positive-reduction pipeline
before it's reported. See `docs/architecture.md` for the full design.

> ⚠️ **Authorized use only.** SENTINEL is built for bug bounty programs where the target
> is explicitly in scope, authorized penetration tests, applications you own, and local
> vulnerable labs / CTFs. It is not designed for, and must not be used for, scanning
> arbitrary internet targets without authorization.

## What it does

Paste a URL (CLI or dashboard) and SENTINEL runs a bounded, scope-enforced pipeline:
**crawl → JavaScript analysis → test → verify → report**.

- **21 deterministic scanners** — XSS, SQLi, SSTI, path traversal, open redirect, SSRF/XXE
  (with out-of-band confirmation), CORS, CSRF, JWT, IDOR/role-swap authorization, race
  conditions, GraphQL introspection, WebSocket auth, security headers, exposed files, and more.
- **Scope enforced in the HTTP client itself.** Every request, from every scanner and tool
  adapter, passes `ScopeEngine`; deny rules always win. An out-of-scope request cannot be sent.
- **Verification before reporting.** Candidates are re-tested against a baseline;
  false positives are excluded from reports. Confidence is capped at `high` — SENTINEL never
  labels anything "confirmed" without a human.
- **AI is advisory only.** A local Ollama model writes one post-scan verdict. It is never in
  the execution path, and every feature works with it switched off.
- **Honest coverage reporting.** Reports show which scanners ran, were skipped, or errored.
- **Version advisories and subdomain candidates.** End-of-life software is flagged from
  banners (no exploit suggestions); discovered subdomains are *candidates* that never enter
  scope until the operator approves them.
- **Reports** in JSON, Markdown and HTML (all target-controlled text escaped).

```bash
pip install -e ".[dashboard]"
sentinel scan quickstart https://your-authorized-target.example --mode safe
sentinel dashboard            # http://127.0.0.1:8000 — paste a URL, watch progress
```

## Measured results

Detection is scored against ground-truth files (`benchmarks/truth/`) written from knowledge of
each target, never from SENTINEL's own output. See `docs/benchmarks.md` for definitions and
limitations.

| Target | Known vulns | Detected | Recall | False positives |
| --- | --- | --- | --- | --- |
| Bundled fixture (`benchmarks/fixtures/vulnapp.py`), v0.22.0 | 13 | 13 | 100% | 0 |
| OWASP Juice Shop (unauthenticated surface), v0.22.2 | 7 | 4 | 57% | 0 |

Juice Shop went from 29% (v0.21.1) to 57% after fixing gaps the first run exposed: no
directory-listing check, no metrics-endpoint check, browser-observed query parameters being dropped,
and browser discovery losing everything on pages that never go network-idle. The three remaining misses
are documented: DOM XSS (needs a JS engine), open redirect (route is never linked), and SQL injection
(the search API returns a clean 200 for a quote payload, so SENTINEL's error-based detector sees
nothing). Needs the browser extra to reach the search API. History: `docs/benchmarks.md`.

The fixture is a regression suite I wrote, so 100% there means "nothing regressed", not "finds
everything". Juice Shop is the harder test: several of its issues (DOM XSS, JSON-body SQLi) are
outside what a non-JS-executing deterministic scanner can find, and they are deliberately
kept in the denominator. DVWA is not yet benchmarked because SENTINEL cannot crawl
authenticated sessions yet.

```bash
scripts/benchmark.sh fixture        # no Docker needed
scripts/benchmark.sh juice-shop     # needs Docker
```

## Known limitations

- No authenticated crawling (login-gated apps are only partly reachable).
- Does not execute JavaScript by default (Playwright is an optional extra), so DOM-based
  issues are out of scope.
- Local small models (e.g. 8B) are too slow for per-endpoint AI classification; that feature is
  off by default.
- Version advisories come from a small hand-maintained table, not a CVE database.

## Documentation

- `docs/architecture.md` — system architecture, threat model, DB design, scan lifecycle
- `docs/setup.md` — environment setup (macOS / Apple Silicon)
- `docs/development.md` — phase-by-phase development workflow
- `docs/tools.md` — external tool adapters, licensing notes
- `docs/ollama.md` — local AI reasoning layer
- `docs/scanners.md` — deterministic detection engine coverage and limitations
- `docs/verification.md` — verification engine, correlation engine, confidence cap
- `docs/reporting.md` — report pipeline, disposition mapping, CWE/CVSS approach, HTML escaping
- `docs/dashboard.md` — local web UI, routes, security posture, escaping discipline
- `docs/testing.md` — test strategy, lab-based regression testing
- `docs/benchmarks.md` — benchmark method, ground truth, how to run, limitations
- `docs/lab.md` — local vulnerable lab setup
- `docs/github-workflow.md` — commit/branch/checkpoint conventions

## License

See `LICENSE`.
