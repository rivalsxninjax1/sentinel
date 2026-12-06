# Benchmarks

SENTINEL's detection is scored against ground truth, not asserted.

## Method
1. A **truth file** (`benchmarks/truth/<target>.yaml`) lists the vulnerabilities known to exist
   (`expected`) and places known to be clean (`negatives`). It is written from knowledge of the
   target, never from SENTINEL's output — otherwise the score would be circular.
2. A scan runs against the target in `active` mode (`scripts/benchmark.sh`).
3. `sentinel benchmark score SCAN_ID --truth FILE --storage-path DB` matches findings to truth
   by **vulnerability class + URL path**.

| Term | Meaning |
| --- | --- |
| True positive | expected vulnerability matched by ≥1 finding of the same class on the same path |
| False negative | expected vulnerability no finding matched (listed in the report with a note) |
| False positive | a finding on a declared-clean place |
| Unlisted | a finding matching neither list — shown separately, never silently counted as correct |
| Recall | true positives / expected |
| Precision | matched findings / (matched findings + false positives) |
| Strict precision | same, but unlisted findings also count against SENTINEL |

Findings the verification engine already marked `false_positive` are ignored, as in reports.

## Targets
- **fixture** — `benchmarks/fixtures/vulnapp.py`, standard-library only, binds 127.0.0.1. Every
  vulnerable route has a correct `/safe/` twin. Runs in CI with a recall gate. It is a
  regression suite written by the same author as the scanners; treat 100% as "no regression".
- **juice-shop** — `bkimminich/juice-shop` in Docker, unauthenticated surface only. Entries known
  to be beyond a deterministic non-JS scanner stay in the denominator on purpose. Verify the
  entries against your Juice Shop version before quoting numbers.
- **DVWA** — not supported yet: it requires an authenticated session and SENTINEL's crawler has
  no authenticated crawling.

## Running
```bash
scripts/benchmark.sh fixture
MIN_RECALL=0.9 scripts/benchmark.sh fixture     # exit 1 on regression (used by CI)
scripts/benchmark.sh juice-shop                  # requires Docker
```
Outputs `benchmarks/results/<target>.md` and `.json`. Only scan targets you own or are
authorized to test; the fixture and Juice Shop are bound to 127.0.0.1.

## What the benchmark already found
Writing the fixture exposed a real crawler bug: query parameters of non-HTML responses
(`/download?file=…` returning text/plain) were dropped, so those endpoints were never tested for
path traversal. Fixed in v0.21.0 with a regression test.

## Results history
| Date | SENTINEL | Target | Recall | FP | Notes |
| --- | --- | --- | --- | --- | --- |
| 2026-12-06 | 0.21.1 | Juice Shop | 29% (2/7) | 0 | Found: CORS wildcard, missing CSP. Missed: `/ftp` listing, `/metrics`, SQLi search API, open redirect, DOM XSS |
| 2026-12-06 | 0.22.2 | Juice Shop | 57% (4/7) | 0 | Found: CORS, CSP, `/ftp`, `/metrics`. Missed: SQLi (API returns 200 with no error text; detector is error-based only), open redirect (route not linked), DOM XSS (out of scope). One unlisted info finding (`sid` at `/socket.io/`) |
| 2026-12-06 | 0.22.0 | fixture | 100% (13/13) | 0 | Fixture extended with metrics/listing/robots cases |

What v0.22.0 changed in response to the Juice Shop run (re-measure before quoting a new number):
- directory-listing check (common dirs + `robots.txt` Disallow paths), content-validated;
- content-validated exposure checks (Prometheus `/metrics`, actuator `/env`, `server-status`, `phpinfo`, `.git/config`, Swagger/OpenAPI);
- query parameters of requests seen by browser discovery (and of JS-literal routes) are now stored as parameters. Previously only the path was kept, so an XHR like `/rest/products/search?q=` could never reach the SQLi scanner. Needs the browser extra: `pip install -e ".[browser]" && playwright install chromium`.

Measurement note: runs before v0.22.2 on the author's machine skipped the browser step because the
`sentinel` on PATH was a global install without Playwright. Check the scan output says
`Browser discovery: used` before trusting a Juice Shop number.

Caveat on method: these checks are generic (directory listing, metrics, robots.txt are standard
recon steps), but they were prioritised because this benchmark missed them. A single target cannot
establish generalisation; add more targets before claiming a headline rate.
