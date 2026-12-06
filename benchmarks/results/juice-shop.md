### Benchmark: OWASP Juice Shop (bkimminich/juice-shop, unauthenticated surface)

Ground truth for the parts of Juice Shop reachable WITHOUT logging in, written from Juice Shop's published challenge list and observed behaviour — not from SENTINEL's output. Several entries are known to be outside what a deterministic, non-JS-executing scanner can find (DOM XSS, JSON-body SQLi); they stay in the denominator on purpose so the recall figure is honest. Verify each entry against your Juice Shop version before quoting numbers; challenge routes occasionally move between releases.


| Metric | Value |
| --- | --- |
| Known vulnerabilities | 7 |
| Detected (true positives) | 4 |
| **Recall** | **57%** |
| False positives (declared-clean spots flagged) | 0 |
| **Precision** | **100%** |
| Unlisted findings (not in truth file) | 1 |
| Strict precision (unlisted counted against) | 86% |

| Vulnerability class | Detected / Known |
| --- | --- |
| cors | 1 / 1 |
| information_exposure | 2 / 2 |
| open_redirect | 0 / 1 |
| security_headers | 1 / 1 |
| sqli | 0 / 1 |
| xss | 0 / 1 |

**Missed:**

- `sqli-search` (sqli at `/rest/products/search`) — Reachable only if JS/route discovery finds the API route; the SPA does not link to it.
- `open-redirect` (open_redirect at `/redirect`) — Allow-list bypass challenge; route is not linked from the SPA.
- `dom-xss-search` (xss at `/`) — DOM-based XSS in the client-side search route. Out of design scope: SENTINEL tests server-side reflection and does not execute JS.

**Unlisted findings (review manually):**

- idor_bola at `/socket.io/` (info) — Object-identifier-shaped parameter 'sid' — IDOR/BOLA candidate (requires multi-identity testing, not yet automated)
