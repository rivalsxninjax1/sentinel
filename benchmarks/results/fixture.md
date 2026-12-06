### Benchmark: fixture (benchmarks/fixtures/vulnapp.py)

Self-contained intentionally vulnerable app. Ground truth is the set of vulnerabilities deliberately written into it; every vulnerable route has a correctly-written /safe/ twin used to count false positives.


| Metric | Value |
| --- | --- |
| Known vulnerabilities | 13 |
| Detected (true positives) | 13 |
| **Recall** | **100%** |
| False positives (declared-clean spots flagged) | 0 |
| **Precision** | **100%** |
| Unlisted findings (not in truth file) | 2 |
| Strict precision (unlisted counted against) | 91% |

| Vulnerability class | Detected / Known |
| --- | --- |
| cors | 1 / 1 |
| csrf | 1 / 1 |
| information_exposure | 4 / 4 |
| open_redirect | 1 / 1 |
| outdated_component | 1 / 1 |
| path_traversal | 1 / 1 |
| security_headers | 1 / 1 |
| sqli | 1 / 1 |
| ssti | 1 / 1 |
| xss | 1 / 1 |

**Unlisted findings (review manually):**

- idor_bola at `/item` (info) — Object-identifier-shaped parameter 'id' — IDOR/BOLA candidate (requires multi-identity testing, not yet automated)
- idor_bola at `/safe/item` (info) — Object-identifier-shaped parameter 'id' — IDOR/BOLA candidate (requires multi-identity testing, not yet automated)
