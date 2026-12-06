# Detection Engine Coverage

## Deterministic scanners (Phase 6)

Every scanner implements `DeterministicScanner` (`app/scanners/base.py`) and uses
SENTINEL's own `SentinelHTTPClient` — no external binary, no subprocess. Scope and
rate limiting are already enforced by the HTTP client itself.

| Scanner | Vulnerability class | Required mode | Detection method | Confidence |
|---|---|---|---|---|
| `security_headers` | `security_headers` | passive | Missing CSP/X-Frame-Options/X-Content-Type-Options/HSTS/Referrer-Policy; Server/X-Powered-By disclosure | high (absence is a fact) |
| `information_exposure` | `information_exposure` | safe | Fixed list of ~9 sensitive paths (`.git/HEAD`, `.env`, backup files, etc.), flags 200+non-empty | low |
| `open_redirect` | `open_redirect` | safe | Injects an external test domain into redirect-hinting or explicitly-tested parameters, checks `Location` header | low |
| `reflected_xss` | `xss` | safe | Injects a unique HTML-syntax marker, checks for unescaped reflection in response body | low |
| `path_traversal` | `path_traversal` | active | Injects `../../../etc/passwd`-style payloads, checks for `root:x:0:0` indicators | low |
| `sqli_error_based` | `sqli` | active | Injects a single quote, checks for known DB error-message signatures (MySQL/Postgres/SQLite/Oracle/MSSQL) | low |
| `ssrf` | `ssrf` | active | Injects cloud-metadata/internal-service URLs into URL-hinting parameters, checks for reflected metadata-response signatures | low |
| `ssti` | `ssti` | active | Injects `{{7*7}}`-style expressions across 5 template-engine syntaxes, checks that the *evaluated* result (49) appears, not the literal payload | low |
| `idor_candidate` | `idor_bola` | safe | Flags object-identifier-shaped parameter names (id/user_id/order_id/uuid/etc.) — **informational only, not real IDOR testing** (see below) | info |
| `cors` | `cors` | safe | Sends a spoofed Origin header, checks whether it's reflected in Access-Control-Allow-Origin (severity scales with Access-Control-Allow-Credentials) | high |
| `jwt_weakness` | `jwt` | safe | Passively finds JWT-shaped tokens in response body/cookies, decodes header+payload without verifying signature server-side, flags `alg: none`, HS256 signed with a common weak secret (verified via local HMAC, never replayed), missing `exp` | high (structural facts) / info (weak-secret match is a fact once matched) |
| `csrf` | `csrf` | safe | For POST/PUT/DELETE/PATCH forms: checks for an anti-CSRF token field by name; checks Set-Cookie for missing/permissive SameSite | low-medium |
| `file_upload` | `unsafe_file_upload` | active | Only on upload-hinting forms: uploads a benign file with a double extension (`.jpg.php`), fetches it back, checks whether Content-Type suggests server-side execution | low-critical |
| `xxe` | `xxe` | active | Sends a local-file-read XXE payload as the raw POST/PUT body to endpoints known to accept a form body, checks for a traversal-indicator signature | critical (rare hit) |
| `identity_authorization` | `idor_bola` | active | **Real cross-identity testing** (requires 2+ configured `auth_contexts`): fetches the same URL as every configured identity, flags if all get 200 with similar bodies | low |
| `graphql_introspection` | `graphql_introspection` | safe | Sends a minimal introspection query to any endpoint with "graphql" in its URL, flags if the schema is returned | high |
| `websocket_auth` | `websocket_authorization` | safe | Attempts a WS handshake with no credentials on `ws://`/`wss://` endpoints, flags if accepted (optional dependency: `websockets`) | low |
| `http_method_enum` | `http_method_enumeration` | safe | Sends OPTIONS only (never PUT/DELETE/PATCH), flags notable methods in the Allow header | high (Allow header content is a fact) |
| `mass_assignment_candidate` | `mass_assignment` | active | Submits a form plus one extra `role=admin` field never part of the discovered form, flags if reflected back | low |

**Explicitly NOT automatically detectable by these scanners** (per
docs/architecture.md §13's required distinction):
- Stored/DOM XSS (reflected only — see `xsstrike` tool adapter, Phase 5, for
  context-aware and DOM analysis)
- Blind/boolean/time-based/UNION SQLi (error-based only — see `sqlmap` tool adapter
  for real coverage)
- **Real IDOR/BOLA — now conditionally available (Phase 8):** if the scan config
  declares 2+ `target.auth_contexts` (see docs/architecture.md §25/§26 and
  `app/core/auth_context.py`), `identity_authorization` performs genuine
  cross-identity comparison: fetching the same URL as each configured identity and
  flagging when every identity receives indistinguishable 200 responses. Without
  auth contexts configured (the default), only `idor_candidate`'s
  name-heuristic-only flagging runs, exactly as in Phase 7. Even with identities
  configured, this still doesn't confirm true object ownership — see
  `identity_authorization`'s module docstring for the exact limitation. It is a
  meaningfully stronger signal than Phase 7's placeholder, not a complete IDOR
  testing framework.
- **Blind SSRF** — `ssrf` only catches cases where the fetched internal resource's
  content is reflected back in the response. A target that fetches a URL but never
  shows you anything (blind SSRF) needs a real out-of-band callback/correlation
  server (docs/architecture.md §27), which doesn't exist yet.
- **JWT signature forgery/replay** — `jwt_weakness` verifies signatures against known
  weak secrets locally (a legitimate, well-established check) but never forges a
  token and replays it against the application to confirm the server actually
  accepts it. An `alg: none` finding means "the token's own header says this,"
  not "the server was confirmed to accept an unsigned token."
- **File upload exploitation** — `file_upload` never uploads executable content of
  any kind, only a benign marker file, and never attempts to trigger execution. A
  finding means "content-type handling looks permissive," not "code execution was
  achieved." **The uploaded test file is not automatically cleaned up** — if this
  scanner runs against a real target, check for and manually remove
  `sentinel_test.jpg.php` afterward.
- Anything requiring browser execution beyond raw-string reflection (Phase 3's
  `BrowserEngine` exists but isn't wired into detection yet)

## Why deterministic scanners exist alongside tool adapters

Per docs/architecture.md §46: "does a mature maintained tool already solve most of
this problem? If yes, integrate it; if no, implement a focused deterministic
scanner." The Phase 6 scanners are intentionally the *cheap first pass* — a single
request, a simple heuristic, no external dependency:

- `reflected_xss` (raw-reflection only) complements `xsstrike` (context-aware,
  encoding-aware, DOM-aware) — see app/tools/xsstrike.py.
- `sqli_error_based` (single quote + error grep) complements `sqlmap` (full
  boolean/time/UNION-based detection) — see app/tools/sqlmap.py.

Neither pair is redundant: the deterministic scanner runs in SAFE mode with zero
external dependencies, and the tool adapter runs in ACTIVE mode when you actually
have the binary installed and want deeper coverage.

## Confidence discipline

No scanner or adapter in SENTINEL is currently permitted to write `confidence:
"confirmed"` — every `Finding` record's confidence is `info`, `low`, `medium`, or
`high`, capturing how directly a metric was observed (e.g. a missing header is
`high` confidence because its absence is directly observable; a reflected marker is
`low` confidence because it doesn't prove exploitability). "Confirmed" is reserved
for Phase 9's Verification Engine, which doesn't exist yet — see
docs/architecture.md §22.

## Test orchestration (`app/core/test_orchestrator.py`)

`TestOrchestrator` is the sole authority on whether a scanner actually runs. It:
- gates every scanner by `mode_allows(scan_mode, scanner.required_mode)` — a scan
  configured as PASSIVE will only ever run `security_headers`.
- runs host-level scanners (`security_headers`, `information_exposure`, `cors`,
  `jwt_weakness`) once per discovered host, against the host root.
- runs parameter-level scanners once per discovered parameter, with `open_redirect`
  gated by a redirect-parameter-name heuristic (`url`, `redirect`, `next`, `return`,
  `dest`, `continue`, `target`) and `ssrf` gated by a similar URL-hinting heuristic
  (`url`, `uri`, `link`, `src`, `path`, `target`, `endpoint`, `callback`, `webhook`,
  `fetch`) so they don't fire on every parameter regardless of relevance.
- runs form-level scanners (`csrf`, `file_upload`, `xxe`, `mass_assignment_candidate`)
  once per discovered form, passing the form's field names and method — these need
  the whole form's structure, not a single parameter.
- runs endpoint-level scanners (`graphql_introspection`, `websocket_auth`,
  `http_method_enum` — Phase 8) once per discovered endpoint, needing just a URL and
  method with no specific parameter or form. Each self-gates on URL shape (GraphQL
  introspection only fires on URLs containing "graphql"; WebSocket auth only on
  `ws://`/`wss://` URLs).
- isolates scanner exceptions — one scanner's bug is logged and recorded, never
  aborts the rest of the run.

## Multi-identity authorization testing (Phase 8)

`target.auth_contexts` (see `configs/example.yaml`) declares named identities for
cross-identity IDOR/BOLA testing. Each entry names an environment variable —
**never the credential value itself** — that must hold a real header value or cookie
value at scan time:

```yaml
target:
  auth_contexts:
    - label: user_a
      kind: header
      name: Authorization
      env_var: SENTINEL_AUTH_USER_A
    - label: user_b
      kind: header
      name: Authorization
      env_var: SENTINEL_AUTH_USER_B
```

```bash
export SENTINEL_AUTH_USER_A="Bearer eyJ..."
export SENTINEL_AUTH_USER_B="Bearer eyJ..."
sentinel scan test <scan_id> --config configs/example.yaml
```

If an environment variable isn't set at scan time, `identity_authorization` treats
that identity as unavailable (logs and skips it) rather than failing the scan — the
same graceful-degradation pattern used for Ollama (Phase 4) and Playwright
(Phase 3). With fewer than 2 available identities, the scanner returns no findings,
identical to having no `auth_contexts` configured at all.

**Not yet wired**: `Classification` rows from Phase 4 (AI-recommended tests) aren't
read by the orchestrator yet. The orchestrator currently runs its fixed scanner set
against every parameter (subject to mode); using AI recommendations to prioritize or
narrow that set is reasonable future work, not required for Phase 6's "detection
exists and works" goal.

## JavaScript secret scanning (Phase 9a — post-roadmap)

`app/intelligence/secrets.py`'s `scan_js_for_secrets()` is deliberately *not* a
`DeterministicScanner` — it doesn't run during `scan test` against a
`ScanTarget`. It runs during `scan discover-js` (Phase 3's JS discovery step),
against every inline `<script>` block and every fetched external script,
alongside the existing route/GraphQL/WebSocket extraction.

Regex-based pattern matching, same philosophy as `app/intelligence/javascript.py`:
no JS parser, no entropy analysis, expected false negatives on obfuscated/
dynamically-built secrets and expected false positives on test fixtures and
placeholder values (a small denylist of common placeholders like
`your_api_key_here` is filtered out).

Detected pattern classes: AWS access key IDs, Google API keys, Stripe live/
publishable keys, GitHub tokens, Slack tokens, PEM private key headers, JWT-shaped
literals, and three generic patterns (quoted assignment to an
`api_key`/`secret_key`/`access_token`/`client_secret`-named variable, a quoted
`password` assignment, and a `Bearer <token>` literal). Confidence is `"high"`
only for the private-key header (unambiguous), `"medium"` for
vendor-specific key shapes (AWS/Google/Stripe live/GitHub/Slack — the format
itself is a strong signal), and `"low"` for everything else, including the
generic assignment patterns, which are exactly the kind of noisy lead
`idor_candidate` and `information_exposure` already document: worth surfacing,
never worth treating as confirmed.

**Redaction is structural, not a formatting nicety.** `scan_js_for_secrets()`
never returns the matched secret value — only `SecretMatch.redacted` (a short,
kind-specific prefix followed by asterisks). The CLI's `discover-js` command
persists only this redacted form into `Finding.description` /
`Evidence.content`; a real credential is never written to the SQLite database
in plaintext, matching the "credentials are never stored, only referenced"
principle (docs/architecture.md) applied to scan *output* rather than scan
*input* (`AuthenticationContext`).

Findings land with `vulnerability_class: "information_exposure"`,
`scanner_name: "js_secret_scan"`, one `Test`/endpoint per source script or
inline-script page (reusing `get_or_create_endpoint` with `source="javascript"`,
the same as route extraction), and severity `"high"` only for the private-key
case, `"medium"` otherwise — consistent with confidence, not a separate scale.

Matches within a single file are deduplicated by `(kind, redacted)` so a bundled/
minified script referencing the same constant many times produces one finding,
not dozens.

**Known limitations**: no entropy-based detection (a random-looking string with
no recognized prefix/shape is invisible to this scanner); no AST-based
constant-folding (a secret built via string concatenation or base64-wrapped at
runtime won't match); the generic assignment patterns are quote-literal only —
a secret loaded from `process.env` or a bundler-injected constant reference
never appears as a literal in the shipped JS and is correctly not flagged (there's
nothing to flag — that's the *safe* pattern).

## Role-swap authorization testing (Phase 9b)

`app/scanners/role_swap_authorization.py`'s `RoleSwapAuthorizationScanner`
closes a specific gap `IdentityAuthorizationScanner` (Phase 8) documents but
doesn't address: Phase 8's scanner can tell you "multiple identities received
an indistinguishable response to this URL" but explicitly does not know who
*owns* the object being requested — so it can't distinguish "no per-object
authorization at all" from "these two identities happen to see the same kind
of generic page."

This scanner uses a new, optional field on `AuthenticationContext`: `owned_id`
(`app/config/settings.py`'s `AuthContextEntry.owned_id`) — an operator-declared
ID (an account/order/user ID, etc.) that a given identity genuinely owns in the
target application. When a request's query parameter value matches a
configured identity's `owned_id`, the scanner has real ground truth about who
*should* be allowed to access it, and can test the technique directly: does a
*different* identity's own credentials also succeed against that exact same
URL?

Requires: `target.parameter_location == "query"` (form/JSON-body parameter
values aren't recoverable from the URL alone with the information this scanner
has — an honest, documented limitation, not an oversight), at least two
configured identities each declaring a distinct `owned_id`, and one of them
matching the current parameter value. Confirms the owner's own baseline access
succeeds before testing any other identity, so a broadly-broken endpoint
(500s for everyone) never produces a false "vulnerable" reading.

Confidence is capped at `"medium"` — stronger than Phase 8's `"low"` (this uses
real declared ownership, not response-similarity inference across N
identities), but still not `"high"`: `owned_id` is an operator assertion
SENTINEL doesn't independently verify, and a coincidental 200 (e.g. a generic
"not found" page that still returns 200) can't be fully ruled out from status
code and body length alone. Severity is `"high"` — a confirmed cross-identity
read of another identity's own known object is a serious signal even at medium
confidence. Requires ACTIVE mode, same bar as Phase 8's scanner.

## Race condition detection (Phase 9b)

`app/scanners/race_condition.py`'s `RaceConditionScanner` fires N concurrent
requests at a state-changing endpoint and flags it when more requests succeed
(2xx) than the operator says should be possible for a correctly-serialized
operation (a "redeem this coupon once" or "cast one vote" style endpoint).

**Strictly opt-in — the single biggest departure from every other scanner in
SENTINEL.** Every other scanner in the codebase runs automatically once mode
allows it; this one does nothing at all unless the operator names the exact
endpoint in `target.race_condition_endpoints`
(`app/config/settings.py`'s `RaceConditionEndpointEntry`) — an exact `path` +
`method` match, no wildcards or patterns. Sending concurrent requests at an
arbitrary state-changing endpoint (money movement, inventory, votes) is a
meaningfully different risk than every other scanner's single-request model,
per this project's standing design constraint for this feature (see the
continuation prompt's §9b). `concurrency` is further hard-capped at 10
regardless of what an operator configures
(`RaceConditionEndpointEntry`'s validator).

`TestOrchestrator` resolves this allowlist per endpoint in `run_endpoint_level`
(`RaceConditionAllowlistEntry`, matched by exact path+method) and attaches the
result to `ScanTarget.race_condition_config` — every other scanner ignores
this field entirely, the same pattern as `form_fields`.

**Honest limitation, stated plainly in the module docstring**: SENTINEL's
`RateLimiter` paces every outbound request through a shared
`requests_per_second` interval by design (a centrally-enforced control this
scanner does not bypass), so the N requests this scanner fires are not
delivered with true sub-millisecond simultaneity — they're spaced by roughly
`1 / requests_per_second` at minimum. This still catches races with a
meaningfully wide window (slow backend operations), but an operator running a
rigorous race-condition assessment should temporarily raise
`limits.requests_per_second` for that scan; this scanner does not do that
automatically, since silently changing the scan's global pacing as a side
effect of one endpoint's configuration would be a surprising interaction with
a control that exists for good reasons.

Confidence is capped at `"low"` — this scanner has no visibility into the
target's actual internal state; it only counts HTTP response codes, never
confirms N distinct real-world effects actually occurred. Severity is `"high"`
when it does fire, since a genuine race condition on a money/inventory/vote-
shaped endpoint is a serious business-logic bug regardless of the low
detection confidence. Requires ACTIVE mode.

## Information exposure checks (expanded in v0.22.0)

`information_exposure` now has three layers, all GET-only and bounded:
1. fixed sensitive files (`.env`, `.git/HEAD`, backups) — status/length heuristic, confidence `low`, with the soft-404 baseline;
2. **content-validated** endpoints — Prometheus `/metrics`, `actuator/env`, `server-status`, `phpinfo.php`, `.git/config`, Swagger/OpenAPI — reported only when the body contains the expected signature (confidence `high`), so a catch-all page cannot trigger them;
3. **directory listings** — ~14 common directory names plus up to 15 plain paths from `robots.txt` `Disallow`, reported only when the body carries an autoindex signature (Apache/nginx "Index of /", Node serve-index "listing directory /", Python "Directory listing for /").

## Technology-version advisories (Phase 9c)

`scan test` evaluates the technologies the crawl already fingerprinted
(`app/intelligence/advisories.py`) and records an `outdated_component` finding
when a *detected version* is end-of-life or from a long-unmaintained branch.

| Technology | Flagged when | Severity |
| --- | --- | --- |
| PHP | < 8.2 | medium |
| Apache httpd | < 2.4 | medium |
| nginx | < 1.22 | low |
| Microsoft-IIS | < 10.0 | medium |
| Drupal | major < 10 | medium |

What it deliberately does not do: no CVE/NVD lookup, no network access, no
claim that anything is *vulnerable*, no exploit suggestions. A version banner
is attacker-controllable and distro packages backport fixes without changing
it, so these findings are `needs_manual_review`, severity-capped at medium and
confidence-capped at medium. Extend by appending a rule to `_RULES`.

## Subdomain discovery (Phase 9c)

```bash
sentinel scan subdomains SCAN_ID --config my.yaml                 # passive (crt.sh)
sentinel scan subdomains SCAN_ID --config my.yaml --brute         # + DNS wordlist
sentinel scan subdomains SCAN_ID --config my.yaml --domain example.com
sentinel scan subdomains-review SCAN_ID dev.example.com --config my.yaml          # approve
sentinel scan subdomains-review SCAN_ID old.example.com --reject --config my.yaml
```

- Results are **candidates**. Nothing discovered is scanned or added to scope;
  approving prints the `target.scope.allow` line for you to add by hand.
- `--domain` must equal, contain, or sit under a host already in
  `target.scope.allow`, and may not be a bare public suffix (the built-in suffix
  list is small, not the full public-suffix list).
- Passive mode sends the domain name to crt.sh (third party), never to the
  target. `--brute` sends DNS queries only (~55 labels); wildcard DNS is
  detected and the results discarded. No HTTP traffic goes to the target.
- crt.sh is occasionally slow or returns errors; that is reported as a note, not
  a crash.

## Verifying scanner coverage against a real target

`scan test`'s terminal output ends with a per-scanner coverage summary,
answering a question the aggregate run/skip counts alone can't: "did scanner
X actually execute against this scan?" Each of the 21 registered scanners
gets one line with one of four statuses:

- **`ran`** — executed at least once. Says nothing about whether it found
  anything — a clean result from a scanner that ran is exactly what "no
  issues of this type" should look like.
- **`ran, but errored every time (see logs above for details)`** — executed,
  but every attempt raised an exception (connection failure, parse error,
  etc.), logged as `scanner_failed`. Distinct from `ran` deliberately: 0
  findings from a scanner that errored every time means "untested," not
  "clean" — check the logs above the summary for the actual error.
- **`skipped (mode too low)`** — never ran because the configured scan mode
  doesn't meet the scanner's `required_mode` (docs/architecture.md §29). Run
  with `--mode active` (or edit `scan.mode` in the config) to include it.
- **`never attempted (no matching host/endpoint/parameter/form)`** — never
  ran because nothing in the discovered attack surface matched what this
  scanner operates on (e.g. `csrf`/`file_upload`/`xxe` need a discovered
  `<form>`; `open_redirect`/`ssrf` need a parameter whose name matches a
  redirect/URL-shaped heuristic). More crawling/discovery, not a config
  change, is what would change this.

Two scanners get an additional note beyond the status line, because they can
show `ran` while still producing zero findings purely due to missing
*opt-in* configuration — easy to mistake for "target is clean" rather than
"not actually tested":

- **`role_swap_authorization`** needs `target.auth_contexts` with at least two
  identities each declaring a distinct `owned_id`.
- **`race_condition`** needs an explicit entry in
  `target.race_condition_endpoints` naming the exact path + method to test —
  it never runs against anything by default, even in active mode.

### Exercising every scanner against one target

To get real coverage (not just "ran, found nothing because untested") against
a target you're authorized to actively test:

```yaml
target:
  name: "full-coverage-check"
  scope:
    allow: ["your-target.example.com"]
  seed_urls: ["https://your-target.example.com/"]
  auth_contexts:
    - label: user_a
      kind: header
      name: Authorization
      env_var: SENTINEL_AUTH_USER_A
      owned_id: "123"          # an object user_a genuinely owns
    - label: user_b
      kind: header
      name: Authorization
      env_var: SENTINEL_AUTH_USER_B
      owned_id: "456"          # an object user_b genuinely owns
  race_condition_endpoints:
    - path: "/api/your-single-use-endpoint"
      method: POST
      concurrency: 5
      max_expected_successes: 1
  oob:
    enabled: true
    callback_base_url: "https://your-oob-listener.example.com"
scan:
  mode: active
storage_path: "full-coverage.db"
```

Then run the full lifecycle by hand (`scan quickstart` doesn't expose
`auth_contexts`/`race_condition_endpoints`/`oob`, so a hand-written config is
needed for full coverage, not the one-URL quick path):

```bash
sentinel scan create --config this-config.yaml
sentinel scan crawl <scan_id> --config this-config.yaml
sentinel scan discover-js <scan_id> --config this-config.yaml
sentinel scan classify <scan_id> --config this-config.yaml
sentinel scan test <scan_id> --config this-config.yaml
```

The coverage summary printed at the end of `scan test` tells you directly
whether every scanner you intended to exercise actually ran.

### Coverage is also persisted — visible in the dashboard and generated reports

The CLI coverage summary above is backed by a real database table
(`ScannerCoverage`, `app/storage/models.py`) written once at the end of
`scan test` via `ScannerCoverageRepository`. This means the same
ran/errored/skipped_mode/never_attempted breakdown is also:

- Shown on the dashboard's scan overview page (`/scans/{id}`), under a
  "Scanner Coverage" section — present whenever coverage was recorded for
  that scan, omitted entirely for scans run before this existed or that
  haven't reached the test stage yet.
- Included in every generated report: a `scanner_coverage` array in
  `report.json`, a "Scanner Coverage" table in `report.md`, and the same
  table in `report.html`.

So "did SENTINEL actually test everything I expected against this target" is
answerable from the report file alone, without needing to re-run the scan
and watch CLI stdout.

This is a brand-new table, not a new column on an existing one — added
specifically so it works against a database file from before this feature
existed, with no separate migration step (see `ScannerCoverage`'s model
docstring for why that distinction matters in a codebase with no migration
framework).
