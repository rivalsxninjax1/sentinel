# SENTINEL Security Report — quick-scan-himalayacollege.edu.np

- **Scan ID:** 24c8f388-fdcb-4da4-b00d-bc4a6cc367e2
- **Scan mode:** active
- **Generated:** 2026-10-24T10:17:19.027260+00:00

## Summary

| Disposition | Count |
|---|---|
| Likely | 6 |

| Severity | Count |
|---|---|
| medium | 1 |
| low | 3 |
| info | 2 |

## Scanner Coverage

Which of the registered scanners actually ran against this scan — a scanner that ran and found nothing is otherwise indistinguishable from one that never ran, if you only look at the findings above. See docs/scanners.md for what each status means.

| Scanner | Status |
|---|---|
| `cors` | ran |
| `csrf` | never attempted |
| `file_upload` | never attempted |
| `graphql_introspection` | ran |
| `http_method_enum` | ran |
| `identity_authorization` | never attempted |
| `idor_candidate` | never attempted |
| `information_exposure` | ran |
| `jwt_weakness` | ran |
| `mass_assignment_candidate` | never attempted |
| `open_redirect` | never attempted |
| `path_traversal` | never attempted |
| `race_condition` | ran |
| `reflected_xss` | never attempted |
| `role_swap_authorization` | never attempted |
| `security_headers` | ran |
| `sqli_error_based` | never attempted |
| `ssrf` | never attempted |
| `ssti` | never attempted |
| `websocket_auth` | ran |
| `xxe` | never attempted |

## Likely (6)

### Missing security header: Content-Security-Policy

- **Vulnerability class:** security_headers
- **Severity:** medium
- **Confidence:** high
- **Verification status:** verified
- **Endpoint:** `https://himalayacollege.edu.np/`
- **CWE:** CWE-693 — Protection Mechanism Failure
- **Approximate CVSS (severity-based estimate):** 5.4

**Description:** status=200

**Impact:** Missing security headers reduce defense-in-depth against clickjacking, MIME-sniffing, and content-injection attacks; impact depends on which header is missing and what else the application does to compensate.

**Remediation:** Set Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, Strict-Transport-Security, and Referrer-Policy appropriately for the application; avoid disclosing server/framework versions in Server/X-Powered-By headers.

**Evidence:**
```
status=200
```

### Missing security header: X-Frame-Options

- **Vulnerability class:** security_headers
- **Severity:** low
- **Confidence:** high
- **Verification status:** verified
- **Endpoint:** `https://himalayacollege.edu.np/`
- **CWE:** CWE-693 — Protection Mechanism Failure
- **Approximate CVSS (severity-based estimate):** 3.1

**Description:** status=200

**Impact:** Missing security headers reduce defense-in-depth against clickjacking, MIME-sniffing, and content-injection attacks; impact depends on which header is missing and what else the application does to compensate.

**Remediation:** Set Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, Strict-Transport-Security, and Referrer-Policy appropriately for the application; avoid disclosing server/framework versions in Server/X-Powered-By headers.

**Evidence:**
```
status=200
```

### Missing security header: X-Content-Type-Options

- **Vulnerability class:** security_headers
- **Severity:** low
- **Confidence:** high
- **Verification status:** verified
- **Endpoint:** `https://himalayacollege.edu.np/`
- **CWE:** CWE-693 — Protection Mechanism Failure
- **Approximate CVSS (severity-based estimate):** 3.1

**Description:** status=200

**Impact:** Missing security headers reduce defense-in-depth against clickjacking, MIME-sniffing, and content-injection attacks; impact depends on which header is missing and what else the application does to compensate.

**Remediation:** Set Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, Strict-Transport-Security, and Referrer-Policy appropriately for the application; avoid disclosing server/framework versions in Server/X-Powered-By headers.

**Evidence:**
```
status=200
```

### Missing security header: Referrer-Policy

- **Vulnerability class:** security_headers
- **Severity:** info
- **Confidence:** high
- **Verification status:** verified
- **Endpoint:** `https://himalayacollege.edu.np/`
- **CWE:** CWE-693 — Protection Mechanism Failure

**Description:** status=200

**Impact:** Missing security headers reduce defense-in-depth against clickjacking, MIME-sniffing, and content-injection attacks; impact depends on which header is missing and what else the application does to compensate.

**Remediation:** Set Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, Strict-Transport-Security, and Referrer-Policy appropriately for the application; avoid disclosing server/framework versions in Server/X-Powered-By headers.

**Evidence:**
```
status=200
```

### 'server' header discloses: Vercel

- **Vulnerability class:** security_headers
- **Severity:** info
- **Confidence:** high
- **Verification status:** verified
- **Endpoint:** `https://himalayacollege.edu.np/`
- **CWE:** CWE-693 — Protection Mechanism Failure

**Description:** server: Vercel

**Impact:** Missing security headers reduce defense-in-depth against clickjacking, MIME-sniffing, and content-injection attacks; impact depends on which header is missing and what else the application does to compensate.

**Remediation:** Set Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, Strict-Transport-Security, and Referrer-Policy appropriately for the application; avoid disclosing server/framework versions in Server/X-Powered-By headers.

**Evidence:**
```
server: Vercel
```

### CORS: Access-Control-Allow-Origin is '*' (any origin allowed)

- **Vulnerability class:** cors
- **Severity:** low
- **Confidence:** high
- **Verification status:** verified
- **Endpoint:** `https://himalayacollege.edu.np/`
- **CWE:** CWE-942 — Permissive Cross-domain Policy with Untrusted Domains
- **Approximate CVSS (severity-based estimate):** 3.1

**Description:** Access-Control-Allow-Origin: *

**Impact:** Combined with credentialed requests, allows an attacker-controlled page to make authenticated cross-origin requests on a victim's behalf.

**Remediation:** Reflect only an explicit allow-list of trusted origins in Access-Control-Allow-Origin; never combine a wildcard or reflected-origin policy with Access-Control-Allow-Credentials: true.

**Evidence:**
```
Access-Control-Allow-Origin: *
```
