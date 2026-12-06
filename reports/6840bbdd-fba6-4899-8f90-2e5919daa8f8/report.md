# SENTINEL Security Report — quick-scan-biratkshitiz.edu.np

- **Scan ID:** 6840bbdd-fba6-4899-8f90-2e5919daa8f8
- **Scan mode:** active
- **Generated:** 2026-10-20T03:34:56.819812+00:00

## Summary

| Disposition | Count |
|---|---|
| Likely | 6 |
| Potential | 2 |
| Requires Manual Verification | 7 |

| Severity | Count |
|---|---|
| high | 2 |
| medium | 6 |
| low | 2 |
| info | 5 |

*27 finding(s) were excluded as false positives after baseline verification — see appendix below.*

## Scanner Coverage

Which of the registered scanners actually ran against this scan — a scanner that ran and found nothing is otherwise indistinguishable from one that never ran, if you only look at the findings above. See docs/scanners.md for what each status means.

| Scanner | Status |
|---|---|
| `cors` | ran |
| `csrf` | ran |
| `file_upload` | ran |
| `graphql_introspection` | ran |
| `http_method_enum` | ran |
| `identity_authorization` | ran |
| `idor_candidate` | ran |
| `information_exposure` | ran |
| `jwt_weakness` | ran |
| `mass_assignment_candidate` | ran |
| `open_redirect` | ran |
| `path_traversal` | ran |
| `race_condition` | ran |
| `reflected_xss` | ran |
| `role_swap_authorization` | ran |
| `security_headers` | ran |
| `sqli_error_based` | ran |
| `ssrf` | ran |
| `ssti` | ran |
| `websocket_auth` | ran |
| `xxe` | ran |

## Likely (6)

### Missing security header: Content-Security-Policy

- **Vulnerability class:** security_headers
- **Severity:** medium
- **Confidence:** high
- **Verification status:** verified
- **Endpoint:** `https://biratkshitiz.edu.np/`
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
- **Endpoint:** `https://biratkshitiz.edu.np/`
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
- **Endpoint:** `https://biratkshitiz.edu.np/`
- **CWE:** CWE-693 — Protection Mechanism Failure
- **Approximate CVSS (severity-based estimate):** 3.1

**Description:** status=200

**Impact:** Missing security headers reduce defense-in-depth against clickjacking, MIME-sniffing, and content-injection attacks; impact depends on which header is missing and what else the application does to compensate.

**Remediation:** Set Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, Strict-Transport-Security, and Referrer-Policy appropriately for the application; avoid disclosing server/framework versions in Server/X-Powered-By headers.

**Evidence:**
```
status=200
```

### Missing security header: Strict-Transport-Security

- **Vulnerability class:** security_headers
- **Severity:** medium
- **Confidence:** high
- **Verification status:** verified
- **Endpoint:** `https://biratkshitiz.edu.np/`
- **CWE:** CWE-693 — Protection Mechanism Failure
- **Approximate CVSS (severity-based estimate):** 5.4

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
- **Endpoint:** `https://biratkshitiz.edu.np/`
- **CWE:** CWE-693 — Protection Mechanism Failure

**Description:** status=200

**Impact:** Missing security headers reduce defense-in-depth against clickjacking, MIME-sniffing, and content-injection attacks; impact depends on which header is missing and what else the application does to compensate.

**Remediation:** Set Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, Strict-Transport-Security, and Referrer-Policy appropriately for the application; avoid disclosing server/framework versions in Server/X-Powered-By headers.

**Evidence:**
```
status=200
```

### 'server' header discloses: LiteSpeed

- **Vulnerability class:** security_headers
- **Severity:** info
- **Confidence:** high
- **Verification status:** verified
- **Endpoint:** `https://biratkshitiz.edu.np/`
- **CWE:** CWE-693 — Protection Mechanism Failure

**Description:** server: LiteSpeed

**Impact:** Missing security headers reduce defense-in-depth against clickjacking, MIME-sniffing, and content-injection attacks; impact depends on which header is missing and what else the application does to compensate.

**Remediation:** Set Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, Strict-Transport-Security, and Referrer-Policy appropriately for the application; avoid disclosing server/framework versions in Server/X-Powered-By headers.

**Evidence:**
```
server: LiteSpeed
```

## Potential (2)

### Possible SSRF via parameter 'page_url' (internal/metadata response reflected)

- **Vulnerability class:** ssrf
- **Severity:** high
- **Confidence:** medium
- **Verification status:** verified
- **Endpoint:** `https://biratkshitiz.edu.np/contact/?page_url=http%3A%2F%2Fmetadata.google.internal%2FcomputeMetadata%2Fv1%2F`
- **CWE:** CWE-918 — Server-Side Request Forgery (SSRF)
- **Approximate CVSS (severity-based estimate):** 7.5

**Description:** matched signature: 'computeMetadata' for probe 'http://metadata.google.internal/computeMetadata/v1/'

**Impact:** Can allow reaching internal-only services (cloud metadata endpoints, internal APIs, admin panels) that aren't otherwise network-reachable from outside.

**Remediation:** Validate and restrict outbound requests to an allow-list of expected destinations; block requests to link-local/internal address ranges by default.

**Evidence:**
```
matched signature: 'computeMetadata' for probe 'http://metadata.google.internal/computeMetadata/v1/'
```

### Possible SSRF via parameter 'url_referer' (internal/metadata response reflected)

- **Vulnerability class:** ssrf
- **Severity:** high
- **Confidence:** medium
- **Verification status:** verified
- **Endpoint:** `https://biratkshitiz.edu.np/contact/?url_referer=http%3A%2F%2Fmetadata.google.internal%2FcomputeMetadata%2Fv1%2F`
- **CWE:** CWE-918 — Server-Side Request Forgery (SSRF)
- **Approximate CVSS (severity-based estimate):** 7.5

**Description:** matched signature: 'computeMetadata' for probe 'http://metadata.google.internal/computeMetadata/v1/'

**Impact:** Can allow reaching internal-only services (cloud metadata endpoints, internal APIs, admin panels) that aren't otherwise network-reachable from outside.

**Remediation:** Validate and restrict outbound requests to an allow-list of expected destinations; block requests to link-local/internal address ranges by default.

**Evidence:**
```
matched signature: 'computeMetadata' for probe 'http://metadata.google.internal/computeMetadata/v1/'
```

## Requires Manual Verification (7)

### Object-identifier-shaped parameter 'wpforms[id]' — IDOR/BOLA candidate (requires multi-identity testing, not yet automated)

- **Vulnerability class:** idor_bola
- **Severity:** info
- **Confidence:** info
- **Verification status:** needs_manual_review
- **Endpoint:** `https://biratkshitiz.edu.np/contact/`
- **CWE:** CWE-639 — Authorization Bypass Through User-Controlled Key

**Description:** parameter name 'wpforms[id]' matches object-identifier naming pattern

**Impact:** Allows accessing or modifying another user's data by changing an object identifier, without any authorization check tying the object to the requesting identity.

**Remediation:** Enforce object-level authorization on every request: verify the authenticated identity actually owns/has rights to the specific object being accessed, not just that they're authenticated at all.

**Evidence:**
```
parameter name 'wpforms[id]' matches object-identifier naming pattern
```

### Object-identifier-shaped parameter 'page_id' — IDOR/BOLA candidate (requires multi-identity testing, not yet automated)

- **Vulnerability class:** idor_bola
- **Severity:** info
- **Confidence:** info
- **Verification status:** needs_manual_review
- **Endpoint:** `https://biratkshitiz.edu.np/contact/`
- **CWE:** CWE-639 — Authorization Bypass Through User-Controlled Key

**Description:** parameter name 'page_id' matches object-identifier naming pattern

**Impact:** Allows accessing or modifying another user's data by changing an object identifier, without any authorization check tying the object to the requesting identity.

**Remediation:** Enforce object-level authorization on every request: verify the authenticated identity actually owns/has rights to the specific object being accessed, not just that they're authenticated at all.

**Evidence:**
```
parameter name 'page_id' matches object-identifier naming pattern
```

### Object-identifier-shaped parameter 'wpforms[post_id]' — IDOR/BOLA candidate (requires multi-identity testing, not yet automated)

- **Vulnerability class:** idor_bola
- **Severity:** info
- **Confidence:** info
- **Verification status:** needs_manual_review
- **Endpoint:** `https://biratkshitiz.edu.np/contact/`
- **CWE:** CWE-639 — Authorization Bypass Through User-Controlled Key

**Description:** parameter name 'wpforms[post_id]' matches object-identifier naming pattern

**Impact:** Allows accessing or modifying another user's data by changing an object identifier, without any authorization check tying the object to the requesting identity.

**Remediation:** Enforce object-level authorization on every request: verify the authenticated identity actually owns/has rights to the specific object being accessed, not just that they're authenticated at all.

**Evidence:**
```
parameter name 'wpforms[post_id]' matches object-identifier naming pattern
```

### POST form has no anti-CSRF token field

- **Vulnerability class:** csrf
- **Severity:** medium
- **Confidence:** low
- **Verification status:** needs_manual_review
- **Endpoint:** `https://biratkshitiz.edu.np/contact/`
- **CWE:** CWE-352 — Cross-Site Request Forgery (CSRF)
- **Approximate CVSS (severity-based estimate):** 5.4

**Description:** form fields: ['wpforms[fields][1]', 'wpforms[fields][2]', 'wpforms[fields][4]', 'wpforms[fields][3]', 'wpforms[id]', 'page_title', 'page_url', 'url_referer', 'page_id', 'wpforms[post_id]']

**Impact:** Allows tricking an authenticated victim's browser into submitting a state-changing request without their knowledge or consent.

**Remediation:** Use anti-CSRF tokens tied to the user's session for every state-changing form, and set cookies with SameSite=Lax or Strict.

**Evidence:**
```
form fields: ['wpforms[fields][1]', 'wpforms[fields][2]', 'wpforms[fields][4]', 'wpforms[fields][3]', 'wpforms[id]', 'page_title', 'page_url', 'url_referer', 'page_id', 'wpforms[post_id]']
```

### POST form has no anti-CSRF token field

- **Vulnerability class:** csrf
- **Severity:** medium
- **Confidence:** low
- **Verification status:** needs_manual_review
- **Endpoint:** `https://biratkshitiz.edu.np/contact/`
- **CWE:** CWE-352 — Cross-Site Request Forgery (CSRF)
- **Approximate CVSS (severity-based estimate):** 5.4

**Description:** form fields: ['wpforms[fields][1]', 'wpforms[fields][4]', 'wpforms[fields][2]', 'wpforms[fields][3]', 'wpforms[id]', 'page_title', 'page_url', 'url_referer', 'page_id', 'wpforms[post_id]']

**Impact:** Allows tricking an authenticated victim's browser into submitting a state-changing request without their knowledge or consent.

**Remediation:** Use anti-CSRF tokens tied to the user's session for every state-changing form, and set cookies with SameSite=Lax or Strict.

**Evidence:**
```
form fields: ['wpforms[fields][1]', 'wpforms[fields][4]', 'wpforms[fields][2]', 'wpforms[fields][3]', 'wpforms[id]', 'page_title', 'page_url', 'url_referer', 'page_id', 'wpforms[post_id]']
```

### POST form has no anti-CSRF token field

- **Vulnerability class:** csrf
- **Severity:** medium
- **Confidence:** low
- **Verification status:** needs_manual_review
- **Endpoint:** `https://biratkshitiz.edu.np/registrationform/`
- **CWE:** CWE-352 — Cross-Site Request Forgery (CSRF)
- **Approximate CVSS (severity-based estimate):** 5.4

**Description:** form fields: ['_wpcf7', '_wpcf7_version', '_wpcf7_locale', '_wpcf7_unit_tag', '_wpcf7_container_post', '_wpcf7_posted_data_hash', 'fullname', 'dob', 'fathername', 'mothername', 'permanent_address', 'temporary_address', 'phone', 'your-email', 'nationality', 'faculty', 'school']

**Impact:** Allows tricking an authenticated victim's browser into submitting a state-changing request without their knowledge or consent.

**Remediation:** Use anti-CSRF tokens tied to the user's session for every state-changing form, and set cookies with SameSite=Lax or Strict.

**Evidence:**
```
form fields: ['_wpcf7', '_wpcf7_version', '_wpcf7_locale', '_wpcf7_unit_tag', '_wpcf7_container_post', '_wpcf7_posted_data_hash', 'fullname', 'dob', 'fathername', 'mothername', 'permanent_address', 'temporary_address', 'phone', 'your-email', 'nationality', 'faculty', 'school']
```

### POST form has no anti-CSRF token field

- **Vulnerability class:** csrf
- **Severity:** medium
- **Confidence:** low
- **Verification status:** needs_manual_review
- **Endpoint:** `https://biratkshitiz.edu.np/registrationform/`
- **CWE:** CWE-352 — Cross-Site Request Forgery (CSRF)
- **Approximate CVSS (severity-based estimate):** 5.4

**Description:** form fields: ['_wpcf7', '_wpcf7_version', '_wpcf7_locale', '_wpcf7_unit_tag', '_wpcf7_container_post', '_wpcf7_posted_data_hash', 'fullname', 'dob', 'fathername', 'mothername', 'permanent_address', 'temporary_address', 'phone', 'your-email', 'nationality', 'faculty', 'school']

**Impact:** Allows tricking an authenticated victim's browser into submitting a state-changing request without their knowledge or consent.

**Remediation:** Use anti-CSRF tokens tied to the user's session for every state-changing form, and set cookies with SameSite=Lax or Strict.

**Evidence:**
```
form fields: ['_wpcf7', '_wpcf7_version', '_wpcf7_locale', '_wpcf7_unit_tag', '_wpcf7_container_post', '_wpcf7_posted_data_hash', 'fullname', 'dob', 'fathername', 'mothername', 'permanent_address', 'temporary_address', 'phone', 'your-email', 'nationality', 'faculty', 'school']
```

## Appendix: Excluded False Positives

The following candidates were flagged by a scanner but ruled out by baseline/differential comparison (the same signature appeared even without any payload) — listed here for audit-trail transparency only, not as vulnerabilities.

- **Possible SSTI via parameter 's' (expression evaluated, likely ERB/JSP scriptlet)** — `https://biratkshitiz.edu.np/?s=%3C%25%3D+7%2A7+%25%3E`
- **Possible SSTI via parameter 'wpforms[fields][1]' (expression evaluated, likely Jinja2/Twig/Nunjucks)** — `https://biratkshitiz.edu.np/contact/?wpforms%5Bfields%5D%5B1%5D=%7B%7B7%2A7%7D%7D`
- **Possible SSTI via parameter 'wpforms[fields][2]' (expression evaluated, likely Jinja2/Twig/Nunjucks)** — `https://biratkshitiz.edu.np/contact/?wpforms%5Bfields%5D%5B2%5D=%7B%7B7%2A7%7D%7D`
- **Possible SSTI via parameter 'wpforms[fields][4]' (expression evaluated, likely Jinja2/Twig/Nunjucks)** — `https://biratkshitiz.edu.np/contact/?wpforms%5Bfields%5D%5B4%5D=%7B%7B7%2A7%7D%7D`
- **Possible SSTI via parameter 'wpforms[fields][3]' (expression evaluated, likely Jinja2/Twig/Nunjucks)** — `https://biratkshitiz.edu.np/contact/?wpforms%5Bfields%5D%5B3%5D=%7B%7B7%2A7%7D%7D`
- **Possible SSTI via parameter 'wpforms[id]' (expression evaluated, likely Jinja2/Twig/Nunjucks)** — `https://biratkshitiz.edu.np/contact/?wpforms%5Bid%5D=%7B%7B7%2A7%7D%7D`
- **Possible SSTI via parameter 'page_title' (expression evaluated, likely Jinja2/Twig/Nunjucks)** — `https://biratkshitiz.edu.np/contact/?page_title=%7B%7B7%2A7%7D%7D`
- **Possible SSTI via parameter 'page_url' (expression evaluated, likely Jinja2/Twig/Nunjucks)** — `https://biratkshitiz.edu.np/contact/?page_url=%7B%7B7%2A7%7D%7D`
- **Possible SSTI via parameter 'url_referer' (expression evaluated, likely Jinja2/Twig/Nunjucks)** — `https://biratkshitiz.edu.np/contact/?url_referer=%7B%7B7%2A7%7D%7D`
- **Possible SSTI via parameter 'wpforms[post_id]' (expression evaluated, likely Jinja2/Twig/Nunjucks)** — `https://biratkshitiz.edu.np/contact/?wpforms%5Bpost_id%5D=%7B%7B7%2A7%7D%7D`
- **Possible SSTI via parameter '_wpcf7' (expression evaluated, likely Jinja2/Twig/Nunjucks)** — `https://biratkshitiz.edu.np/registrationform/?_wpcf7=%7B%7B7%2A7%7D%7D`
- **Possible SSTI via parameter '_wpcf7_version' (expression evaluated, likely Jinja2/Twig/Nunjucks)** — `https://biratkshitiz.edu.np/registrationform/?_wpcf7_version=%7B%7B7%2A7%7D%7D`
- **Possible SSTI via parameter '_wpcf7_locale' (expression evaluated, likely Jinja2/Twig/Nunjucks)** — `https://biratkshitiz.edu.np/registrationform/?_wpcf7_locale=%7B%7B7%2A7%7D%7D`
- **Possible SSTI via parameter '_wpcf7_unit_tag' (expression evaluated, likely Jinja2/Twig/Nunjucks)** — `https://biratkshitiz.edu.np/registrationform/?_wpcf7_unit_tag=%7B%7B7%2A7%7D%7D`
- **Possible SSTI via parameter '_wpcf7_container_post' (expression evaluated, likely Jinja2/Twig/Nunjucks)** — `https://biratkshitiz.edu.np/registrationform/?_wpcf7_container_post=%7B%7B7%2A7%7D%7D`
- **Possible SSTI via parameter '_wpcf7_posted_data_hash' (expression evaluated, likely Jinja2/Twig/Nunjucks)** — `https://biratkshitiz.edu.np/registrationform/?_wpcf7_posted_data_hash=%7B%7B7%2A7%7D%7D`
- **Possible SSTI via parameter 'fullname' (expression evaluated, likely Jinja2/Twig/Nunjucks)** — `https://biratkshitiz.edu.np/registrationform/?fullname=%7B%7B7%2A7%7D%7D`
- **Possible SSTI via parameter 'dob' (expression evaluated, likely Jinja2/Twig/Nunjucks)** — `https://biratkshitiz.edu.np/registrationform/?dob=%7B%7B7%2A7%7D%7D`
- **Possible SSTI via parameter 'fathername' (expression evaluated, likely Jinja2/Twig/Nunjucks)** — `https://biratkshitiz.edu.np/registrationform/?fathername=%7B%7B7%2A7%7D%7D`
- **Possible SSTI via parameter 'mothername' (expression evaluated, likely Jinja2/Twig/Nunjucks)** — `https://biratkshitiz.edu.np/registrationform/?mothername=%7B%7B7%2A7%7D%7D`
- **Possible SSTI via parameter 'permanent_address' (expression evaluated, likely Jinja2/Twig/Nunjucks)** — `https://biratkshitiz.edu.np/registrationform/?permanent_address=%7B%7B7%2A7%7D%7D`
- **Possible SSTI via parameter 'temporary_address' (expression evaluated, likely Jinja2/Twig/Nunjucks)** — `https://biratkshitiz.edu.np/registrationform/?temporary_address=%7B%7B7%2A7%7D%7D`
- **Possible SSTI via parameter 'phone' (expression evaluated, likely Jinja2/Twig/Nunjucks)** — `https://biratkshitiz.edu.np/registrationform/?phone=%7B%7B7%2A7%7D%7D`
- **Possible SSTI via parameter 'your-email' (expression evaluated, likely Jinja2/Twig/Nunjucks)** — `https://biratkshitiz.edu.np/registrationform/?your-email=%7B%7B7%2A7%7D%7D`
- **Possible SSTI via parameter 'nationality' (expression evaluated, likely Jinja2/Twig/Nunjucks)** — `https://biratkshitiz.edu.np/registrationform/?nationality=%7B%7B7%2A7%7D%7D`
- **Possible SSTI via parameter 'faculty' (expression evaluated, likely Jinja2/Twig/Nunjucks)** — `https://biratkshitiz.edu.np/registrationform/?faculty=%7B%7B7%2A7%7D%7D`
- **Possible SSTI via parameter 'school' (expression evaluated, likely Jinja2/Twig/Nunjucks)** — `https://biratkshitiz.edu.np/registrationform/?school=%7B%7B7%2A7%7D%7D`
