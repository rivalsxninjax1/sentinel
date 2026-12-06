# SENTINEL Security Report — quick-scan-nihareekacollege.edu.np

- **Scan ID:** 81adb91b-4738-4afc-af14-c550a6a8bd2d
- **Scan mode:** active
- **Generated:** 2026-10-04T14:33:52.255344+00:00

## Summary

| Disposition | Count |
|---|---|
| Likely | 5 |

| Severity | Count |
|---|---|
| medium | 1 |
| low | 2 |
| info | 2 |

## Likely (5)

### Missing security header: Content-Security-Policy

- **Vulnerability class:** security_headers
- **Severity:** medium
- **Confidence:** high
- **Verification status:** verified
- **Endpoint:** `https://nihareekacollege.edu.np/`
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
- **Endpoint:** `https://nihareekacollege.edu.np/`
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
- **Endpoint:** `https://nihareekacollege.edu.np/`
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
- **Endpoint:** `https://nihareekacollege.edu.np/`
- **CWE:** CWE-693 — Protection Mechanism Failure

**Description:** status=200

**Impact:** Missing security headers reduce defense-in-depth against clickjacking, MIME-sniffing, and content-injection attacks; impact depends on which header is missing and what else the application does to compensate.

**Remediation:** Set Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, Strict-Transport-Security, and Referrer-Policy appropriately for the application; avoid disclosing server/framework versions in Server/X-Powered-By headers.

**Evidence:**
```
status=200
```

### 'server' header discloses: Netlify

- **Vulnerability class:** security_headers
- **Severity:** info
- **Confidence:** high
- **Verification status:** verified
- **Endpoint:** `https://nihareekacollege.edu.np/`
- **CWE:** CWE-693 — Protection Mechanism Failure

**Description:** server: Netlify

**Impact:** Missing security headers reduce defense-in-depth against clickjacking, MIME-sniffing, and content-injection attacks; impact depends on which header is missing and what else the application does to compensate.

**Remediation:** Set Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, Strict-Transport-Security, and Referrer-Policy appropriately for the application; avoid disclosing server/framework versions in Server/X-Powered-By headers.

**Evidence:**
```
server: Netlify
```
