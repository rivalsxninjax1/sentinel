"""Deterministic, regex-based detection of hardcoded secrets in JavaScript source
text (Phase 9a of docs/development.md's post-roadmap work queue).

Same category of tool as `app/intelligence/javascript.py` (Phase 3): pattern
matching over static JS text, not a JS parser, not an entropy analyzer. False
negatives are expected for obfuscated, minified-beyond-recognition, or
dynamically-constructed secrets. False positives are expected too — a matched
pattern is a *lead*, not proof a live credential exists, exactly like
`idor_candidate`'s documented stance (see docs/architecture.md §21-22 and
app/scanners/base.py's docstring: nothing here is "confirmed").

Redaction is mandatory, not optional. Per docs/architecture.md §6 ("credentials
are never stored, only referenced") applied to scan *output*: a matched secret
value is never returned or persisted in full. `SecretMatch.redacted` keeps only
enough of the value to let a human identify which specific credential to
rotate (a short prefix) — never enough to reuse it. Callers (app/cli/main.py's
`discover-js` command) must only ever surface `.redacted`, never the raw
matched text.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# Each entry: (kind, compiled pattern, confidence, keep_prefix_chars)
# `keep_prefix_chars` bounds how much of the matched secret survives redaction.
# Structured, high-specificity formats (cloud provider key IDs, vendor token
# prefixes) get "medium" confidence — the shape alone is a strong signal.
# Generic "assignment to a suspicious variable name" patterns get "low" —
# they match placeholders, test fixtures, and `.env.example`-style files
# constantly, and are exactly the kind of noisy pattern docs/scanners.md
# elsewhere describes as "a lead, not a confirmed finding."
_SECRET_PATTERNS: list[tuple[str, re.Pattern[str], str, int]] = [
    (
        "aws_access_key_id",
        re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"),
        "medium",
        4,
    ),
    (
        "google_api_key",
        re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})\b"),
        "medium",
        6,
    ),
    (
        "stripe_live_key",
        re.compile(r"\b(sk_live_[0-9A-Za-z]{16,})\b"),
        "medium",
        11,
    ),
    (
        "stripe_publishable_key",
        # Publishable keys are meant to be client-side/public by Stripe's own
        # design — not a secret exposure on their own, but still worth noting
        # since their presence sometimes correlates with a live key nearby.
        re.compile(r"\b(pk_live_[0-9A-Za-z]{16,})\b"),
        "low",
        11,
    ),
    (
        "github_token",
        re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{36,})\b"),
        "medium",
        7,
    ),
    (
        "slack_token",
        re.compile(r"\b(xox[baprs]-[0-9A-Za-z-]{10,})\b"),
        "medium",
        8,
    ),
    (
        "private_key_header",
        re.compile(
            r"(-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----)"
        ),
        "high",
        40,
    ),
    (
        "jwt_like_token",
        # Structural detection only — same three-segment shape jwt_weakness.py
        # looks for, but here the concern is "a token is hardcoded in shipped
        # JS at all" (information exposure), not the token's own claims.
        re.compile(r"\b(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"),
        "low",
        10,
    ),
    (
        "generic_api_key_assignment",
        re.compile(
            r"""(?i)\b(?:api[_-]?key|apikey|secret[_-]?key|access[_-]?token|
            client[_-]?secret)\b\s*[:=]\s*["']([A-Za-z0-9_\-./+=]{16,})["']""",
            re.VERBOSE,
        ),
        "low",
        4,
    ),
    (
        "hardcoded_password_assignment",
        re.compile(r"""(?i)\bpassword\b\s*[:=]\s*["']([^"'\s]{6,})["']"""),
        "low",
        2,
    ),
    (
        "bearer_token_literal",
        re.compile(r"""(?i)Bearer\s+([A-Za-z0-9_\-.]{20,})"""),
        "low",
        6,
    ),
]

# Values that trip the generic patterns constantly but are never real secrets —
# skip these rather than produce noise the operator has to triage every time.
_PLACEHOLDER_VALUES = {
    "your_api_key_here",
    "changeme",
    "placeholder",
    "xxxxxxxxxxxxxxxx",
    "insert_key_here",
    "your-api-key",
    "example",
    "test",
    "password",
    "secret",
}


@dataclass
class SecretMatch:
    kind: str
    confidence: str  # "low" | "medium" | "high"
    redacted: str  # e.g. "AKIA****" — NEVER the full matched value
    pattern_description: str


def _redact(kind: str, value: str, keep_prefix_chars: int) -> str:
    prefix = value[:keep_prefix_chars]
    return f"{prefix}{'*' * max(4, min(len(value) - keep_prefix_chars, 20))}"


def scan_js_for_secrets(text: str) -> list[SecretMatch]:
    """Scan a JavaScript source string for hardcoded-secret-shaped patterns.

    Returns redacted matches only — see module docstring. Deduplicates by
    (kind, redacted) so a secret referenced many times in one file (common in
    bundled/minified JS) produces one finding, not one per occurrence.
    """
    matches: list[SecretMatch] = []
    seen: set[tuple[str, str]] = set()

    for kind, pattern, confidence, keep_prefix_chars in _SECRET_PATTERNS:
        for match in pattern.finditer(text):
            value = match.group(1)
            if not value:
                continue
            if value.strip().lower() in _PLACEHOLDER_VALUES:
                continue
            redacted = _redact(kind, value, keep_prefix_chars)
            dedupe_key = (kind, redacted)
            if dedupe_key in seen:
                continue
            seen.add(dedupe_key)
            matches.append(
                SecretMatch(
                    kind=kind,
                    confidence=confidence,
                    redacted=redacted,
                    pattern_description=f"{kind} pattern matched",
                )
            )

    return matches
