"""Technology-version advisories (Phase 9c).

Given technologies SENTINEL already fingerprinted (name + version, from
`app/intelligence/technology.py`), flag versions that are end-of-life or from a
long-unmaintained branch.

What this is NOT — stated plainly because it matters for how findings read:
  * It is not a CVE database. There is no NVD/OSV lookup and no network access;
    the rule table below is small, curated and offline.
  * It never says a host is *vulnerable*, and it never suggests or runs an exploit.
    "Unmaintained" means the vendor no longer publishes fixes, not that any
    particular flaw is present or reachable.
  * A version string is attacker-controllable and distro-patched builds (Debian,
    RHEL, Ubuntu backport fixes without bumping the version) will be flagged
    spuriously. Every advisory therefore carries `needs_manual_review`
    semantics and a medium confidence at most.

Add a rule by appending to `_RULES`; each rule is a pure predicate over a parsed
version tuple, so rules are trivial to unit test.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

VersionTuple = tuple[int, ...]


@dataclass(frozen=True)
class TechAdvisory:
    technology: str
    version: str
    severity: str  # "low" | "medium" — never higher: this is a hygiene signal
    kind: str  # "end_of_life" | "unmaintained_branch"
    title: str
    detail: str
    recommendation: str


@dataclass(frozen=True)
class _Rule:
    technology: str  # matched case-insensitively against the detection name
    applies: Callable[[VersionTuple], bool]
    severity: str
    kind: str
    summary: str  # e.g. "PHP 8.1 and earlier are end-of-life"
    recommendation: str


def parse_version(raw: str | None) -> VersionTuple | None:
    """'8.1.2' -> (8, 1, 2); '7.4.33-1+deb11u1' -> (7, 4, 33); junk -> None."""
    if not raw:
        return None
    match = re.match(r"^\s*v?(\d+(?:\.\d+){0,3})", raw)
    if not match:
        return None
    return tuple(int(p) for p in match.group(1).split("."))


def _lt(*bound: int) -> Callable[[VersionTuple], bool]:
    return lambda v: v < bound


_RULES: list[_Rule] = [
    _Rule(
        "PHP",
        _lt(8, 2),
        "medium",
        "end_of_life",
        "PHP releases before 8.2 no longer receive security fixes upstream "
        "(8.1 reached end of life on 2025-12-31)",
        "Upgrade to a PHP branch that is still in upstream security support "
        "(see https://www.php.net/supported-versions.php).",
    ),
    _Rule(
        "Apache",
        _lt(2, 4),
        "medium",
        "end_of_life",
        "Apache httpd 2.2 and earlier are end-of-life (2.2 ended 2017-12-31)",
        "Upgrade to a maintained Apache httpd 2.4.x release.",
    ),
    _Rule(
        "Nginx",
        _lt(1, 22),
        "low",
        "unmaintained_branch",
        "This nginx release is several years old; nginx.org only patches "
        "current branches",
        "Upgrade to the current nginx stable or mainline release.",
    ),
    _Rule(
        "Microsoft-IIS",
        _lt(10, 0),
        "medium",
        "end_of_life",
        "IIS before 10.0 ships with Windows Server releases that are out of "
        "Microsoft support (IIS 8.5 / Server 2012 R2 ended 2023-10-10)",
        "Move to a supported Windows Server release (IIS 10.0 or later).",
    ),
]

# Drupal's generator meta tag carries the major version in the *name* ("Drupal 7
# (https://www.drupal.org)"), not in a separate version field.
_DRUPAL_NAME_VERSION = re.compile(r"^drupal\s+(\d+)", re.IGNORECASE)


def _drupal_major(name: str, version: str | None) -> int | None:
    parsed = parse_version(version)
    if parsed:
        return parsed[0]
    match = _DRUPAL_NAME_VERSION.match(name.strip())
    return int(match.group(1)) if match else None


def evaluate_technology(name: str, version: str | None) -> list[TechAdvisory]:
    """Return advisories for one detected technology. Empty list if the version is
    unknown/unparseable (we never guess) or no rule applies."""
    advisories: list[TechAdvisory] = []

    if name.strip().lower().startswith("drupal"):
        major = _drupal_major(name, version)
        if major is not None and major < 10:
            advisories.append(
                TechAdvisory(
                    technology="Drupal",
                    version=str(major),
                    severity="medium",
                    kind="end_of_life",
                    title=f"Drupal {major} is end-of-life",
                    detail=(
                        f"Drupal {major} no longer receives security releases "
                        "(Drupal 7 ended 2025-01-05; 8 and 9 ended earlier)."
                    ),
                    recommendation="Migrate to a supported Drupal release.",
                )
            )
        return advisories

    parsed = parse_version(version)
    if parsed is None:
        return advisories

    for rule in _RULES:
        if rule.technology.lower() != name.strip().lower():
            continue
        if rule.applies(parsed):
            version_text = ".".join(str(p) for p in parsed)
            advisories.append(
                TechAdvisory(
                    technology=rule.technology,
                    version=version_text,
                    severity=rule.severity,
                    kind=rule.kind,
                    title=f"{rule.technology} {version_text} appears to be {_kind_phrase(rule.kind)}",
                    detail=(
                        f"{rule.summary}. Detected version string: {version_text}. "
                        "This is based on a version banner only; distribution "
                        "packages often backport fixes without changing it."
                    ),
                    recommendation=rule.recommendation,
                )
            )
    return advisories


def _kind_phrase(kind: str) -> str:
    return "end-of-life" if kind == "end_of_life" else "an unmaintained release"


def advisories_to_findings(host_url: str, detections: list[tuple[str, str | None, str, str]]):
    """Turn detections (name, version, confidence, source) for one host into
    NormalizedFindings. Confidence is capped at "medium": a banner is not proof.
    Low-confidence detections (e.g. a guessed cookie signature) stay "low"."""
    from app.tools.models import NormalizedFinding  # local: keep module import-light

    findings = []
    seen: set[tuple[str, str]] = set()
    for name, version, detection_confidence, source in detections:
        for adv in evaluate_technology(name, version):
            key = (adv.technology, adv.version)
            if key in seen:
                continue
            seen.add(key)
            confidence = "medium" if detection_confidence == "high" else "low"
            findings.append(
                NormalizedFinding(
                    tool_name="tech_advisory",
                    tool_version=None,
                    title=adv.title,
                    severity=adv.severity,
                    matched_endpoint=host_url,
                    raw_output=(
                        f"{adv.detail} Detection source: {source}. "
                        f"Recommendation: {adv.recommendation}"
                    ),
                    metadata={
                        "vulnerability_class": "outdated_component",
                        "confidence": confidence,
                        "advisory_kind": adv.kind,
                        "technology": adv.technology,
                        "detected_version": adv.version,
                    },
                )
            )
    return findings
