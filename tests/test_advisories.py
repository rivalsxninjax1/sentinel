import pytest

from app.intelligence.advisories import (
    advisories_to_findings,
    evaluate_technology,
    parse_version,
)
from app.reporting.knowledge_base import get_knowledge


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("8.1.2", (8, 1, 2)),
        ("7.4.33-1+deb11u1", (7, 4, 33)),
        ("v1.18.0", (1, 18, 0)),
        ("2.4", (2, 4)),
        ("", None),
        (None, None),
        ("banana", None),
    ],
)
def test_parse_version(raw, expected):
    assert parse_version(raw) == expected


def test_old_php_is_flagged_end_of_life():
    advisories = evaluate_technology("PHP", "7.4.33")
    assert len(advisories) == 1
    assert advisories[0].kind == "end_of_life"
    assert advisories[0].severity == "medium"


def test_supported_php_not_flagged():
    assert evaluate_technology("PHP", "8.3.1") == []


def test_php_8_1_boundary():
    assert evaluate_technology("PHP", "8.1.99")
    assert evaluate_technology("PHP", "8.2.0") == []


def test_apache_2_2_flagged_2_4_not():
    assert evaluate_technology("Apache", "2.2.34")
    assert evaluate_technology("Apache", "2.4.58") == []


def test_nginx_old_is_low_severity_only():
    advisories = evaluate_technology("Nginx", "1.14.0")
    assert [a.severity for a in advisories] == ["low"]
    assert evaluate_technology("Nginx", "1.26.2") == []


def test_iis_before_10_flagged():
    assert evaluate_technology("Microsoft-IIS", "7.5")
    assert evaluate_technology("Microsoft-IIS", "10.0") == []


def test_drupal_major_from_generator_name():
    advisories = evaluate_technology("Drupal 7 (https://www.drupal.org)", None)
    assert advisories and advisories[0].technology == "Drupal"
    assert evaluate_technology("Drupal 10 (https://www.drupal.org)", None) == []


def test_unknown_or_missing_version_never_guessed():
    assert evaluate_technology("PHP", None) == []
    assert evaluate_technology("PHP", "weird") == []
    assert evaluate_technology("SomethingElse", "1.0") == []


def test_findings_cap_confidence_and_never_claim_vulnerable():
    findings = advisories_to_findings(
        "https://app.example.com/",
        [("PHP", "7.4.33", "high", "header:x-powered-by")],
    )
    assert len(findings) == 1
    f = findings[0]
    assert f.tool_name == "tech_advisory"
    assert f.metadata["vulnerability_class"] == "outdated_component"
    assert f.metadata["confidence"] == "medium"  # high detection -> medium finding, never above
    assert f.severity in {"low", "medium"}
    assert "vulnerable" not in f.title.lower()
    assert "backport" in f.raw_output


def test_low_confidence_detection_stays_low():
    findings = advisories_to_findings("https://x/", [("PHP", "5.6.0", "low", "cookie:PHPSESSID")])
    assert findings[0].metadata["confidence"] == "low"


def test_duplicate_detections_deduplicated():
    findings = advisories_to_findings(
        "https://x/",
        [("PHP", "7.4.1", "high", "header:server"), ("PHP", "7.4.1", "high", "header:x-powered-by")],
    )
    assert len(findings) == 1


def test_knowledge_base_has_outdated_component():
    entry = get_knowledge("outdated_component")
    assert entry is not None and entry.cwe_id == "CWE-1104"
