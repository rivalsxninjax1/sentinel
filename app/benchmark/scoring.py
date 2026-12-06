"""Score a finished scan against a GroundTruth.

Definitions (kept deliberately strict and explicit — these numbers end up in a README):
  * true positive  — an expected vulnerability matched by >=1 finding of the same
                     class on the same path.
  * false negative — an expected vulnerability no finding matched.
  * false positive — a finding on a declared-clean place (`negatives`).
  * unlisted       — a finding matching neither list. NOT counted as a false
                     positive (the truth file can't enumerate every real issue on a
                     big target) but reported, and `strict_precision` counts them
                     against SENTINEL as the pessimistic bound.
Findings the verification engine already marked `false_positive` are ignored, as in
generated reports.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from urllib.parse import urlparse

from app.benchmark.truth import GroundTruth, TruthEntry


@dataclass(frozen=True)
class FindingView:
    vulnerability_class: str
    matched_endpoint: str
    severity: str = "info"
    title: str = ""
    verification_status: str = "unverified"

    @property
    def path(self) -> str:
        return urlparse(self.matched_endpoint).path or "/"


@dataclass
class ClassScore:
    expected: int = 0
    detected: int = 0


@dataclass
class BenchmarkResult:
    target: str
    description: str
    expected_total: int
    true_positives: list[str]
    false_negatives: list[dict]
    false_positives: list[dict]
    unlisted: list[dict]
    matched_findings: int
    by_class: dict[str, ClassScore] = field(default_factory=dict)

    @property
    def recall(self) -> float:
        return len(self.true_positives) / self.expected_total if self.expected_total else 0.0

    @property
    def precision(self) -> float | None:
        denom = self.matched_findings + len(self.false_positives)
        return self.matched_findings / denom if denom else None

    @property
    def strict_precision(self) -> float | None:
        denom = self.matched_findings + len(self.false_positives) + len(self.unlisted)
        return self.matched_findings / denom if denom else None

    def to_dict(self) -> dict:
        data = asdict(self)
        data["recall"] = self.recall
        data["precision"] = self.precision
        data["strict_precision"] = self.strict_precision
        return data


def _finding_dict(f: FindingView) -> dict:
    return {
        "vulnerability_class": f.vulnerability_class,
        "path": f.path,
        "severity": f.severity,
        "title": f.title,
    }


def score(truth: GroundTruth, findings: list[FindingView]) -> BenchmarkResult:
    live = [f for f in findings if f.verification_status != "false_positive"]

    by_class: dict[str, ClassScore] = {}
    true_positives: list[str] = []
    false_negatives: list[dict] = []
    matched_ids: set[int] = set()

    for entry in truth.expected:
        cls = by_class.setdefault(entry.vulnerability_class, ClassScore())
        cls.expected += 1
        hits = [i for i, f in enumerate(live) if entry.matches(f.vulnerability_class, f.path)]
        if hits:
            cls.detected += 1
            true_positives.append(entry.id)
            matched_ids.update(hits)
        else:
            false_negatives.append(_entry_dict(entry))

    false_positives: list[dict] = []
    unlisted: list[dict] = []
    for i, f in enumerate(live):
        if i in matched_ids:
            continue
        if any(n.matches(f.vulnerability_class, f.path) for n in truth.negatives):
            false_positives.append(_finding_dict(f))
        else:
            unlisted.append(_finding_dict(f))

    return BenchmarkResult(
        target=truth.target,
        description=truth.description,
        expected_total=len(truth.expected),
        true_positives=true_positives,
        false_negatives=false_negatives,
        false_positives=false_positives,
        unlisted=unlisted,
        matched_findings=len(matched_ids),
        by_class=by_class,
    )


def _entry_dict(e: TruthEntry) -> dict:
    return {
        "id": e.id,
        "vulnerability_class": e.vulnerability_class,
        "path": e.path,
        "note": e.note,
    }
