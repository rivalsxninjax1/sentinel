"""Ground-truth files for benchmark targets.

A truth file lists, for one target, the vulnerabilities that are *known to exist*
(`expected`) and the places that are *known to be clean* (`negatives`). It is written
from knowledge of the target — never from SENTINEL's output, or the score would be
circular.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml


class TruthError(Exception):
    pass


@dataclass(frozen=True)
class TruthEntry:
    id: str
    vulnerability_class: str
    path: str  # exact URL path, or a prefix when it ends with "*"
    parameter: str | None = None
    note: str = ""

    def matches(self, vulnerability_class: str, path: str) -> bool:
        if vulnerability_class != self.vulnerability_class:
            return False
        if self.path.endswith("*"):
            return path.startswith(self.path[:-1])
        return path == self.path


@dataclass(frozen=True)
class GroundTruth:
    target: str
    description: str
    expected: list[TruthEntry] = field(default_factory=list)
    negatives: list[TruthEntry] = field(default_factory=list)


def _entry(raw: object, kind: str) -> TruthEntry:
    if not isinstance(raw, dict):
        raise TruthError(f"each {kind} entry must be a mapping, got {type(raw).__name__}")
    for key in ("id", "vulnerability_class", "path"):
        if not raw.get(key):
            raise TruthError(f"{kind} entry missing required key {key!r}: {raw}")
    return TruthEntry(
        id=str(raw["id"]),
        vulnerability_class=str(raw["vulnerability_class"]),
        path=str(raw["path"]),
        parameter=raw.get("parameter"),
        note=str(raw.get("note", "")),
    )


def load_truth(path: str | Path) -> GroundTruth:
    try:
        data = yaml.safe_load(Path(path).read_text())
    except (OSError, yaml.YAMLError) as exc:
        raise TruthError(f"cannot read truth file {path}: {exc}") from exc
    if not isinstance(data, dict) or "target" not in data:
        raise TruthError("truth file must be a mapping with a 'target' key")
    expected = [_entry(e, "expected") for e in data.get("expected") or []]
    negatives = [_entry(e, "negatives") for e in data.get("negatives") or []]
    ids = [e.id for e in expected + negatives]
    if len(ids) != len(set(ids)):
        raise TruthError("duplicate ids in truth file")
    if not expected:
        raise TruthError("truth file has no expected entries")
    return GroundTruth(
        target=str(data["target"]),
        description=str(data.get("description", "")),
        expected=expected,
        negatives=negatives,
    )
