"""In-memory, per-process progress tracking for the dashboard's live progress
bar during a quick-scan's background pipeline.

Deliberately NOT persisted to the database and NOT the source of truth for scan
state — `ScanLifecycle`/`ScanState` (app/core/lifecycle.py) remains the single
source of truth for actual scan state, recorded in the `scans` table exactly as
before. This module tracks something finer-grained and more ephemeral: which
individual CLI subprocess stage (`crawl`, `discover-js`, `classify`, ...) is
*currently* running — a distinction the DB's lifecycle status can't make on its
own, since `discover-js` and `classify` both leave `scans.status` at
`"discovery"` for their entire duration (see app/cli/main.py: only `classify`
advances it, at the very end).

Lost on process restart — acceptable: a dashboard process that was just
restarted wasn't running that scan's background task anyway, so there's no live
progress to report; `GET /scans/{id}/progress` falls back to deriving a label
straight from the DB's real `ScanState` in that case (see `app/dashboard/app.py`),
so the endpoint always returns something sensible, just coarser-grained.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

# Matches app/dashboard/quickscan.py's _PIPELINE_STAGES, with "create" prepended
# since that stage runs (synchronously) before the background task starts.
PIPELINE_STAGES = ["create", "crawl", "discover-js", "classify", "test", "verify", "report"]

STAGE_LABELS = {
    "create": "Validating scope",
    "crawl": "Crawling target",
    "discover-js": "Discovering JavaScript",
    "classify": "Running AI analysis",
    "test": "Running security scanners",
    "verify": "Verifying & correlating findings",
    "report": "Generating report",
}


@dataclass
class ScanProgress:
    stage: str
    stage_status: str  # "running" | "done" | "failed"
    message: str = ""
    updated_at: float = field(default_factory=time.time)


_store: dict[str, ScanProgress] = {}


def set_progress(scan_id: str, stage: str, stage_status: str, message: str = "") -> None:
    _store[scan_id] = ScanProgress(stage=stage, stage_status=stage_status, message=message)


def get_progress(scan_id: str) -> ScanProgress | None:
    return _store.get(scan_id)


def clear_progress(scan_id: str) -> None:
    _store.pop(scan_id, None)


def percent_complete(stage: str, stage_status: str) -> int:
    """A monotonic 0-100 estimate for the progress bar's width. Deliberately
    coarse (evenly-sized stages) rather than modeling true relative stage
    duration (AI classification and crawling take wildly different amounts of
    time target-to-target) — accurate enough for a progress bar's purpose,
    which is reassurance that something is happening and roughly how far along
    it is, not a precise ETA."""
    if stage not in PIPELINE_STAGES:
        return 0
    total = len(PIPELINE_STAGES)
    idx = PIPELINE_STAGES.index(stage)
    if stage_status == "done" and stage == PIPELINE_STAGES[-1]:
        return 100
    if stage_status == "done":
        return int(((idx + 1) / total) * 100)
    if stage_status == "failed":
        return int((idx / total) * 100)
    # "running" — partway through the current stage; split the difference
    # between this stage's start and end so the bar visibly ticks forward
    # the moment a stage begins, not just when it finishes.
    return int(((idx + 0.5) / total) * 100)
