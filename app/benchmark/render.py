"""Markdown rendering for BenchmarkResult — designed to paste straight into a README."""

from __future__ import annotations

from app.benchmark.scoring import BenchmarkResult


def _pct(value: float | None) -> str:
    return "n/a" if value is None else f"{value * 100:.0f}%"


def render_markdown(result: BenchmarkResult) -> str:
    lines = [
        f"### Benchmark: {result.target}",
        "",
        result.description,
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Known vulnerabilities | {result.expected_total} |",
        f"| Detected (true positives) | {len(result.true_positives)} |",
        f"| **Recall** | **{_pct(result.recall)}** |",
        f"| False positives (declared-clean spots flagged) | {len(result.false_positives)} |",
        f"| **Precision** | **{_pct(result.precision)}** |",
        f"| Unlisted findings (not in truth file) | {len(result.unlisted)} |",
        f"| Strict precision (unlisted counted against) | {_pct(result.strict_precision)} |",
        "",
        "| Vulnerability class | Detected / Known |",
        "| --- | --- |",
    ]
    for cls in sorted(result.by_class):
        score = result.by_class[cls]
        lines.append(f"| {cls} | {score.detected} / {score.expected} |")

    if result.false_negatives:
        lines += ["", "**Missed:**", ""]
        for fn in result.false_negatives:
            note = f" — {fn['note']}" if fn["note"] else ""
            lines.append(f"- `{fn['id']}` ({fn['vulnerability_class']} at `{fn['path']}`){note}")
    if result.false_positives:
        lines += ["", "**False positives:**", ""]
        for fp in result.false_positives:
            lines.append(f"- {fp['vulnerability_class']} at `{fp['path']}` — {fp['title']}")
    if result.unlisted:
        lines += ["", "**Unlisted findings (review manually):**", ""]
        for u in result.unlisted:
            lines.append(f"- {u['vulnerability_class']} at `{u['path']}` ({u['severity']}) — {u['title']}")
    return "\n".join(lines) + "\n"
