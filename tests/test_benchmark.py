import textwrap
from pathlib import Path

import pytest
from typer.testing import CliRunner

from app.benchmark.render import render_markdown
from app.benchmark.scoring import FindingView, score
from app.benchmark.truth import TruthError, load_truth
from app.cli.main import app
from app.storage.db import get_engine, init_db, make_session_factory, session_scope
from app.storage.repository import FindingsRepository, ScanRepository, TargetRepository

TRUTH_YAML = textwrap.dedent(
    """
    target: t
    description: d
    expected:
      - {id: a, vulnerability_class: xss, path: /search}
      - {id: b, vulnerability_class: sqli, path: /item}
      - {id: c, vulnerability_class: information_exposure, path: "/files/*"}
    negatives:
      - {id: n1, vulnerability_class: xss, path: /safe/search}
    """
)


@pytest.fixture()
def truth_file(tmp_path: Path) -> Path:
    path = tmp_path / "truth.yaml"
    path.write_text(TRUTH_YAML)
    return path


def fv(cls, url, status="unverified", sev="medium"):
    return FindingView(cls, url, severity=sev, title=f"{cls} finding", verification_status=status)


def test_load_truth_valid_and_shipped_files_parse():
    for name in ("fixture", "juice-shop"):
        t = load_truth(Path(__file__).parent.parent / "benchmarks" / "truth" / f"{name}.yaml")
        assert t.expected


def test_load_truth_rejects_bad_files(tmp_path):
    for body in ("- just a list", "target: x\nexpected: []", "target: x\nexpected: [{id: a}]"):
        path = tmp_path / "bad.yaml"
        path.write_text(body)
        with pytest.raises(TruthError):
            load_truth(path)
    path = tmp_path / "dup.yaml"
    path.write_text(
        "target: x\nexpected:\n - {id: a, vulnerability_class: xss, path: /a}\n"
        " - {id: a, vulnerability_class: sqli, path: /b}\n"
    )
    with pytest.raises(TruthError):
        load_truth(path)
    with pytest.raises(TruthError):
        load_truth(tmp_path / "missing.yaml")


def test_score_true_and_false_positives_and_unlisted(truth_file):
    truth = load_truth(truth_file)
    result = score(
        truth,
        [
            fv("xss", "http://h/search?q=%3Cx%3E"),  # TP a
            fv("xss", "http://h/safe/search?q=1"),  # FP (declared clean)
            fv("information_exposure", "http://h/files/secret.txt"),  # TP c via prefix
            fv("csrf", "http://h/form"),  # unlisted
        ],
    )
    assert sorted(result.true_positives) == ["a", "c"]
    assert [fn["id"] for fn in result.false_negatives] == ["b"]
    assert len(result.false_positives) == 1
    assert len(result.unlisted) == 1
    assert result.recall == pytest.approx(2 / 3)
    assert result.precision == pytest.approx(2 / 3)  # 2 matched findings, 1 FP
    assert result.strict_precision == pytest.approx(2 / 4)


def test_class_must_match_not_just_path(truth_file):
    result = score(load_truth(truth_file), [fv("sqli", "http://h/search?q=1")])
    assert result.true_positives == []  # /search is xss in truth, not sqli


def test_verifier_false_positives_are_ignored(truth_file):
    result = score(
        load_truth(truth_file), [fv("xss", "http://h/search?q=1", status="false_positive")]
    )
    assert result.true_positives == []
    assert result.unlisted == [] and result.false_positives == []


def test_many_findings_for_one_expected_count_once(truth_file):
    result = score(
        load_truth(truth_file),
        [fv("xss", "http://h/search?q=1"), fv("xss", "http://h/search?q=2")],
    )
    assert result.true_positives == ["a"]
    assert result.recall == pytest.approx(1 / 3)


def test_no_findings_gives_zero_recall_and_no_precision(truth_file):
    result = score(load_truth(truth_file), [])
    assert result.recall == 0.0
    assert result.precision is None


def test_render_markdown_lists_misses(truth_file):
    md = render_markdown(score(load_truth(truth_file), [fv("xss", "http://h/search?q=1")]))
    assert "**Recall**" in md and "33%" in md
    assert "`b`" in md and "Missed" in md


runner = CliRunner()


@pytest.fixture()
def populated_db(tmp_path: Path):
    import asyncio

    db = tmp_path / "b.db"

    async def seed() -> str:
        engine = get_engine(str(db))
        await init_db(engine)
        factory = make_session_factory(engine)
        async with session_scope(factory) as session:
            target = await TargetRepository(session).create("t", {"allow": ["h"]})
            scan = await ScanRepository(session).create(target.id, "active", {})
            from app.storage.repository import AttackSurfaceRepository
            from app.tools.models import NormalizedFinding

            host = await AttackSurfaceRepository(session).get_or_create_host(target.id, "h", scan.id)
            ep = await AttackSurfaceRepository(session).get_or_create_endpoint(
                host.id, "/search", "GET", scan.id, source="crawl"
            )
            repo = FindingsRepository(session)
            test = await repo.create_test(scan.id, ep.id, "xss", "reflected_xss")
            await repo.create_finding_from_normalized(
                scan.id,
                test.id,
                NormalizedFinding("reflected_xss", None, "xss", "medium", "http://h/search?q=1", "raw",
                                  {"vulnerability_class": "xss"}),
            )
            scan_id = scan.id
        await engine.dispose()
        return scan_id

    return str(db), asyncio.run(seed())


def test_cli_score_reports_and_enforces_gates(populated_db, truth_file, tmp_path):
    db, scan_id = populated_db
    base = ["benchmark", "score", scan_id, "--truth", str(truth_file), "--storage-path", db]

    ok = runner.invoke(app, base + ["--json", str(tmp_path / "o.json"), "--markdown", str(tmp_path / "o.md")])
    assert ok.exit_code == 0, ok.output
    assert (tmp_path / "o.json").exists() and (tmp_path / "o.md").read_text().startswith("### Benchmark")

    gated = runner.invoke(app, base + ["--min-recall", "0.9"])
    assert gated.exit_code == 1
    assert "recall" in gated.output.lower()


def test_cli_score_unknown_scan_and_bad_truth(populated_db, truth_file, tmp_path):
    db, _ = populated_db
    r = runner.invoke(app, ["benchmark", "score", "nope", "--truth", str(truth_file), "--storage-path", db])
    assert r.exit_code == 2
    bad = tmp_path / "bad.yaml"
    bad.write_text("- x")
    r = runner.invoke(app, ["benchmark", "score", "nope", "--truth", str(bad), "--storage-path", db])
    assert r.exit_code == 2
