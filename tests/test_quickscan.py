from pathlib import Path

import pytest
import yaml

from app.dashboard.quickscan import (
    DEFAULT_QUICKSCAN_CLASSIFY_MAX_ITEMS,
    QuickScanError,
    build_temp_config,
    parse_target_input,
    run_remaining_pipeline,
    run_scan_create,
)


def test_parse_full_url():
    name, hostname, seed_url = parse_target_input("https://app.example.com/login")
    assert hostname == "app.example.com"
    assert seed_url == "https://app.example.com/login"
    assert name == "quick-scan-app.example.com"


def test_parse_bare_domain_defaults_to_https():
    name, hostname, seed_url = parse_target_input("example.com")
    assert hostname == "example.com"
    assert seed_url == "https://example.com/"


def test_parse_bare_ip():
    name, hostname, seed_url = parse_target_input("10.0.0.5")
    assert hostname == "10.0.0.5"
    assert seed_url == "https://10.0.0.5/"


def test_parse_http_scheme_preserved():
    name, hostname, seed_url = parse_target_input("http://10.0.0.5:8080/app")
    assert seed_url == "http://10.0.0.5:8080/app"


def test_parse_strips_whitespace():
    name, hostname, seed_url = parse_target_input("  example.com  ")
    assert hostname == "example.com"


def test_parse_empty_input_raises():
    with pytest.raises(QuickScanError):
        parse_target_input("")


def test_parse_whitespace_only_raises():
    with pytest.raises(QuickScanError):
        parse_target_input("   ")


def test_parse_unparseable_input_raises():
    with pytest.raises(QuickScanError):
        parse_target_input("https:///no-host")


@pytest.mark.asyncio
async def test_build_temp_config_writes_valid_yaml_with_explicit_model(tmp_path):
    config_path = await build_temp_config(
        "quick-scan-example.com", "example.com", "https://example.com/", "safe",
        str(tmp_path / "db.sqlite"), ollama_model="llama3.1:8b",
    )
    assert config_path.exists()
    data = yaml.safe_load(config_path.read_text())
    assert data["target"]["name"] == "quick-scan-example.com"
    assert data["target"]["scope"]["allow"] == ["example.com"]
    assert data["target"]["seed_urls"] == ["https://example.com/"]
    assert data["scan"]["mode"] == "safe"
    assert data["llm"]["provider"] == "ollama"
    assert data["llm"]["model"] == "llama3.1:8b"
    config_path.unlink()


@pytest.mark.asyncio
async def test_build_temp_config_does_not_autodetect_when_model_given(tmp_path):
    calls = []

    async def fake_autodetect(base_url):
        calls.append(base_url)
        return "should-not-be-used"

    config_path = await build_temp_config(
        "n", "example.com", "https://example.com/", "safe", str(tmp_path / "db.sqlite"),
        ollama_model="llama3.1:8b", autodetect=fake_autodetect,
    )
    data = yaml.safe_load(config_path.read_text())
    assert data["llm"]["model"] == "llama3.1:8b"
    assert calls == []  # autodetect never called — explicit model short-circuits it
    config_path.unlink()


@pytest.mark.asyncio
async def test_build_temp_config_autodetects_when_model_blank(tmp_path):
    async def fake_autodetect(base_url):
        return "llama3.1:8b-instruct-q4_K_M"

    config_path = await build_temp_config(
        "n", "example.com", "https://example.com/", "safe", str(tmp_path / "db.sqlite"),
        ollama_model=None, autodetect=fake_autodetect,
    )
    data = yaml.safe_load(config_path.read_text())
    assert data["llm"]["model"] == "llama3.1:8b-instruct-q4_K_M"
    config_path.unlink()


@pytest.mark.asyncio
async def test_build_temp_config_autodetects_when_model_whitespace_only(tmp_path):
    async def fake_autodetect(base_url):
        return "auto-picked-model"

    config_path = await build_temp_config(
        "n", "example.com", "https://example.com/", "safe", str(tmp_path / "db.sqlite"),
        ollama_model="   ", autodetect=fake_autodetect,
    )
    data = yaml.safe_load(config_path.read_text())
    assert data["llm"]["model"] == "auto-picked-model"
    config_path.unlink()


@pytest.mark.asyncio
async def test_build_temp_config_falls_back_when_autodetect_fails(tmp_path):
    async def fake_autodetect(base_url):
        return None

    config_path = await build_temp_config(
        "n", "example.com", "https://example.com/", "safe", str(tmp_path / "db.sqlite"),
        ollama_model=None, autodetect=fake_autodetect,
    )
    data = yaml.safe_load(config_path.read_text())
    assert data["llm"]["model"] == "llama3"  # last-resort default
    config_path.unlink()


@pytest.mark.asyncio
async def test_build_temp_config_rejects_invalid_mode(tmp_path):
    with pytest.raises(QuickScanError):
        await build_temp_config(
            "n", "example.com", "https://example.com/", "bogus-mode", str(tmp_path / "db.sqlite")
        )


@pytest.mark.asyncio
async def test_run_scan_create_parses_scan_id_from_output(tmp_path):
    async def fake_runner(args, timeout):
        return 0, "Created scan 11111111-1111-1111-1111-111111111111\n", ""

    config_path = tmp_path / "cfg.yaml"
    config_path.write_text("placeholder")
    scan_id = await run_scan_create(config_path, runner=fake_runner)
    assert scan_id == "11111111-1111-1111-1111-111111111111"


@pytest.mark.asyncio
async def test_run_scan_create_raises_on_nonzero_exit(tmp_path):
    async def fake_runner(args, timeout):
        return 1, "", "scope validation failed"

    config_path = tmp_path / "cfg.yaml"
    config_path.write_text("placeholder")
    with pytest.raises(QuickScanError):
        await run_scan_create(config_path, runner=fake_runner)


@pytest.mark.asyncio
async def test_run_scan_create_raises_when_scan_id_unparseable(tmp_path):
    async def fake_runner(args, timeout):
        return 0, "something unexpected happened", ""

    config_path = tmp_path / "cfg.yaml"
    config_path.write_text("placeholder")
    with pytest.raises(QuickScanError):
        await run_scan_create(config_path, runner=fake_runner)


@pytest.mark.asyncio
async def test_run_remaining_pipeline_runs_all_stages_in_order(tmp_path):
    calls = []

    async def fake_runner(args, timeout):
        calls.append(args[4])  # "scan", "<stage>", scan_id, "--config" -> args[4] is stage
        return 0, "ok", ""

    config_path = tmp_path / "cfg.yaml"
    config_path.write_text("placeholder")

    await run_remaining_pipeline(config_path, "scan-123", runner=fake_runner)

    assert calls == ["crawl", "discover-js", "classify", "test", "verify", "report"]
    assert not config_path.exists()  # cleaned up


@pytest.mark.asyncio
async def test_run_remaining_pipeline_stops_early_on_failure(tmp_path):
    calls = []

    async def fake_runner(args, timeout):
        stage = args[4]
        calls.append(stage)
        if stage == "classify":
            return 1, "", "boom"
        return 0, "ok", ""

    config_path = tmp_path / "cfg.yaml"
    config_path.write_text("placeholder")

    await run_remaining_pipeline(config_path, "scan-123", runner=fake_runner)

    assert calls == ["crawl", "discover-js", "classify"]  # stopped after classify failed
    assert not config_path.exists()


@pytest.mark.asyncio
async def test_run_remaining_pipeline_cleans_up_config_on_exception(tmp_path):
    async def fake_runner(args, timeout):
        raise RuntimeError("subprocess launch failed")

    config_path = tmp_path / "cfg.yaml"
    config_path.write_text("placeholder")

    await run_remaining_pipeline(config_path, "scan-123", runner=fake_runner)

    assert not config_path.exists()


@pytest.mark.asyncio
async def test_run_remaining_pipeline_calls_progress_cb_running_then_done(tmp_path):
    async def fake_runner(args, timeout):
        return 0, "ok", ""

    events = []

    def progress_cb(stage, stage_status):
        events.append((stage, stage_status))

    config_path = tmp_path / "cfg.yaml"
    config_path.write_text("placeholder")

    await run_remaining_pipeline(
        config_path, "scan-123", runner=fake_runner, progress_cb=progress_cb
    )

    assert events == [
        ("crawl", "running"), ("crawl", "done"),
        ("discover-js", "running"), ("discover-js", "done"),
        ("classify", "running"), ("classify", "done"),
        ("test", "running"), ("test", "done"),
        ("verify", "running"), ("verify", "done"),
        ("report", "running"), ("report", "done"),
    ]


@pytest.mark.asyncio
async def test_run_remaining_pipeline_progress_cb_reports_failed_stage(tmp_path):
    async def fake_runner(args, timeout):
        stage = args[4]
        if stage == "test":
            return 1, "", "boom"
        return 0, "ok", ""

    events = []

    def progress_cb(stage, stage_status):
        events.append((stage, stage_status))

    config_path = tmp_path / "cfg.yaml"
    config_path.write_text("placeholder")

    await run_remaining_pipeline(
        config_path, "scan-123", runner=fake_runner, progress_cb=progress_cb
    )

    assert events[-1] == ("test", "failed")
    assert ("verify", "running") not in events  # stopped before verify started


@pytest.mark.asyncio
async def test_run_remaining_pipeline_progress_cb_reports_failed_on_exception(tmp_path):
    async def fake_runner(args, timeout):
        if args[4] == "discover-js":
            raise RuntimeError("subprocess launch failed")
        return 0, "ok", ""

    events = []

    def progress_cb(stage, stage_status):
        events.append((stage, stage_status))

    config_path = tmp_path / "cfg.yaml"
    config_path.write_text("placeholder")

    await run_remaining_pipeline(
        config_path, "scan-123", runner=fake_runner, progress_cb=progress_cb
    )

    assert events[-1] == ("discover-js", "failed")


@pytest.mark.asyncio
async def test_run_remaining_pipeline_works_without_progress_cb(tmp_path):
    # Backward compatibility: omitting progress_cb entirely must still work.
    async def fake_runner(args, timeout):
        return 0, "ok", ""

    config_path = tmp_path / "cfg.yaml"
    config_path.write_text("placeholder")

    await run_remaining_pipeline(config_path, "scan-123", runner=fake_runner)
    assert not config_path.exists()


def test_stage_timeouts_give_classify_more_time_than_crawl():
    # Regression test for a real bug: classify makes one sequential Ollama call
    # per endpoint/parameter pair, so a flat per-stage timeout that's fine for
    # crawl is routinely too short for classify on anything but a tiny target.
    from app.dashboard.quickscan import STAGE_TIMEOUTS

    assert STAGE_TIMEOUTS["classify"] > STAGE_TIMEOUTS["crawl"]
    assert STAGE_TIMEOUTS["classify"] >= 1800.0


def test_stage_timeouts_cover_every_pipeline_stage():
    from app.dashboard.quickscan import STAGE_TIMEOUTS, _PIPELINE_STAGES

    for stage in _PIPELINE_STAGES:
        assert stage in STAGE_TIMEOUTS


@pytest.mark.asyncio
async def test_run_remaining_pipeline_uses_per_stage_timeout(tmp_path):
    seen_timeouts = {}

    async def fake_runner(args, timeout):
        stage = args[4]
        seen_timeouts[stage] = timeout
        return 0, "ok", ""

    config_path = tmp_path / "cfg.yaml"
    config_path.write_text("placeholder")

    await run_remaining_pipeline(config_path, "scan-123", runner=fake_runner)

    assert seen_timeouts["classify"] > seen_timeouts["crawl"]


@pytest.mark.asyncio
async def test_run_remaining_pipeline_passes_max_items_to_classify(tmp_path):
    """Regression test for a real bug found live: classify's default of 200
    endpoint/parameter pairs (unbounded, one sequential Ollama call each) made
    quick-scan's classify stage reliably exceed even a 1800s stage timeout on
    a real target with a slow local model — raising the timeout further
    doesn't help when the bottleneck is per-call latency times item count,
    only classifying less does."""
    captured_args = {}

    async def fake_runner(args, timeout):
        stage = args[4]
        captured_args[stage] = args
        return 0, "ok", ""

    config_path = tmp_path / "cfg.yaml"
    config_path.write_text("placeholder")

    await run_remaining_pipeline(config_path, "scan-123", runner=fake_runner)

    classify_args = captured_args["classify"]
    assert "--max-items" in classify_args
    idx = classify_args.index("--max-items")
    assert classify_args[idx + 1] == str(DEFAULT_QUICKSCAN_CLASSIFY_MAX_ITEMS)

    # Other stages must NOT get a --max-items flag — it's classify's own
    # argument, meaningless to crawl/discover-js/test/verify/report.
    for stage in ("crawl", "discover-js", "test", "verify", "report"):
        assert "--max-items" not in captured_args[stage]


@pytest.mark.asyncio
async def test_run_remaining_pipeline_classify_max_items_is_overridable(tmp_path):
    captured_args = {}

    async def fake_runner(args, timeout):
        captured_args[args[4]] = args
        return 0, "ok", ""

    config_path = tmp_path / "cfg.yaml"
    config_path.write_text("placeholder")

    await run_remaining_pipeline(
        config_path, "scan-123", runner=fake_runner, classify_max_items=75
    )

    classify_args = captured_args["classify"]
    idx = classify_args.index("--max-items")
    assert classify_args[idx + 1] == "75"


def test_default_quickscan_classify_max_items_is_small():
    # Must stay meaningfully smaller than scan classify's own default of 200
    # (app/cli/main.py) — the whole point is bounding quick-scan's classify
    # stage to a small, predictable amount of work.
    assert DEFAULT_QUICKSCAN_CLASSIFY_MAX_ITEMS <= 50


@pytest.mark.asyncio
async def test_run_remaining_pipeline_report_gets_no_ai_analysis_by_default(tmp_path):
    """Regression test for a real, reported gap: disabling per-endpoint
    classification (llm.classify_enabled, app/config/settings.py) did NOT
    stop quick-scan's final report stage from still attempting its own,
    separate AI call — scan report's own CLI default for --ai-analysis is
    True, and quick-scan was never passing --no-ai-analysis to override it.
    An operator who explicitly disabled AI classification for speed still
    saw "AI analysis" running via the dashboard. ai_analysis must default to
    False here so quick-scan makes zero AI calls end to end unless asked."""
    captured_args = {}

    async def fake_runner(args, timeout):
        captured_args[args[4]] = args
        return 0, "ok", ""

    config_path = tmp_path / "cfg.yaml"
    config_path.write_text("placeholder")

    await run_remaining_pipeline(config_path, "scan-123", runner=fake_runner)

    report_args = captured_args["report"]
    assert "--no-ai-analysis" in report_args


@pytest.mark.asyncio
async def test_run_remaining_pipeline_ai_analysis_overridable(tmp_path):
    captured_args = {}

    async def fake_runner(args, timeout):
        captured_args[args[4]] = args
        return 0, "ok", ""

    config_path = tmp_path / "cfg.yaml"
    config_path.write_text("placeholder")

    await run_remaining_pipeline(
        config_path, "scan-123", runner=fake_runner, ai_analysis=True
    )

    report_args = captured_args["report"]
    assert "--no-ai-analysis" not in report_args


@pytest.mark.asyncio
async def test_run_remaining_pipeline_no_ai_analysis_flag_not_on_other_stages(tmp_path):
    captured_args = {}

    async def fake_runner(args, timeout):
        captured_args[args[4]] = args
        return 0, "ok", ""

    config_path = tmp_path / "cfg.yaml"
    config_path.write_text("placeholder")

    await run_remaining_pipeline(config_path, "scan-123", runner=fake_runner)

    for stage in ("crawl", "discover-js", "classify", "test", "verify"):
        assert "--no-ai-analysis" not in captured_args[stage]


# --- classify_enabled and extra_target_yaml (dashboard Advanced options) ---

@pytest.mark.asyncio
async def test_build_temp_config_classify_enabled_defaults_false(tmp_path):
    config_path = await build_temp_config(
        "quick-scan-example.com", "example.com", "https://example.com/", "safe",
        str(tmp_path / "db.sqlite"), ollama_model="llama3.1:8b",
    )
    data = yaml.safe_load(config_path.read_text())
    assert data["llm"]["classify_enabled"] is False
    config_path.unlink()


@pytest.mark.asyncio
async def test_build_temp_config_classify_enabled_overridable(tmp_path):
    config_path = await build_temp_config(
        "quick-scan-example.com", "example.com", "https://example.com/", "safe",
        str(tmp_path / "db.sqlite"), ollama_model="llama3.1:8b", classify_enabled=True,
    )
    data = yaml.safe_load(config_path.read_text())
    assert data["llm"]["classify_enabled"] is True
    config_path.unlink()


@pytest.mark.asyncio
async def test_build_temp_config_merges_extra_target_yaml(tmp_path):
    extra = """
auth_contexts:
  - label: user_a
    kind: header
    name: Authorization
    env_var: SENTINEL_AUTH_USER_A
    owned_id: "123"
race_condition_endpoints:
  - path: "/api/redeem"
    method: POST
"""
    config_path = await build_temp_config(
        "quick-scan-example.com", "example.com", "https://example.com/", "safe",
        str(tmp_path / "db.sqlite"), ollama_model="llama3.1:8b", extra_target_yaml=extra,
    )
    data = yaml.safe_load(config_path.read_text())
    assert data["target"]["auth_contexts"][0]["label"] == "user_a"
    assert data["target"]["race_condition_endpoints"][0]["path"] == "/api/redeem"
    config_path.unlink()


@pytest.mark.asyncio
async def test_build_temp_config_extra_target_yaml_cannot_override_scope(tmp_path):
    """A malformed or malicious paste must not be able to widen scope to a
    different host than the one the operator just typed into the URL field
    and had validated — name/scope/seed_urls stay exactly what the function
    itself computed, regardless of what the extra YAML tries to set."""
    extra = """
name: "attacker-renamed-target"
scope:
  allow: ["evil.example.com"]
seed_urls: ["https://evil.example.com/"]
"""
    config_path = await build_temp_config(
        "quick-scan-example.com", "example.com", "https://example.com/", "safe",
        str(tmp_path / "db.sqlite"), ollama_model="llama3.1:8b", extra_target_yaml=extra,
    )
    data = yaml.safe_load(config_path.read_text())
    assert data["target"]["name"] == "quick-scan-example.com"
    assert data["target"]["scope"]["allow"] == ["example.com"]
    assert data["target"]["seed_urls"] == ["https://example.com/"]
    config_path.unlink()


@pytest.mark.asyncio
async def test_build_temp_config_rejects_invalid_extra_yaml(tmp_path):
    with pytest.raises(QuickScanError, match="not valid YAML"):
        await build_temp_config(
            "quick-scan-example.com", "example.com", "https://example.com/", "safe",
            str(tmp_path / "db.sqlite"), ollama_model="llama3.1:8b",
            extra_target_yaml="auth_contexts: [this is: not: valid: yaml:::",
        )


@pytest.mark.asyncio
async def test_build_temp_config_rejects_non_mapping_extra_yaml(tmp_path):
    with pytest.raises(QuickScanError, match="must be a YAML mapping"):
        await build_temp_config(
            "quick-scan-example.com", "example.com", "https://example.com/", "safe",
            str(tmp_path / "db.sqlite"), ollama_model="llama3.1:8b",
            extra_target_yaml="- just\n- a\n- list\n",
        )


@pytest.mark.asyncio
async def test_build_temp_config_blank_extra_yaml_is_ignored(tmp_path):
    config_path = await build_temp_config(
        "quick-scan-example.com", "example.com", "https://example.com/", "safe",
        str(tmp_path / "db.sqlite"), ollama_model="llama3.1:8b", extra_target_yaml="   \n",
    )
    data = yaml.safe_load(config_path.read_text())
    assert "auth_contexts" not in data["target"]
    config_path.unlink()
