"""Quick-scan: lets the dashboard start a scan directly from a URL/IP typed into
the home page, instead of requiring the operator to hand-write a YAML config and
run six CLI commands manually.

This does NOT bypass any of SENTINEL's existing safety machinery — it automates
writing the same YAML config file structure `scan create`/`scan crawl`/etc.
already require, then invokes those exact same CLI commands as subprocesses in
sequence. Scope enforcement, mode gating, and lifecycle transitions all still
happen exactly as they do when run by hand; nothing here talks to the database or
the scope engine directly.

The dashboard's authorization checkbox (required client-side AND validated
server-side — see app/dashboard/app.py's quick_start route) does not replace the
operator's actual legal authorization to test a target; it exists so starting a
scan is never a single accidental click with no acknowledgment step at all.
"""

from __future__ import annotations

import re
import sys
import tempfile
import uuid
from collections.abc import Awaitable, Callable
from pathlib import Path
from urllib.parse import urlparse

import httpx
import yaml

from app.core.logging import get_logger
from app.tools.process import ProcessRunner, default_process_runner

logger = get_logger(__name__)

_SCAN_ID_PATTERN = re.compile(r"Created scan ([0-9a-f-]{36})")

# Matches the CLI's actual subcommand names under `scan` — see app/cli/main.py.
_PIPELINE_STAGES = ["crawl", "discover-js", "classify", "test", "verify", "report"]

# Per-stage subprocess timeouts (seconds). NOT uniform — `classify` makes one
# sequential Ollama inference call per discovered endpoint/parameter pair (up
# to `max_items`, default 200 — see app/cli/main.py's `scan classify`), so its
# real wall-clock cost scales with both attack-surface size AND local model
# latency; a flat 300s budget that's generous for `crawl`/`discover-js` is
# routinely too short for `classify` against anything but a tiny target,
# especially on CPU-only local Ollama inference. Confirmed in practice: a
# real quick-scan run timed out here before this fix existed. `test` gets a
# moderate bump for the same reason (scanner count x parameter count also
# scales with attack-surface size), though it hasn't been reported as a
# problem the way `classify` was. `crawl`/`discover-js`/`verify`/`report`
# keep the original 300s — they're typically much faster and haven't shown
# this failure mode.
#
# Still a fixed budget, not a true escape hatch: an exceptionally large
# target or an unusually slow local model could still exceed even these.
# `scan classify <id> --config <path>` run directly from the terminal has no
# timeout of its own at all (only this subprocess-orchestration wrapper
# imposes one) — that's the documented fallback for a target big enough to
# need it (see docs/dashboard.md).
STAGE_TIMEOUTS: dict[str, float] = {
    "crawl": 300.0,
    "discover-js": 300.0,
    "classify": 1800.0,
    "test": 600.0,
    "verify": 300.0,
    "report": 300.0,
}

# `scan classify`'s own default (--max-items 200, app/cli/main.py) is meant
# for a deliberate, patient, full-coverage run an operator watches or can
# cancel. Quick-scan is the opposite case — unattended, one subprocess call
# per stage with a hard timeout — so classifying 200 items here means total
# wall-clock time scales with BOTH attack-surface size AND local model
# latency with no bound an operator can see or interrupt until the whole
# stage times out. Confirmed live: raising STAGE_TIMEOUTS["classify"] to
# 1800s (this file's earlier fix) was not enough on a ~30-endpoint target,
# meaning individual calls were themselves taking close to the per-call
# httpx timeout (app/config/settings.py's LLMConfig.timeout) — more stage
# budget doesn't help when the bottleneck is per-call latency, only
# classifying less does. 25 keeps a quick-scan's classify stage bounded to a
# predictable, small amount of work regardless of target size; an operator
# who wants full, exhaustive classification coverage should run `scan
# classify --max-items 200` (or higher) directly against a hand-written
# config, outside quick-scan's stage-timeout wrapper, where they can watch
# progress live and aren't bound by it.
DEFAULT_QUICKSCAN_CLASSIFY_MAX_ITEMS = 25

# Last-resort default if the operator leaves the model field blank AND Ollama
# can't be reached to auto-detect one. Almost certainly wrong for any given
# machine — it exists only so `build_temp_config` always writes SOME model name
# rather than omitting the `llm:` section entirely (which is exactly the bug this
# was written to fix: an omitted/placeholder model name means every classification
# silently falls back, indistinguishable from Ollama being down at all).
_FALLBACK_DEFAULT_MODEL = "llama3"


class QuickScanError(Exception):
    pass


def parse_target_input(raw: str) -> tuple[str, str, str]:
    """Returns (target_name, hostname_scope_entry, seed_url) from operator input
    like "example.com", "10.0.0.5", or "https://app.example.com/login". Raises
    QuickScanError for empty/unparseable input."""
    raw = raw.strip()
    if not raw:
        raise QuickScanError("Target URL/IP is required.")

    if not raw.startswith(("http://", "https://")):
        raw = f"https://{raw}"

    parsed = urlparse(raw)
    if not parsed.hostname:
        raise QuickScanError(f"Could not parse a hostname from {raw!r}.")

    hostname = parsed.hostname
    target_name = f"quick-scan-{hostname}"
    seed_url = raw if parsed.path else raw.rstrip("/") + "/"
    return target_name, hostname, seed_url


async def _autodetect_ollama_model(base_url: str) -> str | None:
    """Asks Ollama itself which models are actually pulled and returns the first
    one, so quick-scan works out of the box without the operator having to know
    (and type) their exact model tag. Returns None if Ollama is unreachable or has
    no models — callers must handle that, never assume a model name came back."""
    try:
        async with httpx.AsyncClient(base_url=base_url, timeout=5.0) as client:
            response = await client.get("/api/tags")
            response.raise_for_status()
            data = response.json()
            models = data.get("models", [])
            if models:
                return models[0].get("name")
    except Exception as exc:
        logger.info("ollama_autodetect_failed", base_url=base_url, error=str(exc))
    return None


async def build_temp_config(
    target_name: str,
    hostname: str,
    seed_url: str,
    mode: str,
    storage_path: str,
    ollama_model: str | None = None,
    ollama_base_url: str = "http://localhost:11434",
    autodetect: Callable[[str], Awaitable[str | None]] | None = None,
    classify_enabled: bool = False,
    extra_target_yaml: str | None = None,
) -> Path:
    """Always writes an explicit `llm:` section — never omits it and relies on a
    config-schema default, which is exactly how this previously broke silently
    (a placeholder model name that doesn't exist on the operator's machine, with
    no visible error since Ollama itself was reachable — see
    app/verification and app/intelligence/reasoning.py's fallback path, which
    treats "wrong model name" identically to "Ollama not running" unless the
    caller surfaces the distinction itself, which app/cli/main.py's `scan
    classify` command now does)."""
    if mode not in ("passive", "safe", "active"):
        raise QuickScanError(f"Invalid mode: {mode!r}")

    model = (ollama_model or "").strip() or None
    if not model:
        detect_fn = autodetect or _autodetect_ollama_model
        model = await detect_fn(ollama_base_url)
    if not model:
        model = _FALLBACK_DEFAULT_MODEL
        logger.warning(
            "quickscan_using_fallback_model",
            model=model,
            note="no model specified and Ollama autodetection failed — classification will "
            "likely fall back entirely unless this happens to match a real pulled model",
        )

    target_section: dict = {
        "name": target_name,
        "scope": {"allow": [hostname], "deny": []},
        "seed_urls": [seed_url],
    }

    if extra_target_yaml and extra_target_yaml.strip():
        # Advanced-options escape hatch (dashboard's "Advanced target config"
        # textarea): a single free-form YAML field is how the dashboard
        # exposes auth_contexts (role_swap_authorization) and
        # race_condition_endpoints without needing bespoke multi-row UI for
        # each — both are inherently structured, multi-identity/multi-
        # endpoint data that a simple form field can't represent well, and
        # neither can be safely auto-generated from a URL alone (see
        # docs/scanners.md: an identity's owned_id and a race-tested
        # endpoint are both operator-asserted facts, not discoverable ones).
        # Parsed as YAML, expected to be a mapping of target-level keys
        # (auth_contexts, race_condition_endpoints, oob, ...); merged OVER
        # the generated scope/seed_urls/name above only for keys it doesn't
        # itself set, so a malformed or malicious paste can't silently
        # widen scope to a different host than the one just validated.
        try:
            extra = yaml.safe_load(extra_target_yaml)
        except yaml.YAMLError as exc:
            raise QuickScanError(f"Advanced target config is not valid YAML: {exc}") from None
        if extra is not None:
            if not isinstance(extra, dict):
                raise QuickScanError(
                    "Advanced target config must be a YAML mapping (e.g. "
                    "'auth_contexts:' at the top level), not a list or scalar."
                )
            for protected_key in ("name", "scope", "seed_urls"):
                extra.pop(protected_key, None)
            target_section.update(extra)

    config = {
        "target": target_section,
        "scan": {"mode": mode},
        "llm": {
            "provider": "ollama",
            "model": model,
            "base_url": ollama_base_url,
            "temperature": 0,
            "classify_enabled": classify_enabled,
        },
        "storage_path": storage_path,
        "log_level": "WARNING",
    }

    tmp_dir = Path(tempfile.gettempdir()) / "sentinel-quickscan"
    tmp_dir.mkdir(parents=True, exist_ok=True)
    config_path = tmp_dir / f"{uuid.uuid4()}.yaml"
    config_path.write_text(yaml.safe_dump(config))
    return config_path


async def run_scan_create(config_path: Path, runner: ProcessRunner | None = None) -> str:
    """Runs `sentinel scan create` and returns the new scan ID. Raises
    QuickScanError if creation failed or the scan ID couldn't be parsed from
    output."""
    runner = runner or default_process_runner
    args = [sys.executable, "-m", "app.cli.main", "scan", "create", "--config", str(config_path)]
    returncode, stdout, stderr = await runner(args, 30.0)
    if returncode != 0:
        raise QuickScanError(f"scan create failed: {(stderr or stdout).strip()}")

    match = _SCAN_ID_PATTERN.search(stdout)
    if not match:
        raise QuickScanError(f"Could not parse scan ID from output: {stdout!r}")
    return match.group(1)


async def run_remaining_pipeline(
    config_path: Path,
    scan_id: str,
    runner: ProcessRunner | None = None,
    progress_cb: Callable[[str, str], None] | None = None,
    classify_max_items: int = DEFAULT_QUICKSCAN_CLASSIFY_MAX_ITEMS,
    ai_analysis: bool = False,
) -> None:
    """Runs crawl -> discover-js -> classify -> test -> verify -> report in
    sequence, stopping early (and logging, not raising) if any stage fails.
    Intended to be scheduled as a FastAPI BackgroundTask so the initial HTTP
    request returns immediately after `scan create` completes.

    `progress_cb`, if given, is called `progress_cb(stage, "running")` right
    before each stage's subprocess starts and `progress_cb(stage, "done")` right
    after it succeeds (or `progress_cb(stage, "failed")` before returning early
    on failure) — this is how `app/dashboard/app.py`'s live progress bar gets
    finer-grained stage information than the database's own lifecycle status can
    provide alone (see app/dashboard/progress_store.py's module docstring for
    why). Entirely optional and side-effect-only: omitting it changes nothing
    about this function's actual behavior, so every existing caller/test that
    doesn't pass it keeps working unchanged.

    Cleans up the temp config file when the pipeline ends (success, early stop,
    or exception) — it's no longer needed once the last subprocess that reads it
    has finished.

    `ai_analysis` (default False): whether the final "report" stage attempts
    `scan report`'s post-scan AI verdict/executive-summary call. Defaults to
    OFF here specifically — quick-scan is meant to be fast and not depend on
    Ollama being reachable at all; `classify_enabled` (app/config/settings.py)
    already defaults to False for the same reason, but `scan report`'s own
    CLI default is True (it's a separate, deliberately-triggered command most
    of the time, not a quick-scan subprocess call), so without this,
    quick-scan would still make one AI call at the very end even with
    classification fully disabled — confirmed as a real, reported gap: an
    operator who disabled per-endpoint classification for speed still saw
    "AI analysis" running via quick-scan's report stage. Pass True to opt
    quick-scan back into it."""
    runner = runner or default_process_runner
    try:
        for stage in _PIPELINE_STAGES:
            if progress_cb:
                progress_cb(stage, "running")
            args = [
                sys.executable, "-m", "app.cli.main", "scan", stage, scan_id,
                "--config", str(config_path),
            ]
            if stage == "classify":
                args += ["--max-items", str(classify_max_items)]
            if stage == "report" and not ai_analysis:
                args += ["--no-ai-analysis"]
            try:
                returncode, stdout, stderr = await runner(args, STAGE_TIMEOUTS.get(stage, 300.0))
            except Exception as exc:
                logger.warning(
                    "quickscan_stage_failed", stage=stage, scan_id=scan_id, error=str(exc)
                )
                if progress_cb:
                    progress_cb(stage, "failed")
                return
            if returncode != 0:
                logger.warning(
                    "quickscan_stage_nonzero_exit",
                    stage=stage,
                    scan_id=scan_id,
                    returncode=returncode,
                    stderr=stderr[:500],
                )
                if progress_cb:
                    progress_cb(stage, "failed")
                return
            logger.info("quickscan_stage_complete", stage=stage, scan_id=scan_id)
            if progress_cb:
                progress_cb(stage, "done")
    finally:
        config_path.unlink(missing_ok=True)
