import pytest
from pydantic import ValidationError

from app.config.settings import SentinelConfig


def test_loads_example_config():
    cfg = SentinelConfig.from_yaml("configs/example.yaml")
    assert cfg.target.name == "example-authorized-target"
    assert cfg.scan.mode.value == "passive"
    assert cfg.limits.requests_per_second == 5


def test_rejects_empty_allow_list():
    with pytest.raises(ValidationError):
        SentinelConfig(target={"name": "x", "scope": {"allow": [], "deny": []}})


def test_env_override(monkeypatch):
    monkeypatch.setenv("SENTINEL_STORAGE_PATH", "/tmp/override.db")
    cfg = SentinelConfig.from_yaml("configs/example.yaml")
    assert cfg.storage_path == "/tmp/override.db"


def test_missing_config_file_raises():
    with pytest.raises(FileNotFoundError):
        SentinelConfig.from_yaml("configs/does-not-exist.yaml")


def test_example_config_has_no_auth_contexts_by_default():
    cfg = SentinelConfig.from_yaml("configs/example.yaml")
    assert cfg.target.auth_contexts == []


def test_parses_auth_contexts():
    cfg = SentinelConfig(
        target={
            "name": "x",
            "scope": {"allow": ["app.example.com"], "deny": []},
            "auth_contexts": [
                {"label": "user_a", "kind": "header", "name": "Authorization", "env_var": "A"},
                {"label": "user_b", "kind": "cookie", "name": "session", "env_var": "B"},
            ],
        }
    )
    assert len(cfg.target.auth_contexts) == 2
    assert cfg.target.auth_contexts[0].label == "user_a"
    assert cfg.target.auth_contexts[1].kind == "cookie"


def test_rejects_invalid_auth_context_kind():
    with pytest.raises(ValidationError):
        SentinelConfig(
            target={
                "name": "x",
                "scope": {"allow": ["app.example.com"], "deny": []},
                "auth_contexts": [
                    {"label": "user_a", "kind": "bogus", "name": "Authorization", "env_var": "A"}
                ],
            }
        )


def test_auth_context_owned_id_optional():
    cfg = SentinelConfig(
        target={
            "name": "x",
            "scope": {"allow": ["app.example.com"], "deny": []},
            "auth_contexts": [
                {"label": "user_a", "kind": "header", "name": "Authorization", "env_var": "A"},
                {
                    "label": "user_b", "kind": "header", "name": "Authorization", "env_var": "B",
                    "owned_id": "456",
                },
            ],
        }
    )
    assert cfg.target.auth_contexts[0].owned_id is None
    assert cfg.target.auth_contexts[1].owned_id == "456"


def test_example_config_has_no_race_condition_endpoints_by_default():
    cfg = SentinelConfig.from_yaml("configs/example.yaml")
    assert cfg.target.race_condition_endpoints == []


def test_parses_race_condition_endpoints():
    cfg = SentinelConfig(
        target={
            "name": "x",
            "scope": {"allow": ["app.example.com"], "deny": []},
            "race_condition_endpoints": [
                {"path": "/api/redeem-coupon", "method": "POST", "concurrency": 5, "max_expected_successes": 1},
            ],
        }
    )
    assert len(cfg.target.race_condition_endpoints) == 1
    assert cfg.target.race_condition_endpoints[0].path == "/api/redeem-coupon"
    assert cfg.target.race_condition_endpoints[0].concurrency == 5


def test_race_condition_endpoint_defaults():
    cfg = SentinelConfig(
        target={
            "name": "x",
            "scope": {"allow": ["app.example.com"], "deny": []},
            "race_condition_endpoints": [{"path": "/api/vote"}],
        }
    )
    entry = cfg.target.race_condition_endpoints[0]
    assert entry.method == "POST"
    assert entry.concurrency == 5
    assert entry.max_expected_successes == 1


def test_rejects_race_condition_concurrency_above_hard_cap():
    with pytest.raises(ValidationError):
        SentinelConfig(
            target={
                "name": "x",
                "scope": {"allow": ["app.example.com"], "deny": []},
                "race_condition_endpoints": [{"path": "/api/vote", "concurrency": 50}],
            }
        )


def test_rejects_race_condition_concurrency_below_one():
    with pytest.raises(ValidationError):
        SentinelConfig(
            target={
                "name": "x",
                "scope": {"allow": ["app.example.com"], "deny": []},
                "race_condition_endpoints": [{"path": "/api/vote", "concurrency": 0}],
            }
        )


def test_rejects_race_condition_max_expected_successes_below_one():
    with pytest.raises(ValidationError):
        SentinelConfig(
            target={
                "name": "x",
                "scope": {"allow": ["app.example.com"], "deny": []},
                "race_condition_endpoints": [{"path": "/api/vote", "max_expected_successes": 0}],
            }
        )


# --- LLM timeout regression tests -------------------------------------------
# Real bug, found from a live scan: OllamaProvider's per-call timeout was
# hardcoded at 30.0s with no way to configure it, and app/cli/main.py's
# `scan classify` never passed one through at all. 30s is routinely too short
# for a CPU-bound local model doing structured-JSON generation, producing a
# classify stage where almost every call silently fell back even though
# Ollama itself was reachable. These tests pin the fix: a higher default, and
# that it's now a real, overridable config field.

def test_llm_config_timeout_default_is_generous():
    cfg = SentinelConfig(
        target={"name": "x", "scope": {"allow": ["app.example.com"], "deny": []}}
    )
    assert cfg.llm.timeout == 60.0  # was effectively un-configurable and stuck at 30.0


def test_llm_config_timeout_is_configurable():
    cfg = SentinelConfig(
        target={"name": "x", "scope": {"allow": ["app.example.com"], "deny": []}},
        llm={"timeout": 120.0},
    )
    assert cfg.llm.timeout == 120.0


def test_llm_classify_enabled_defaults_to_false():
    cfg = SentinelConfig(
        target={"name": "x", "scope": {"allow": ["app.example.com"], "deny": []}}
    )
    assert cfg.llm.classify_enabled is False


def test_llm_classify_enabled_is_configurable():
    cfg = SentinelConfig(
        target={"name": "x", "scope": {"allow": ["app.example.com"], "deny": []}},
        llm={"classify_enabled": True},
    )
    assert cfg.llm.classify_enabled is True
