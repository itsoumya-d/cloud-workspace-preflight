"""Integration tests for the gcp-workspace-identity-governor CLI adapter."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import sys
import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
ADAPTER_DIR = REPO_ROOT / "integrations" / "gcp-workspace-identity-governor"
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


adapter = _load_module("gov_adapter_under_test", ADAPTER_DIR / "adapter.py")
example = _load_module("gov_example_under_test", ADAPTER_DIR / "run_example.py")
FIXTURE_CASES = json.loads((ADAPTER_DIR / "fixtures" / "rollout_cases.json").read_text(encoding="utf-8"))


def test_normal_combined_batch_matches_all_six_cases():
    baseline = adapter.evaluate_governed_rollout_batch(FIXTURE_CASES, enforce_governor=False)
    combined = adapter.evaluate_governed_rollout_batch(FIXTURE_CASES, enforce_governor=True, runner=example._fixture_runner)
    assert baseline["matched_expected"] == 3
    assert combined["total"] == 6
    assert combined["matched_expected"] == 6
    assert combined["approved"] == 1
    assert combined["rejected"] == 5


def test_empty_and_blank_inputs_rejected():
    with pytest.raises(adapter.GovernorAdapterError) as exc1:
        adapter.evaluate_governed_rollout_batch([], runner=example._fixture_runner)
    assert exc1.value.code == "INVALID_INPUT"

    bad = [dict(FIXTURE_CASES[0], case_id="  ")]
    with pytest.raises(adapter.GovernorAdapterError) as exc2:
        adapter.evaluate_governed_rollout_batch(bad, runner=example._fixture_runner)
    assert exc2.value.code == "INVALID_INPUT"


def test_malformed_pipeline_and_bad_cli_json_rejected():
    with pytest.raises(adapter.GovernorAdapterError) as exc1:
        adapter.run_ml_gate({}, runner=example._fixture_runner)
    assert exc1.value.code == "INVALID_INPUT"

    with pytest.raises(adapter.GovernorAdapterError) as exc2:
        adapter.run_ml_gate(FIXTURE_CASES[0]["ml_pipeline"], runner=lambda _: {"decision": "MAYBE", "exit_code": 0})
    assert exc2.value.code == "MALFORMED_RESPONSE"

    with pytest.raises(adapter.GovernorAdapterError) as exc3:
        adapter.run_ml_gate(FIXTURE_CASES[0]["ml_pipeline"], runner=lambda _: {"decision": "APPROVE", "exit_code": True})
    assert exc3.value.code == "MALFORMED_RESPONSE"


def test_boundary_block_decision_with_zero_exit_fails_closed():
    res = adapter.evaluate_governed_rollout_batch(
        [FIXTURE_CASES[0]],
        enforce_governor=True,
        runner=lambda _: {"decision": "BLOCK", "exit_code": 0, "findings": []},
    )
    assert res["rejected"] == 1
    assert res["results"][0]["decision"] == "rejected"


def test_failing_or_timing_out_cli_redacts_secrets():
    def _boom(_):
        raise TimeoutError("timeout with AKIAIOSFODNN7EXAMPLE and sk-secret123456")

    with pytest.raises(adapter.GovernorAdapterError) as exc:
        adapter.run_ml_gate(FIXTURE_CASES[0]["ml_pipeline"], runner=_boom)
    assert exc.value.code == "CLI_ERROR"
    assert "AKIAIOSFODNN7EXAMPLE" not in str(exc.value)
    assert "sk-secret123456" not in str(exc.value)
    assert "[REDACTED]" in str(exc.value)


def test_conservation_property_and_optional_live_checkout():
    out = adapter.evaluate_governed_rollout_batch(FIXTURE_CASES, enforce_governor=True, runner=example._fixture_runner)
    assert out["approved"] + out["rejected"] == out["total"] == len(out["results"])
    sibling = REPO_ROOT.parent / "gcp-workspace-identity-governor"
    if (sibling / "src" / "governor" / "ml_cicd_gate.py").is_file():
        live = adapter.evaluate_governed_rollout_batch(FIXTURE_CASES, enforce_governor=True, governor_dir=sibling)
        assert live["matched_expected"] == 6
