"""Integration tests combining cloud-workspace-preflight with industrial-telemetry-sentinel CLI."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import sys
import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

_ADAPTER_PATH = REPO_ROOT / "integrations" / "industrial-telemetry-sentinel" / "adapter.py"


def _load_adapter():
    if not _ADAPTER_PATH.exists():
        raise ImportError(f"Missing adapter at {_ADAPTER_PATH}")
    spec = importlib.util.spec_from_file_location("telemetry_sentinel_adapter", _ADAPTER_PATH)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["telemetry_sentinel_adapter"] = mod
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


def _stub_telemetry_cli(payload: dict) -> dict:
    """Deterministic stub mimicking telemetry_sentinel.cli verify JSON output."""
    hb = float(payload.get("heartbeat_age_s", 0.0))
    lag = float(payload.get("lag_seconds", 0.0))
    corrupt = int(payload.get("corrupt_readings", 0))
    score = float(payload.get("quality_score", 0.0))
    checks = [
        {"name": "heartbeat_freshness", "passed": hb <= 60.0, "mechanical": False, "detail": "Alert: inspect stalled device heartbeat"},
        {"name": "stream_lag_sla", "passed": lag <= 30.0, "mechanical": False, "detail": "Alert: investigate late telemetry queue lag"},
        {"name": "payload_integrity", "passed": corrupt == 0, "mechanical": False, "detail": "Alert: quarantine garbage telemetry readings"},
    ]
    passed = all(c["passed"] for c in checks) and score >= 80.0
    return {"score": score, "threshold": 80.0, "passed": passed, "checks": checks}


def _fixture_cases() -> list[dict]:
    return json.loads((REPO_ROOT / "integrations" / "industrial-telemetry-sentinel" / "fixtures" / "telemetry_preflight_cases.json").read_text(encoding="utf-8"))


def test_normal_combined_approval_and_telemetry_block():
    mod = _load_adapter()
    rows = _fixture_cases()
    clean_and_silent = [rows[0], rows[7]]  # it-01 clean, it-08 silent sensor on clean infra
    report = mod.evaluate_telemetry_workspace_batch(clean_and_silent, runner=_stub_telemetry_cli)
    assert report["total"] == 2
    assert report["approved"] == 1
    assert report["rejected"] == 1
    assert any("heartbeat" in d.lower() for d in report["results"][1]["alerts"])


def test_empty_batch_and_queue_limit_enforced():
    mod = _load_adapter()
    rows = _fixture_cases()[:3]
    with pytest.raises(mod.TelemetryBridgeError) as exc_empty:
        mod.evaluate_telemetry_workspace_batch([], runner=_stub_telemetry_cli)
    assert exc_empty.value.code == "INVALID_INPUT"

    with pytest.raises(mod.TelemetryBridgeError) as exc_queue:
        mod.evaluate_telemetry_workspace_batch(rows, max_queue_size=2, runner=_stub_telemetry_cli)
    assert exc_queue.value.code == "QUEUE_OVERFLOW"


def test_malformed_telemetry_response_and_schema():
    mod = _load_adapter()
    with pytest.raises(mod.TelemetryBridgeError):
        mod.evaluate_telemetry_workspace_batch([{"case_id": "bad", "telemetry": {}}], runner=_stub_telemetry_cli)

    def bad_cli(_payload: dict) -> dict:
        return {"score": "nan", "passed": "yes"}

    with pytest.raises(mod.TelemetryBridgeError) as exc:
        mod.evaluate_telemetry_workspace_batch([_fixture_cases()[0]], runner=bad_cli)
    assert exc.value.code == "MALFORMED_RESPONSE"


def test_boundary_exact_min_telemetry_score():
    mod = _load_adapter()
    boundary_row = dict(_fixture_cases()[4])  # score == 80.0
    at_bound = mod.evaluate_telemetry_workspace_batch([boundary_row], min_score=80.0, runner=_stub_telemetry_cli)
    assert at_bound["approved"] == 1

    below_row = json.loads(json.dumps(boundary_row))
    below_row["telemetry"]["quality_score"] = 79.9
    below_bound = mod.evaluate_telemetry_workspace_batch([below_row], min_score=80.0, runner=_stub_telemetry_cli)
    assert below_bound["rejected"] == 1


def test_dependency_cli_failure_and_secret_redaction():
    mod = _load_adapter()
    row = _fixture_cases()[0]

    def failing_cli(_payload: dict) -> dict:
        raise RuntimeError("subprocess exited 1 with token=sk-secret991122")

    with pytest.raises(mod.TelemetryBridgeError) as exc:
        mod.evaluate_telemetry_workspace_batch([row], runner=failing_cli)
    assert exc.value.code == "CLI_ERROR"
    assert "sk-secret991122" not in str(exc.value)
    assert "[REDACTED]" in str(exc.value)


def test_twelve_case_telemetry_preflight_benchmark():
    mod = _load_adapter()
    rows = _fixture_cases()
    infra_only = mod.evaluate_telemetry_workspace_batch(rows, enforce_telemetry=False)
    combined = mod.evaluate_telemetry_workspace_batch(rows, enforce_telemetry=True, runner=_stub_telemetry_cli)
    assert infra_only["total"] == 12
    assert combined["total"] == 12
    assert infra_only["matched_expected"] == 7
    assert combined["matched_expected"] == 12
    assert combined["approved"] + combined["rejected"] == 12
