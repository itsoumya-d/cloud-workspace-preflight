"""Unit tests for durable agent runtime & memory lifecycle preflight audit."""

from __future__ import annotations

import json
import math
from pathlib import Path

import pytest

from cloud_preflight.durable_agent_runtime import (
    RuntimePolicy,
    RuntimeSpec,
    audit_durable_runtime,
    load_runtime_spec,
    run_durable_runtime_eval,
)


def _healthy_spec(**overrides: object) -> RuntimeSpec:
    base: dict[str, object] = {
        "name": "planner-runtime",
        "checkpoint_store": "s3://agent-checkpoints/prod",
        "checkpoint_interval_steps": 1,
        "max_retries": 3,
        "retry_backoff_ms": 250,
        "timeout_ms": 15_000.0,
        "deterministic_replay": True,
        "idempotency_keys": True,
        "retention_days": 30,
        "pii_redaction": True,
        "encryption_at_rest": True,
    }
    base.update(overrides)
    return RuntimeSpec(**base)  # type: ignore[arg-type]


def test_normal_case_passes_all_runtime_checks() -> None:
    report = audit_durable_runtime(_healthy_spec(), RuntimePolicy())
    assert report.passed is True
    assert report.violations == ()
    assert report.score == 100


def test_empty_input_fails_closed_with_clear_violations() -> None:
    spec = _healthy_spec(name="  ", checkpoint_store="")
    report = audit_durable_runtime(spec, RuntimePolicy())
    assert report.passed is False
    assert any("name" in v for v in report.violations)
    assert any("checkpoint_store" in v for v in report.violations)


def test_malformed_input_rejects_nan_negative_and_bad_json(tmp_path: Path) -> None:
    bad_spec = _healthy_spec(timeout_ms=math.nan, max_retries=-1, retention_days=0)
    report = audit_durable_runtime(bad_spec, RuntimePolicy())
    assert report.passed is False
    assert any("timeout_ms" in v for v in report.violations)
    assert any("max_retries" in v for v in report.violations)
    assert any("retention_days" in v for v in report.violations)

    bad_file = tmp_path / "bad.json"
    bad_file.write_text("{not-json", encoding="utf-8")
    with pytest.raises(ValueError, match="malformed JSON"):
        load_runtime_spec(bad_file)

    non_obj = tmp_path / "list.json"
    non_obj.write_text(json.dumps([1, 2, 3]), encoding="utf-8")
    with pytest.raises(ValueError, match="JSON object"):
        load_runtime_spec(non_obj)


def test_boundary_values_for_timeout_retries_and_retention() -> None:
    policy = RuntimePolicy()
    at_limit = _healthy_spec(
        max_retries=policy.max_retries_cap,
        retry_backoff_ms=policy.min_backoff_ms,
        timeout_ms=policy.max_timeout_ms,
        retention_days=policy.max_retention_days,
    )
    assert audit_durable_runtime(at_limit, policy).passed is True

    just_over = _healthy_spec(
        max_retries=policy.max_retries_cap + 1,
        timeout_ms=policy.max_timeout_ms + 0.1,
        retention_days=policy.max_retention_days + 1,
    )
    rep = audit_durable_runtime(just_over, policy)
    assert rep.passed is False
    assert any("max_retries" in v for v in rep.violations)
    assert any("timeout_ms" in v for v in rep.violations)
    assert any("retention_days" in v for v in rep.violations)


def test_dependency_failure_missing_file_and_unhealthy_probe(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError, match="missing.json"):
        load_runtime_spec(tmp_path / "missing.json")

    def boom() -> tuple[bool, str]:
        raise TimeoutError("checkpoint store timed out")

    err_rep = audit_durable_runtime(_healthy_spec(), RuntimePolicy(), state_store_probe=boom)
    assert err_rep.passed is False
    assert any("state_store_probe" in v and "timed out" in v for v in err_rep.violations)

    down_rep = audit_durable_runtime(
        _healthy_spec(),
        RuntimePolicy(),
        state_store_probe=lambda: (False, "kms key disabled"),
    )
    assert down_rep.passed is False
    assert any("kms key disabled" in v for v in down_rep.violations)


def test_property_score_and_pass_invariant() -> None:
    specs = [
        _healthy_spec(),
        _healthy_spec(pii_redaction=False),
        _healthy_spec(deterministic_replay=False, idempotency_keys=False),
        _healthy_spec(checkpoint_store="", encryption_at_rest=False, max_retries=0),
    ]
    for s in specs:
        rep = audit_durable_runtime(s, RuntimePolicy())
        assert 0 <= rep.score <= 100
        assert rep.passed == (len(rep.violations) == 0)


def test_eval_suite_beats_checkpoint_only_baseline() -> None:
    summary = run_durable_runtime_eval()
    assert summary["total"] == 12
    assert summary["baseline_correct"] < summary["audited_correct"]
    assert summary["audited_correct"] == 12
