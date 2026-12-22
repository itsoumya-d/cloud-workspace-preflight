"""Reviewer-focused tests for cloud_preflight.platform_observability."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from cloud_preflight.platform_observability import (
    ObservabilityValidationError,
    evaluate_observability,
    evaluate_observability_file,
)


def _valid_manifest(**overrides):
    base = {
        "service_id": "quant-research-api",
        "pillars": {
            "metrics": True,
            "logs": True,
            "traces": True,
            "dashboards": True,
        },
        "retention_days": 90,
        "error_rate_alert_pct": 1.0,
        "trace_correlation_enabled": True,
        "agent_action_audit_enabled": True,
    }
    base.update(overrides)
    return base


def test_normal_case_passes_all_controls() -> None:
    report = evaluate_observability(_valid_manifest())
    assert report.passed is True
    assert report.score == 100
    assert report.passed_controls == report.checked_controls == 8
    assert report.missing_pillars == ()
    assert report.findings == ()


def test_empty_input_is_rejected() -> None:
    with pytest.raises(ObservabilityValidationError, match="non-empty"):
        evaluate_observability({})


def test_malformed_input_types_are_rejected() -> None:
    with pytest.raises(ObservabilityValidationError, match="boolean"):
        evaluate_observability(_valid_manifest(trace_correlation_enabled="yes"))

    with pytest.raises(ObservabilityValidationError, match="positive integer"):
        evaluate_observability(_valid_manifest(retention_days=-1))

    with pytest.raises(ObservabilityValidationError, match="number"):
        evaluate_observability(_valid_manifest(error_rate_alert_pct="1%"))


def test_boundary_values_for_retention_and_error_rate() -> None:
    at_min = evaluate_observability(_valid_manifest(retention_days=30, error_rate_alert_pct=5.0))
    assert at_min.passed is True
    assert at_min.score == 100

    below_min = evaluate_observability(_valid_manifest(retention_days=29, error_rate_alert_pct=5.1))
    assert below_min.passed is False
    assert below_min.passed_controls == 6
    assert len(below_min.findings) == 2


def test_file_loader_handles_missing_and_corrupt_files(tmp_path: Path) -> None:
    with pytest.raises(ObservabilityValidationError, match="Failed to read"):
        evaluate_observability_file(tmp_path / "does-not-exist.json")

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{broken", encoding="utf-8")
    with pytest.raises(ObservabilityValidationError, match="Malformed JSON"):
        evaluate_observability_file(bad_json)

    good_json = tmp_path / "good.json"
    good_json.write_text(json.dumps(_valid_manifest()), encoding="utf-8")
    assert evaluate_observability_file(good_json).passed is True


def test_property_score_monotonic_when_enabling_pillars() -> None:
    all_off = evaluate_observability(
        _valid_manifest(
            pillars={"metrics": False, "logs": False, "traces": False, "dashboards": False}
        )
    )
    scores = [all_off.score]
    state = {"metrics": False, "logs": False, "traces": False, "dashboards": False}
    for pillar in ("metrics", "logs", "traces", "dashboards"):
        state[pillar] = True
        rep = evaluate_observability(_valid_manifest(pillars=dict(state)))
        scores.append(rep.score)
        assert rep.missing_pillars.count(pillar) == 0

    assert scores == sorted(scores)
    assert scores[0] < scores[-1] == 100


def test_reader_dependency_failure_surfaces_clear_error() -> None:
    def failing_reader(_path: Path) -> str:
        raise OSError("network filesystem timeout")

    with pytest.raises(ObservabilityValidationError, match="network filesystem timeout"):
        evaluate_observability_file("remote.json", reader=failing_reader)
