"""Tests for risk-based test planning and coverage-gap analysis."""

from __future__ import annotations

import json
from pathlib import Path
import pytest

from cloud_preflight.risk_test_planner import (
    RiskTestPlanError,
    plan_risk_tests,
    plan_risk_tests_file,
    run_risk_plan_eval_suite,
)


def _sample_spec() -> dict:
    return {
        "release_id": "rel-2026-12",
        "features": [
            {
                "name": "quote-underwriting",
                "impact": 5,
                "likelihood": 4,
                "phase": "release",
                "existing_methods": ["unit", "integration", "scenario", "exploratory", "automated", "regression"],
                "manual_repeats": 0,
            },
            {
                "name": "agent-dashboard-filter",
                "impact": 2,
                "likelihood": 2,
                "phase": "staging",
                "existing_methods": ["unit", "exploratory"],
                "manual_repeats": 0,
            },
        ],
    }


def test_normal_case_passes_when_critical_and_low_features_covered() -> None:
    report = plan_risk_tests(_sample_spec())
    assert report.release_id == "rel-2026-12"
    assert report.passed is True
    assert report.readiness_score == 100
    assert report.coverage_gaps == ()
    assert report.automation_candidates == ()
    assert report.features[0].risk_score == 20
    assert report.features[0].tier == "critical"
    assert report.features[1].risk_score == 4
    assert report.features[1].tier == "low"


def test_detects_coverage_gaps_and_repeated_manual_tasks() -> None:
    spec = {
        "release_id": "rel-gap",
        "features": [
            {
                "name": "policy-bind",
                "impact": 5,
                "likelihood": 4,
                "phase": "release",
                "existing_methods": ["unit"],
                "manual_repeats": 4,
            }
        ],
    }
    report = plan_risk_tests(spec)
    assert report.passed is False
    assert report.readiness_score < 100
    assert "regression" in report.features[0].missing_methods
    assert "automated" in report.features[0].missing_methods
    assert report.automation_candidates == ("policy-bind",)
    assert len(report.coverage_gaps) >= 4


def test_empty_input_raises_typed_error() -> None:
    with pytest.raises(RiskTestPlanError, match="non-empty"):
        plan_risk_tests({})
    with pytest.raises(RiskTestPlanError, match="features"):
        plan_risk_tests({"release_id": "rel-empty", "features": []})


def test_malformed_input_raises_typed_error() -> None:
    with pytest.raises(RiskTestPlanError, match="release_id"):
        plan_risk_tests({"release_id": "   ", "features": [{"name": "a", "impact": 1, "likelihood": 1, "phase": "staging", "existing_methods": []}]})
    with pytest.raises(RiskTestPlanError, match="phase"):
        plan_risk_tests({"release_id": "rel-bad", "features": [{"name": "a", "impact": 2, "likelihood": 2, "phase": "unknown", "existing_methods": ["unit"]}]})
    with pytest.raises(RiskTestPlanError, match="method"):
        plan_risk_tests({"release_id": "rel-bad", "features": [{"name": "a", "impact": 2, "likelihood": 2, "phase": "staging", "existing_methods": ["magic"]}]})


def test_boundary_values_for_risk_score_and_thresholds() -> None:
    spec = {
        "release_id": "rel-bounds",
        "features": [
            {"name": "min-risk", "impact": 1, "likelihood": 1, "phase": "discovery", "existing_methods": ["exploratory"], "manual_repeats": 2},
            {"name": "max-risk", "impact": 5, "likelihood": 5, "phase": "release", "existing_methods": ["unit", "integration", "scenario", "exploratory", "automated", "regression"], "manual_repeats": 3},
        ],
    }
    report = plan_risk_tests(spec)
    assert report.features[0].risk_score == 1
    assert report.features[0].tier == "low"
    assert report.features[1].risk_score == 25
    assert report.features[1].tier == "critical"
    assert report.automation_candidates == ("max-risk",)
    with pytest.raises(RiskTestPlanError, match="1..5"):
        plan_risk_tests({"release_id": "rel-oob", "features": [{"name": "x", "impact": 6, "likelihood": 1, "phase": "staging", "existing_methods": []}]})


def test_file_and_reader_failures_raise_typed_error(tmp_path: Path) -> None:
    with pytest.raises(RiskTestPlanError, match="Failed to read"):
        plan_risk_tests_file(tmp_path / "missing.json")
    corrupt = tmp_path / "corrupt.json"
    corrupt.write_text("{not-json", encoding="utf-8")
    with pytest.raises(RiskTestPlanError, match="Malformed JSON"):
        plan_risk_tests_file(corrupt)
    def failing_reader(_: Path) -> str:
        raise OSError("read timeout")
    with pytest.raises(RiskTestPlanError, match="read timeout"):
        plan_risk_tests_file(corrupt, reader=failing_reader)
    good = tmp_path / "good.json"
    good.write_text(json.dumps(_sample_spec()), encoding="utf-8")
    assert plan_risk_tests_file(good).passed is True


def test_invariant_readiness_monotonic_when_missing_methods_added() -> None:
    base = {"release_id": "rel-inv", "features": [{"name": "claim-flow", "impact": 4, "likelihood": 3, "phase": "staging", "existing_methods": ["unit"], "manual_repeats": 0}]}
    full = {"release_id": "rel-inv", "features": [{"name": "claim-flow", "impact": 4, "likelihood": 3, "phase": "staging", "existing_methods": ["unit", "integration", "scenario", "automated", "regression"], "manual_repeats": 0}]}
    r_base = plan_risk_tests(base)
    r_full = plan_risk_tests(full)
    assert r_full.readiness_score >= r_base.readiness_score
    assert len(r_full.coverage_gaps) <= len(r_base.coverage_gaps)
    assert r_full.passed is True


def test_fixed_12_case_eval_suite_reaches_12_of_12() -> None:
    res = run_risk_plan_eval_suite()
    assert res["total"] == 12
    assert res["baseline_passed"] == 3
    assert res["passed"] == 12
    assert res["failed"] == 0
