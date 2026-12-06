"""Tests for elastic capacity (HPA) preflight auditing."""

from __future__ import annotations

import pytest

from cloud_preflight import PreflightConfigError
from cloud_preflight.bench import run_capacity_benchmark
from cloud_preflight.capacity_preflight import audit_capacity, extract_capacity_spec

HARDENED_CAPACITY = {
    "hpa_enabled": True,
    "min_replicas": 3,
    "max_replicas": 12,
    "target_cpu_utilization_percent": 65,
    "downscale_stabilization_seconds": 300,
    "readiness_probe_configured": True,
}

FLAWED_CAPACITY = {
    "hpa_enabled": False,
    "min_replicas": 0,
    "max_replicas": 1,
    "target_cpu_utilization_percent": 0,
    "downscale_stabilization_seconds": 0,
    "readiness_probe_configured": False,
}


def _finding(report, rule_id):
    return next(f for f in report.findings if f.rule_id == rule_id)


def test_normal_case_hardened_capacity_passes_all_rules() -> None:
    report = audit_capacity(HARDENED_CAPACITY, target_name="api-capacity")
    assert report.passed is True
    assert report.score == 100
    assert report.evaluated_rules_count == 6
    assert report.failed_count == 0


def test_empty_input_rejected() -> None:
    with pytest.raises(PreflightConfigError) as excinfo:
        extract_capacity_spec({})
    assert excinfo.value.code == "EMPTY_SPEC"
    with pytest.raises(PreflightConfigError) as excinfo:
        extract_capacity_spec(None)  # type: ignore[arg-type]
    assert excinfo.value.code == "MALFORMED_SPEC"


def test_malformed_capacity_values_rejected() -> None:
    with pytest.raises(PreflightConfigError, match="min_replicas"):
        extract_capacity_spec({**HARDENED_CAPACITY, "min_replicas": "three"})
    with pytest.raises(PreflightConfigError, match="between 0 and 100"):
        extract_capacity_spec({**HARDENED_CAPACITY, "target_cpu_utilization_percent": 150})
    with pytest.raises(PreflightConfigError, match="min_replicas"):
        extract_capacity_spec({**HARDENED_CAPACITY, "min_replicas": 2.5})


def test_boundary_headroom_and_stabilization_exact_thresholds() -> None:
    at_limit = audit_capacity(
        {**HARDENED_CAPACITY, "min_replicas": 2, "max_replicas": 4, "downscale_stabilization_seconds": 60},
        target_name="boundary",
    )
    assert _finding(at_limit, "CAP-HEAD-003").passed is True
    assert _finding(at_limit, "CAP-STAB-005").passed is True

    below = audit_capacity(
        {**HARDENED_CAPACITY, "min_replicas": 2, "max_replicas": 3, "downscale_stabilization_seconds": 59},
        target_name="below-boundary",
    )
    assert _finding(below, "CAP-HEAD-003").passed is False
    assert _finding(below, "CAP-STAB-005").passed is False


def test_dependency_failure_missing_pack_is_clear_error(tmp_path) -> None:
    with pytest.raises(PreflightConfigError) as excinfo:
        audit_capacity(HARDENED_CAPACITY, packs_dir=tmp_path)
    assert excinfo.value.code == "PACK_NOT_FOUND"


def test_property_headroom_derivation_and_benchmark_scores() -> None:
    for minimum in range(6):
        extracted = extract_capacity_spec(
            {**HARDENED_CAPACITY, "min_replicas": minimum, "max_replicas": 2 * minimum}
        )
        assert extracted["max_headroom_configured"] is (minimum >= 1)

    bench = run_capacity_benchmark()
    assert bench["before_capacity_controls_caught"] == 0
    assert bench["after_capacity_controls_caught"] == 6
    assert bench["total_capacity_controls"] == 6
    assert bench["flawed_capacity_score"] == 0
    assert bench["hardened_capacity_score"] == 100
