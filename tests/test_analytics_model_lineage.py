"""Tests for analytics model DAG lineage, column contracts, and row conservation."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from cloud_preflight.analytics_model_lineage import (
    AnalyticsLineageError,
    run_lineage_benchmark,
    validate_model_dag,
    validate_model_dag_file,
)


def _sample_models() -> list[dict]:
    return [
        {"name": "stg_users", "depends_on": [], "output_columns": ["user_id", "country"]},
        {
            "name": "mart_users",
            "depends_on": ["stg_users"],
            "required_columns": ["user_id", "country"],
            "output_columns": ["user_id", "country"],
        },
    ]


def test_normal_dag_orders_models_and_conserves_rows() -> None:
    report = validate_model_dag(
        _sample_models(),
        [
            {"model": "stg_users", "rows_in": 500, "rows_out": 495, "rows_rejected": 5},
            {"model": "mart_users", "rows_in": 495, "rows_out": 495, "rows_rejected": 0},
        ],
    )
    assert report.execution_order == ["stg_users", "mart_users"]
    assert report.hops_checked == 2
    assert report.rows_in_total == report.rows_out_total + report.rows_rejected_total == 995
    assert len(report.manifest_sha256) == 64


def test_empty_models_raises_clear_error() -> None:
    with pytest.raises(AnalyticsLineageError, match="EMPTY_SPEC"):
        validate_model_dag([])


def test_malformed_models_and_duplicate_names_fail() -> None:
    with pytest.raises(AnalyticsLineageError, match="MALFORMED_SPEC"):
        validate_model_dag(["bad-model"])
    with pytest.raises(AnalyticsLineageError, match="DUPLICATE_MODEL"):
        validate_model_dag([{"name": "stg_a"}, {"name": "stg_a"}])


def test_cycle_missing_upstream_and_contract_drift_fail() -> None:
    with pytest.raises(AnalyticsLineageError, match="CYCLE_DETECTED"):
        validate_model_dag([{"name": "a", "depends_on": ["b"]}, {"name": "b", "depends_on": ["a"]}])
    with pytest.raises(AnalyticsLineageError, match="MISSING_UPSTREAM"):
        validate_model_dag([{"name": "mart", "depends_on": ["missing_stg"]}])
    with pytest.raises(AnalyticsLineageError, match="CONTRACT_DRIFT"):
        validate_model_dag(
            [
                {"name": "stg", "depends_on": [], "output_columns": ["id"]},
                {"name": "mart", "depends_on": ["stg"], "required_columns": ["id", "revenue"]},
            ]
        )


def test_boundary_zero_row_hop_and_conservation_violation() -> None:
    ok = validate_model_dag(
        _sample_models(),
        [{"model": "stg_users", "rows_in": 0, "rows_out": 0, "rows_rejected": 0}],
    )
    assert ok.rows_in_total == 0
    with pytest.raises(AnalyticsLineageError, match="ROW_CONSERVATION_FAILED"):
        validate_model_dag(
            _sample_models(),
            [{"model": "stg_users", "rows_in": 100, "rows_out": 90, "rows_rejected": 5}],
        )


def test_missing_and_corrupt_manifest_file_raises_clear_error(tmp_path: Path) -> None:
    with pytest.raises(AnalyticsLineageError, match="MISSING_FILE"):
        validate_model_dag_file(tmp_path / "does_not_exist.json")
    bad = tmp_path / "bad.json"
    bad.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(AnalyticsLineageError, match="INVALID_JSON"):
        validate_model_dag_file(bad)
    good = tmp_path / "good.json"
    good.write_text(json.dumps({"models": _sample_models(), "hops": []}), encoding="utf-8")
    assert validate_model_dag_file(good).execution_order == ["stg_users", "mart_users"]


def test_idempotent_runs_and_benchmark_conservation() -> None:
    first = run_lineage_benchmark()
    second = run_lineage_benchmark()
    assert first["order"] == second["order"] == ["stg_events", "int_scored", "mart_revenue"]
    assert first["sha256"] == second["sha256"]
    assert first["rows_in"] == first["rows_out"] + first["rows_rejected"]
    assert first["hops"] == 3
