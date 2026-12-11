"""Tests for Snowflake & dbt warehouse migration preflight."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from cloud_preflight import (
    PreflightConfigError,
    audit_snowflake_dbt,
    extract_snowflake_dbt_spec,
)
from cloud_preflight.bench import (
    FLAWED_SNOWFLAKE_DBT_BUNDLE,
    HARDENED_SNOWFLAKE_DBT_BUNDLE,
    run_snowflake_dbt_benchmark,
)


def test_normal_hardened_snowflake_dbt_passes() -> None:
    report = audit_snowflake_dbt(HARDENED_SNOWFLAKE_DBT_BUNDLE, target_name="hardened-snowflake-dbt")
    assert report.passed is True
    assert report.score == 100
    assert report.evaluated_rules_count == 6
    assert report.failed_count == 0
    assert report.critical_failures == 0


def test_empty_bundle_rejected() -> None:
    with pytest.raises(PreflightConfigError) as exc_empty:
        extract_snowflake_dbt_spec({})
    assert exc_empty.value.code == "EMPTY_SPEC"

    with pytest.raises(PreflightConfigError) as exc_models:
        extract_snowflake_dbt_spec({**HARDENED_SNOWFLAKE_DBT_BUNDLE, "models": []})
    assert exc_models.value.code == "EMPTY_SPEC"


def test_malformed_bundle_rejected() -> None:
    with pytest.raises(PreflightConfigError) as exc_root:
        extract_snowflake_dbt_spec(["bad"])  # type: ignore[arg-type]
    assert exc_root.value.code == "MALFORMED_SPEC"

    with pytest.raises(PreflightConfigError) as exc_models:
        audit_snowflake_dbt({**HARDENED_SNOWFLAKE_DBT_BUNDLE, "models": "not-a-list"})
    assert exc_models.value.code == "MALFORMED_SPEC"


def test_boundary_auto_suspend_freshness_and_tolerance() -> None:
    assert audit_snowflake_dbt({**HARDENED_SNOWFLAKE_DBT_BUNDLE, "governance": {**HARDENED_SNOWFLAKE_DBT_BUNDLE["governance"], "autoSuspendSeconds": 601}}).failed_count == 1
    assert audit_snowflake_dbt({**HARDENED_SNOWFLAKE_DBT_BUNDLE, "observability": {**HARDENED_SNOWFLAKE_DBT_BUNDLE["observability"], "sourceFreshnessErrorHours": 25}}).failed_count == 1
    assert audit_snowflake_dbt({**HARDENED_SNOWFLAKE_DBT_BUNDLE, "migration": {**HARDENED_SNOWFLAKE_DBT_BUNDLE["migration"], "sourceSum": 1000.0, "targetSum": 999.98, "tolerance": 0.01}}).failed_count == 1
    exact = {**HARDENED_SNOWFLAKE_DBT_BUNDLE, "migration": {**HARDENED_SNOWFLAKE_DBT_BUNDLE["migration"], "sourceSum": 1000.0, "targetSum": 999.99, "tolerance": 0.01}, "observability": {**HARDENED_SNOWFLAKE_DBT_BUNDLE["observability"], "sourceFreshnessWarnHours": 12, "sourceFreshnessErrorHours": 24}, "governance": {**HARDENED_SNOWFLAKE_DBT_BUNDLE["governance"], "autoSuspendSeconds": 60}}
    assert audit_snowflake_dbt(exact).passed is True


def test_dependency_failure_missing_pack_and_cli_file(tmp_path: Path) -> None:
    with pytest.raises(PreflightConfigError) as exc_pack:
        audit_snowflake_dbt(HARDENED_SNOWFLAKE_DBT_BUNDLE, packs_dir=tmp_path / "missing-packs")
    assert exc_pack.value.code == "PACK_NOT_FOUND"

    proc = subprocess.run([sys.executable, "-m", "cloud_preflight.cli", "audit-snowflake-dbt", str(tmp_path / "missing.json")], capture_output=True, text=True)
    assert proc.returncode == 1
    assert json.loads(proc.stderr)["error"] == "SPEC_NOT_FOUND"


def test_property_row_conservation_and_flawed_vs_hardened() -> None:
    broken_conservation = {
        **HARDENED_SNOWFLAKE_DBT_BUNDLE,
        "migration": {**HARDENED_SNOWFLAKE_DBT_BUNDLE["migration"], "rowsIn": 2000, "rowsOut": 1990, "rowsRejected": 5},
    }
    assert audit_snowflake_dbt(broken_conservation).failed_count == 1

    flawed = audit_snowflake_dbt(FLAWED_SNOWFLAKE_DBT_BUNDLE)
    assert flawed.passed is False
    assert flawed.failed_count == 6
    bench = run_snowflake_dbt_benchmark(iterations=10)
    assert bench["before_snowflake_dbt_controls_caught"] == 0
    assert bench["after_snowflake_dbt_controls_caught"] == 6
    assert bench["hardened_snowflake_dbt_score"] == 100


def test_cli_audit_snowflake_dbt_exit_code_2_and_ledger(tmp_path: Path) -> None:
    bundle, ledger = tmp_path / "flawed-sdb.json", tmp_path / "sdb-ledger.jsonl"
    bundle.write_text(json.dumps(FLAWED_SNOWFLAKE_DBT_BUNDLE), encoding="utf-8")
    proc = subprocess.run([sys.executable, "-m", "cloud_preflight.cli", "audit-snowflake-dbt", str(bundle), "--ledger", str(ledger)], capture_output=True, text=True)
    assert proc.returncode == 2
    payload = json.loads(proc.stdout)
    assert payload["score"] == 0 and payload["critical_failures"] == 3
    assert len(ledger.read_text(encoding="utf-8").splitlines()) == 1
