"""Tests for Dataform medallion warehouse & incremental transform preflight."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from cloud_preflight import PreflightConfigError, audit_warehouse_transform, verify_report
from cloud_preflight.bench import FLAWED_WAREHOUSE_BUNDLE, HARDENED_WAREHOUSE_BUNDLE
from cloud_preflight.cli import main


def test_normal_hardened_and_flawed_warehouse_bundles() -> None:
    hardened = audit_warehouse_transform(HARDENED_WAREHOUSE_BUNDLE, target_name="prod-dw")
    assert hardened.passed is True
    assert hardened.score == 100
    assert hardened.failed_count == 0
    assert hardened.evaluated_rules_count == 6

    flawed = audit_warehouse_transform(FLAWED_WAREHOUSE_BUNDLE, target_name="flawed-dw")
    assert flawed.passed is False
    assert flawed.score == 0
    assert flawed.failed_count == 6
    assert flawed.critical_failures == 3


def test_empty_inputs_raise_empty_spec() -> None:
    with pytest.raises(PreflightConfigError) as exc_empty:
        audit_warehouse_transform({})
    assert exc_empty.value.code == "EMPTY_SPEC"

    with pytest.raises(PreflightConfigError) as exc_models:
        audit_warehouse_transform({"project": "core_dw", "models": []})
    assert exc_models.value.code == "EMPTY_SPEC"


def test_malformed_inputs_raise_malformed_spec() -> None:
    with pytest.raises(PreflightConfigError) as exc_type:
        audit_warehouse_transform("invalid")  # type: ignore[arg-type]
    assert exc_type.value.code == "MALFORMED_SPEC"

    with pytest.raises(PreflightConfigError) as exc_layer:
        audit_warehouse_transform({"models": [{"name": "stg_x", "layer": "unknown"}], "semantic_definitions": []})
    assert exc_layer.value.code == "MALFORMED_SPEC"

    with pytest.raises(PreflightConfigError) as exc_sem:
        audit_warehouse_transform({"models": [{"name": "m1", "layer": "bronze"}], "semantic_definitions": "bad"})
    assert exc_sem.value.code == "MALFORMED_SPEC"


def test_boundary_values_for_staleness_and_retries() -> None:
    zero_bounds = json.loads(json.dumps(HARDENED_WAREHOUSE_BUNDLE))
    zero_bounds["orchestration"]["retries"] = 0
    zero_bounds["orchestration"]["maxStalenessHours"] = 0
    rep_zero = audit_warehouse_transform(zero_bounds)
    failed_ids = {f.rule_id for f in rep_zero.findings if not f.passed}
    assert "DW-INC-001" in failed_ids
    assert "DW-FRESH-001" in failed_ids

    min_ok = json.loads(json.dumps(HARDENED_WAREHOUSE_BUNDLE))
    min_ok["orchestration"]["retries"] = 1
    min_ok["orchestration"]["maxStalenessHours"] = 1
    rep_ok = audit_warehouse_transform(min_ok)
    assert rep_ok.passed is True
    assert rep_ok.score == 100


def test_dependency_failure_missing_pack_and_cli_missing_file(tmp_path: Path) -> None:
    with pytest.raises(PreflightConfigError) as exc_pack:
        audit_warehouse_transform(HARDENED_WAREHOUSE_BUNDLE, packs_dir=tmp_path / "missing-packs")
    assert exc_pack.value.code == "PACK_NOT_FOUND"

    assert main(["audit-warehouse", str(tmp_path / "missing.json")]) == 1


def test_property_score_conservation_monotonicity_and_cli_ledger(tmp_path: Path) -> None:
    hardened_rep = audit_warehouse_transform(HARDENED_WAREHOUSE_BUNDLE)
    assert hardened_rep.passed_count + hardened_rep.failed_count == hardened_rep.evaluated_rules_count
    assert 0 <= hardened_rep.score <= hardened_rep.max_score == 100
    assert verify_report(hardened_rep.to_dict())["score"] == 100

    degraded = json.loads(json.dumps(HARDENED_WAREHOUSE_BUNDLE))
    degraded["models"].append({"name": "mart_untested", "layer": "gold", "assertions": [], "dependsOn": ["silver_accounts"]})
    degraded_rep = audit_warehouse_transform(degraded)
    assert degraded_rep.score < hardened_rep.score

    bundle_path = tmp_path / "dw.json"
    ledger_path = tmp_path / "ledger.jsonl"
    bundle_path.write_text(json.dumps(HARDENED_WAREHOUSE_BUNDLE), encoding="utf-8")
    assert main(["audit-warehouse", str(bundle_path), "--ledger", str(ledger_path)]) == 0
    assert json.loads(ledger_path.read_text(encoding="utf-8").strip())["score"] == 100
