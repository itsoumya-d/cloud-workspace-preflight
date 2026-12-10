"""Tests for cloud architecture governance, FinOps, migration wave, and DR preflight."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from cloud_preflight import (
    PreflightConfigError,
    audit_cloud_governance,
    extract_cloud_governance_spec,
)
from cloud_preflight.bench import (
    FLAWED_CLOUD_GOVERNANCE_BUNDLE,
    HARDENED_CLOUD_GOVERNANCE_BUNDLE,
    run_cloud_governance_benchmark,
)


def test_normal_hardened_cloud_governance_passes() -> None:
    report = audit_cloud_governance(HARDENED_CLOUD_GOVERNANCE_BUNDLE, target_name="hardened-cgov")
    assert report.passed is True
    assert report.score == 100
    assert report.evaluated_rules_count == 6
    assert report.failed_count == 0
    assert report.critical_failures == 0


def test_empty_cloud_governance_bundle_rejected() -> None:
    with pytest.raises(PreflightConfigError) as exc_empty:
        extract_cloud_governance_spec({})
    assert exc_empty.value.code == "EMPTY_SPEC"


def test_malformed_cloud_governance_bundle_rejected() -> None:
    with pytest.raises(PreflightConfigError) as exc_root:
        extract_cloud_governance_spec(["invalid"])  # type: ignore[arg-type]
    assert exc_root.value.code == "MALFORMED_SPEC"

    with pytest.raises(PreflightConfigError) as exc_tags:
        audit_cloud_governance({**HARDENED_CLOUD_GOVERNANCE_BUNDLE, "finops": {**HARDENED_CLOUD_GOVERNANCE_BUNDLE["finops"], "requiredTags": "owner"}})
    assert exc_tags.value.code == "MALFORMED_SPEC"


def test_boundary_finops_rpo_dr_drill_and_slo_thresholds() -> None:
    over_budget = {**HARDENED_CLOUD_GOVERNANCE_BUNDLE, "finops": {**HARDENED_CLOUD_GOVERNANCE_BUNDLE["finops"], "alertThresholdPct": 100.1}}
    assert audit_cloud_governance(over_budget).failed_count == 1

    bad_rpo = {**HARDENED_CLOUD_GOVERNANCE_BUNDLE, "migration": {**HARDENED_CLOUD_GOVERNANCE_BUNDLE["migration"], "rtoMinutes": 30, "rpoMinutes": 45}}
    assert audit_cloud_governance(bad_rpo).failed_count == 1

    stale_drill = {**HARDENED_CLOUD_GOVERNANCE_BUNDLE, "resilience": {**HARDENED_CLOUD_GOVERNANCE_BUNDLE["resilience"], "lastDrDrillDays": 181}}
    assert audit_cloud_governance(stale_drill).failed_count == 1

    exact_edge = {
        **HARDENED_CLOUD_GOVERNANCE_BUNDLE,
        "finops": {**HARDENED_CLOUD_GOVERNANCE_BUNDLE["finops"], "alertThresholdPct": 50},
        "migration": {**HARDENED_CLOUD_GOVERNANCE_BUNDLE["migration"], "rtoMinutes": 30, "rpoMinutes": 30},
        "resilience": {**HARDENED_CLOUD_GOVERNANCE_BUNDLE["resilience"], "lastDrDrillDays": 180},
        "operations": {**HARDENED_CLOUD_GOVERNANCE_BUNDLE["operations"], "sloTargetPct": 99.0, "logRetentionDays": 90},
    }
    assert audit_cloud_governance(exact_edge).passed is True


def test_dependency_failure_missing_pack_and_cli_file(tmp_path: Path) -> None:
    with pytest.raises(PreflightConfigError) as exc_pack:
        audit_cloud_governance(HARDENED_CLOUD_GOVERNANCE_BUNDLE, packs_dir=tmp_path / "missing-packs")
    assert exc_pack.value.code == "PACK_NOT_FOUND"

    proc = subprocess.run([sys.executable, "-m", "cloud_preflight.cli", "audit-cloud-governance", str(tmp_path / "missing.json")], capture_output=True, text=True)
    assert proc.returncode == 1
    assert json.loads(proc.stderr)["error"] == "SPEC_NOT_FOUND"


def test_invariant_determinism_counts_bounds_and_benchmark() -> None:
    r1 = audit_cloud_governance(HARDENED_CLOUD_GOVERNANCE_BUNDLE)
    r2 = audit_cloud_governance(HARDENED_CLOUD_GOVERNANCE_BUNDLE)
    assert 0 <= r1.score <= 100 and r1.score == r2.score
    assert r1.passed_count + r1.failed_count == r1.evaluated_rules_count
    assert all(f.source_url.startswith("https://") for f in r1.findings)

    flawed = audit_cloud_governance(FLAWED_CLOUD_GOVERNANCE_BUNDLE)
    assert flawed.passed is False and flawed.critical_failures == 2 and flawed.score == 0

    bench = run_cloud_governance_benchmark()
    assert bench["before_cloud_gov_controls_caught"] == 0
    assert bench["after_cloud_gov_controls_caught"] == 6
    assert bench["flawed_cloud_gov_score"] == 0 and bench["hardened_cloud_gov_score"] == 100


def test_cli_audit_cloud_governance_exit_code_2_and_ledger(tmp_path: Path) -> None:
    bundle, ledger = tmp_path / "flawed-cgov.json", tmp_path / "cgov-ledger.jsonl"
    bundle.write_text(json.dumps(FLAWED_CLOUD_GOVERNANCE_BUNDLE), encoding="utf-8")
    proc = subprocess.run([sys.executable, "-m", "cloud_preflight.cli", "audit-cloud-governance", str(bundle), "--ledger", str(ledger)], capture_output=True, text=True)
    assert proc.returncode == 2
    payload = json.loads(proc.stdout)
    assert payload["score"] == 0 and payload["failed_count"] == 6
    assert ledger.is_file() and len(ledger.read_text(encoding="utf-8").splitlines()) == 1
