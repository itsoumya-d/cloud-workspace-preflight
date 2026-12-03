"""Test suite for cloud-workspace-preflight."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

from cloud_preflight import (
    PreflightConfigError,
    audit_workspace,
    load_rule_pack,
    load_workspace_spec,
)
from cloud_preflight.bench import BASELINE_FLAWED_WORKSPACE, COMPLIANT_WORKSPACE, run_benchmark


def test_normal_compliant_and_flawed_multicloud_audit() -> None:
    compliant = audit_workspace(COMPLIANT_WORKSPACE, ["aws", "gcp", "azure", "k8s"])
    assert compliant.passed is True
    assert compliant.score == 100
    assert compliant.failed_count == 0
    assert compliant.critical_failures == 0

    flawed = audit_workspace(BASELINE_FLAWED_WORKSPACE, ["aws", "gcp", "azure", "k8s"])
    assert flawed.passed is False
    assert flawed.score == 0
    assert flawed.failed_count == 10
    assert flawed.critical_failures == 6


def test_empty_inputs_rejected() -> None:
    with pytest.raises(PreflightConfigError) as exc_spec:
        audit_workspace({}, ["aws"])
    assert exc_spec.value.code == "EMPTY_SPEC"

    with pytest.raises(PreflightConfigError) as exc_packs:
        audit_workspace(COMPLIANT_WORKSPACE, [])
    assert exc_packs.value.code == "INVALID_INPUT"


def test_malformed_manifest_and_pack_rejected(tmp_path: Path) -> None:
    bad_json = tmp_path / "broken.json"
    bad_json.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(PreflightConfigError) as exc_manifest:
        load_workspace_spec(bad_json)
    assert exc_manifest.value.code == "MALFORMED_SPEC"

    bad_pack_dir = tmp_path / "packs" / "broken"
    bad_pack_dir.mkdir(parents=True)
    (bad_pack_dir / "rules.json").write_text('{"pack": "broken", "rules": [{"id": "X", "kind": "unknown"}]}', encoding="utf-8")
    with pytest.raises(PreflightConfigError) as exc_pack:
        load_rule_pack("broken", packs_dir=tmp_path / "packs")
    assert exc_pack.value.code == "MALFORMED_PACK"


def test_boundary_cpu_limit_and_min_score() -> None:
    zero_cpu = {**COMPLIANT_WORKSPACE, "cpu_limit_millicores": 0}
    rep_zero = audit_workspace(zero_cpu, ["k8s"])
    assert rep_zero.failed_count == 1
    assert rep_zero.score == 73
    assert rep_zero.passed is False
    assert audit_workspace(zero_cpu, ["k8s"], min_score=73).passed is True

    one_cpu = {**COMPLIANT_WORKSPACE, "cpu_limit_millicores": 1}
    rep_one = audit_workspace(one_cpu, ["k8s"], min_score=100)
    assert rep_one.passed is True


def test_dependency_failure_missing_pack_and_manifest(tmp_path: Path) -> None:
    with pytest.raises(PreflightConfigError) as exc_pack:
        audit_workspace(COMPLIANT_WORKSPACE, ["unknown-cloud"])
    assert exc_pack.value.code == "PACK_NOT_FOUND"

    with pytest.raises(PreflightConfigError) as exc_file:
        load_workspace_spec(tmp_path / "does_not_exist.json")
    assert exc_file.value.code == "SPEC_NOT_FOUND"


def test_property_score_bounds_and_rule_conservation() -> None:
    for sample in (COMPLIANT_WORKSPACE, BASELINE_FLAWED_WORKSPACE, {"ebs_encrypted": True, "iam_actions": ["s3:GetObject"]}):
        rep1 = audit_workspace(sample, ["aws", "gcp", "azure", "k8s"])
        rep2 = audit_workspace(sample, ["aws", "gcp", "azure", "k8s"])
        assert 0 <= rep1.score <= 100
        assert rep1.passed_count + rep1.failed_count == rep1.evaluated_rules_count
        assert rep1.findings == rep2.findings
        assert rep1.score == rep2.score


def test_cli_exit_codes_and_ledger_persistence(tmp_path: Path) -> None:
    manifest = tmp_path / "workspace.json"
    ledger = tmp_path / "audit.jsonl"
    manifest.write_text(json.dumps(BASELINE_FLAWED_WORKSPACE), encoding="utf-8")

    proc_fail = subprocess.run(
        [sys.executable, "-m", "cloud_preflight.cli", "audit", str(manifest), "--pack", "aws", "--pack", "k8s", "--ledger", str(ledger)],
        capture_output=True,
        text=True,
    )
    assert proc_fail.returncode == 2
    assert ledger.is_file()
    entries = [json.loads(line) for line in ledger.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(entries) == 1
    assert entries[0]["failed_count"] == 6

    bench = run_benchmark()
    assert bench["baseline_without_preflight_caught"] == 0
    assert bench["after_preflight_caught"] == 10
