"""Tests for Azure ARM/Bicep deployment manifest extraction and azure_deploy preflight rules."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from cloud_preflight import (
    PreflightConfigError,
    audit_azure_deployment,
    extract_arm_deployment_spec,
)
from cloud_preflight.bench import FLAWED_ARM_TEMPLATE, HARDENED_ARM_TEMPLATE, run_azure_benchmark


def test_normal_hardened_arm_deployment_passes() -> None:
    report = audit_azure_deployment(HARDENED_ARM_TEMPLATE, target_name="hardened-azure")
    assert report.passed is True
    assert report.score == 100
    assert report.evaluated_rules_count == 6
    assert report.failed_count == 0
    assert report.critical_failures == 0


def test_empty_arm_template_rejected() -> None:
    with pytest.raises(PreflightConfigError) as exc_empty:
        extract_arm_deployment_spec({})
    assert exc_empty.value.code == "EMPTY_SPEC"

    with pytest.raises(PreflightConfigError) as exc_res:
        audit_azure_deployment({"resources": []})
    assert exc_res.value.code == "EMPTY_SPEC"


def test_malformed_arm_template_rejected() -> None:
    with pytest.raises(PreflightConfigError) as exc_type:
        extract_arm_deployment_spec(["not-a-dict"])  # type: ignore[arg-type]
    assert exc_type.value.code == "MALFORMED_SPEC"

    with pytest.raises(PreflightConfigError) as exc_item:
        audit_azure_deployment({"resources": [{"properties": {}}]})
    assert exc_item.value.code == "MALFORMED_SPEC"


def test_boundary_tls_version_and_retention_days() -> None:
    tls_11 = {
        "resources": [
            {
                "type": "Microsoft.Storage/storageAccounts",
                "properties": {
                    "supportsHttpsTrafficOnly": True,
                    "allowBlobPublicAccess": False,
                    "minimumTlsVersion": "TLS1_1",
                },
            },
            {
                "type": "Microsoft.Web/sites",
                "identity": {"type": "SystemAssigned"},
                "properties": {"httpsOnly": True, "siteConfig": {"minTlsVersion": "1.2"}},
            },
            {"type": "Microsoft.KeyVault/vaults", "properties": {"enableRbacAuthorization": True}},
        ],
        "diagnosticRetentionDays": 30,
    }
    rep_tls11 = audit_azure_deployment(tls_11)
    assert rep_tls11.critical_failures == 1
    assert rep_tls11.passed is False

    zero_ret = {**HARDENED_ARM_TEMPLATE, "diagnosticRetentionDays": 0}
    rep_zero = audit_azure_deployment(zero_ret)
    assert rep_zero.failed_count == 1
    assert rep_zero.passed is True

    one_ret = {**HARDENED_ARM_TEMPLATE, "diagnosticRetentionDays": 1}
    assert audit_azure_deployment(one_ret).score == 100


def test_dependency_failure_missing_file_and_pack(tmp_path: Path) -> None:
    with pytest.raises(PreflightConfigError) as exc_pack:
        audit_azure_deployment(HARDENED_ARM_TEMPLATE, packs_dir=tmp_path / "missing-packs")
    assert exc_pack.value.code == "PACK_NOT_FOUND"

    proc = subprocess.run(
        [sys.executable, "-m", "cloud_preflight.cli", "audit-azure", str(tmp_path / "missing.json")],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 1
    err = json.loads(proc.stderr)
    assert err["error"] == "SPEC_NOT_FOUND"


def test_invariant_scores_source_urls_and_azure_benchmark() -> None:
    rep1 = audit_azure_deployment(HARDENED_ARM_TEMPLATE)
    rep2 = audit_azure_deployment(HARDENED_ARM_TEMPLATE)
    assert 0 <= rep1.score <= 100
    assert rep1.passed_count + rep1.failed_count == rep1.evaluated_rules_count == 6
    assert rep1.findings == rep2.findings
    assert all(f.source_url.startswith("https://learn.microsoft.com/") for f in rep1.findings)

    bench = run_azure_benchmark()
    assert bench["before_azure_controls_caught"] == 0
    assert bench["after_azure_controls_caught"] == 6
    assert bench["total_azure_controls"] == 6
    assert bench["flawed_azure_score"] == 0
    assert bench["hardened_azure_score"] == 100


def test_cli_audit_azure_exit_code_2_and_ledger(tmp_path: Path) -> None:
    arm_file = tmp_path / "flawed-arm.json"
    ledger = tmp_path / "ledger.jsonl"
    arm_file.write_text(json.dumps(FLAWED_ARM_TEMPLATE), encoding="utf-8")

    proc = subprocess.run(
        [sys.executable, "-m", "cloud_preflight.cli", "audit-azure", str(arm_file), "--ledger", str(ledger)],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 2
    payload = json.loads(proc.stdout)
    assert payload["failed_count"] == 6
    assert ledger.is_file()
