"""Tests for container runtime, CI/CD workflow, Kubernetes/Helm, and IaC platform preflight."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from cloud_preflight import (
    PreflightConfigError,
    audit_platform_pipeline,
    audit_platform_pipeline_file,
    evaluate_platform_pipeline_suite,
    extract_platform_pipeline_spec,
)

HARDENED_PLATFORM: dict[str, Any] = {
    "container": {"privileged": False, "runAsNonRoot": True, "readOnlyRootFilesystem": True, "imageRef": "ghcr.io/org/svc:1.4.2", "memoryLimitMiB": 512},
    "cicd": {"actionsPinnedToSha": True, "permissionsReadOnlyDefault": True, "oidcFederatedAuth": True, "timeoutMinutes": 20},
    "k8s": {"podDisruptionBudgetMinAvailable": 1, "livenessAndReadinessProbes": True, "helmChartVersion": "2.3.0", "resourceLimitRatio": 2},
    "automation": {"ansibleCheckModeSafe": True, "iacRemoteStateLocking": True, "driftScheduleHours": 6},
    "observability": {"metricsExportEnabled": True, "structuredContainerLogs": True, "alertRoutingConfigured": True, "onCallRunbookUrl": "https://runbooks.example/platform"},
}

FLAWED_PLATFORM: dict[str, Any] = {
    "container": {"privileged": True, "runAsNonRoot": False, "readOnlyRootFilesystem": False, "imageRef": "repo/svc:latest", "memoryLimitMiB": 32},
    "cicd": {"actionsPinnedToSha": False, "permissionsReadOnlyDefault": False, "oidcFederatedAuth": False, "timeoutMinutes": 120},
    "k8s": {"podDisruptionBudgetMinAvailable": 0, "livenessAndReadinessProbes": False, "helmChartVersion": "latest", "resourceLimitRatio": 8},
    "automation": {"ansibleCheckModeSafe": False, "iacRemoteStateLocking": False, "driftScheduleHours": 72},
    "observability": {"metricsExportEnabled": False, "structuredContainerLogs": False, "alertRoutingConfigured": False, "onCallRunbookUrl": "http://insecure.local"},
}


def test_normal_hardened_platform_bundle_and_cli_passes(tmp_path: Path) -> None:
    report = audit_platform_pipeline(HARDENED_PLATFORM, target_name="hardened-plat")
    assert report.passed is True
    assert report.score == 100
    assert report.evaluated_rules_count == 5

    bundle = tmp_path / "plat.json"
    ledger = tmp_path / "plat-ledger.jsonl"
    bundle.write_text(json.dumps(HARDENED_PLATFORM), encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, "-m", "cloud_preflight.cli", "audit-platform-pipeline", str(bundle), "--ledger", str(ledger)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    assert json.loads(proc.stdout)["score"] == 100
    assert ledger.is_file()


def test_empty_platform_bundle_rejected() -> None:
    with pytest.raises(PreflightConfigError) as exc_info:
        extract_platform_pipeline_spec({})
    assert exc_info.value.code == "EMPTY_SPEC"


def test_malformed_platform_bundle_and_bool_int_rejected() -> None:
    with pytest.raises(PreflightConfigError) as exc_root:
        extract_platform_pipeline_spec(["bad-root"])  # type: ignore[arg-type]
    assert exc_root.value.code == "MALFORMED_SPEC"

    bad_bool = {**HARDENED_PLATFORM, "cicd": {**HARDENED_PLATFORM["cicd"], "timeoutMinutes": True}}
    with pytest.raises(PreflightConfigError) as exc_bool:
        audit_platform_pipeline(bad_bool)
    assert exc_bool.value.code == "MALFORMED_SPEC"


def test_boundary_values_for_memory_timeout_pdb_and_drift() -> None:
    edge_pass = {
        "container": {"privileged": False, "runAsNonRoot": True, "readOnlyRootFilesystem": True, "imageRef": "ghcr.io/org/svc@sha256:abc123", "memoryLimitMiB": 64},
        "cicd": {"actionsPinnedToSha": True, "permissionsReadOnlyDefault": True, "oidcFederatedAuth": True, "timeoutMinutes": 60},
        "k8s": {"podDisruptionBudgetMinAvailable": 1, "livenessAndReadinessProbes": True, "helmChartVersion": "1.0.0", "resourceLimitRatio": 4},
        "automation": {"ansibleCheckModeSafe": True, "iacRemoteStateLocking": True, "driftScheduleHours": 24},
        "observability": {"metricsExportEnabled": True, "structuredContainerLogs": True, "alertRoutingConfigured": True, "onCallRunbookUrl": "https://runbooks.example/plat"},
    }
    assert audit_platform_pipeline(edge_pass).failed_count == 0

    below_mem = {**edge_pass, "container": {**edge_pass["container"], "memoryLimitMiB": 63}}
    over_timeout = {**edge_pass, "cicd": {**edge_pass["cicd"], "timeoutMinutes": 61}}
    over_drift = {**edge_pass, "automation": {**edge_pass["automation"], "driftScheduleHours": 25}}
    assert audit_platform_pipeline(below_mem).failed_count == 1
    assert audit_platform_pipeline(over_timeout).failed_count == 1
    assert audit_platform_pipeline(over_drift).failed_count == 1


def test_missing_file_or_pack_raises_clear_error(tmp_path: Path) -> None:
    with pytest.raises(PreflightConfigError) as exc_file:
        audit_platform_pipeline_file(tmp_path / "missing.json")
    assert exc_file.value.code == "SPEC_NOT_FOUND"

    with pytest.raises(PreflightConfigError) as exc_pack:
        audit_platform_pipeline(HARDENED_PLATFORM, packs=["missing_pack"])
    assert exc_pack.value.code == "PACK_NOT_FOUND"


def test_property_flawed_scores_strictly_below_hardened_and_url_redacted() -> None:
    cases = {
        "hardened": HARDENED_PLATFORM,
        "flawed": FLAWED_PLATFORM,
        "privileged_container": {**HARDENED_PLATFORM, "container": {**HARDENED_PLATFORM["container"], "privileged": True}},
        "unpinned_actions": {**HARDENED_PLATFORM, "cicd": {**HARDENED_PLATFORM["cicd"], "actionsPinnedToSha": False}},
        "no_pdb": {**HARDENED_PLATFORM, "k8s": {**HARDENED_PLATFORM["k8s"], "podDisruptionBudgetMinAvailable": 0}},
        "no_lock": {**HARDENED_PLATFORM, "automation": {**HARDENED_PLATFORM["automation"], "iacRemoteStateLocking": False}},
    }
    summary = evaluate_platform_pipeline_suite(cases)
    assert summary["total_cases"] == 6
    assert summary["hardened_score"] == 100
    assert summary["flawed_score"] == 0
    assert summary["min_degraded_score"] < summary["hardened_score"]
    spec = extract_platform_pipeline_spec({
        **HARDENED_PLATFORM,
        "observability": {**HARDENED_PLATFORM["observability"], "onCallRunbookUrl": "https://runbooks.example/oncall?token=secret-999"},
    })
    assert "secret-999" not in spec["redacted_runbook_url"]
