"""Tests for Azure AKS container workload readiness extraction and aks_workloads rules."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from cloud_preflight import (
    PreflightConfigError,
    audit_aks_workloads,
    extract_aks_workloads_spec,
)
from cloud_preflight.bench import (
    FLAWED_AKS_WORKLOAD_BUNDLE,
    HARDENED_AKS_WORKLOAD_BUNDLE,
    run_aks_workloads_benchmark,
)


def test_normal_hardened_aks_workload_passes() -> None:
    report = audit_aks_workloads(HARDENED_AKS_WORKLOAD_BUNDLE, target_name="hardened-aks")
    assert report.passed is True
    assert report.score == 100
    assert report.evaluated_rules_count == 6
    assert report.failed_count == 0
    assert report.critical_failures == 0


def test_empty_aks_workload_bundle_rejected() -> None:
    with pytest.raises(PreflightConfigError) as exc_empty:
        extract_aks_workloads_spec({})
    assert exc_empty.value.code == "EMPTY_SPEC"

    empty_deployments = {**HARDENED_AKS_WORKLOAD_BUNDLE, "deployments": []}
    with pytest.raises(PreflightConfigError) as exc_deps:
        audit_aks_workloads(empty_deployments)
    assert exc_deps.value.code == "EMPTY_SPEC"


def test_malformed_aks_workload_bundle_rejected() -> None:
    with pytest.raises(PreflightConfigError) as exc_type:
        extract_aks_workloads_spec(["invalid"])  # type: ignore[arg-type]
    assert exc_type.value.code == "MALFORMED_SPEC"

    bad_deploy = {**HARDENED_AKS_WORKLOAD_BUNDLE, "deployments": [{"name": "api"}]}
    with pytest.raises(PreflightConfigError) as exc_dep:
        audit_aks_workloads(bad_deploy)
    assert exc_dep.value.code == "MALFORMED_SPEC"


def test_boundary_latest_tag_replicas_and_retry_limits() -> None:
    unpinned = json.loads(json.dumps(HARDENED_AKS_WORKLOAD_BUNDLE))
    unpinned["deployments"][0]["containers"][0]["image"] = "myacr.azurecr.io/api-service:latest"
    rep_tag = audit_aks_workloads(unpinned)
    assert rep_tag.critical_failures == 1
    assert rep_tag.passed is False

    single_replica = json.loads(json.dumps(HARDENED_AKS_WORKLOAD_BUNDLE))
    single_replica["deployments"][0]["minReplicas"] = 1
    rep_rep = audit_aks_workloads(single_replica)
    assert rep_rep.failed_count == 1
    assert rep_rep.score == 85

    zero_retry = json.loads(json.dumps(HARDENED_AKS_WORKLOAD_BUNDLE))
    zero_retry["asyncWorkers"][0]["maxRetries"] = 0
    rep_retry = audit_aks_workloads(zero_retry)
    assert rep_retry.failed_count == 1
    assert rep_retry.score == 85

    max_retry_edge = json.loads(json.dumps(HARDENED_AKS_WORKLOAD_BUNDLE))
    max_retry_edge["asyncWorkers"][0]["maxRetries"] = 10
    assert audit_aks_workloads(max_retry_edge).score == 100


def test_dependency_failure_missing_pack_and_cli_file(tmp_path: Path) -> None:
    with pytest.raises(PreflightConfigError) as exc_pack:
        audit_aks_workloads(HARDENED_AKS_WORKLOAD_BUNDLE, packs_dir=tmp_path / "missing-packs")
    assert exc_pack.value.code == "PACK_NOT_FOUND"

    proc = subprocess.run(
        [sys.executable, "-m", "cloud_preflight.cli", "audit-aks-workloads", str(tmp_path / "missing.json")],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 1
    assert json.loads(proc.stderr)["error"] == "SPEC_NOT_FOUND"


def test_invariant_scores_determinism_and_benchmark(tmp_path: Path) -> None:
    rep1 = audit_aks_workloads(HARDENED_AKS_WORKLOAD_BUNDLE)
    rep2 = audit_aks_workloads(HARDENED_AKS_WORKLOAD_BUNDLE)
    assert 0 <= rep1.score <= 100
    assert rep1.passed_count + rep1.failed_count == rep1.evaluated_rules_count == 6
    assert rep1.findings == rep2.findings
    assert all(f.source_url.startswith("https://learn.microsoft.com/") for f in rep1.findings)

    bench = run_aks_workloads_benchmark()
    assert bench["before_aks_controls_caught"] == 0
    assert bench["after_aks_controls_caught"] == 6
    assert bench["total_aks_controls"] == 6
    assert bench["flawed_aks_score"] == 0
    assert bench["hardened_aks_score"] == 100

    bundle_file = tmp_path / "flawed-aks.json"
    bundle_file.write_text(json.dumps(FLAWED_AKS_WORKLOAD_BUNDLE), encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, "-m", "cloud_preflight.cli", "audit-aks-workloads", str(bundle_file)],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 2
    assert json.loads(proc.stdout)["score"] == 0
