"""Tests for GitOps, Kubernetes workload, Terraform state, and database preflight auditing."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from cloud_preflight import (
    PreflightConfigError,
    audit_gitops_infra,
    extract_gitops_infra_spec,
)
from cloud_preflight.bench import (
    FLAWED_GITOPS_BUNDLE,
    HARDENED_GITOPS_BUNDLE,
    run_gitops_benchmark,
)


def test_normal_hardened_gitops_bundle_passes() -> None:
    report = audit_gitops_infra(HARDENED_GITOPS_BUNDLE, target_name="hardened-gitops")
    assert report.passed is True
    assert report.score == 100
    assert report.evaluated_rules_count == 7
    assert report.failed_count == 0
    assert report.critical_failures == 0


def test_empty_gitops_bundle_and_empty_containers_rejected() -> None:
    with pytest.raises(PreflightConfigError) as exc_empty:
        extract_gitops_infra_spec({})
    assert exc_empty.value.code == "EMPTY_SPEC"

    with pytest.raises(PreflightConfigError) as exc_containers:
        audit_gitops_infra({"workload": {"containers": []}})
    assert exc_containers.value.code == "EMPTY_SPEC"


def test_malformed_gitops_bundle_rejected() -> None:
    with pytest.raises(PreflightConfigError) as exc_type:
        extract_gitops_infra_spec(["not-a-dict"])  # type: ignore[arg-type]
    assert exc_type.value.code == "MALFORMED_SPEC"

    with pytest.raises(PreflightConfigError) as exc_container:
        audit_gitops_infra({"workload": {"containers": [{"name": "api"}]}})
    assert exc_container.value.code == "MALFORMED_SPEC"


def test_boundary_mutable_tag_privileged_and_backup_days() -> None:
    c_base = {"name": "worker", "image": "ghcr.io/example/worker:latest", "securityContext": {"privileged": False, "allowPrivilegeEscalation": False}, "resources": {"limits": {"cpu": "500m", "memory": "512Mi"}}}
    rep_latest = audit_gitops_infra({**HARDENED_GITOPS_BUNDLE, "workload": {"replicas": 2, "containers": [c_base]}})
    assert rep_latest.failed_count == 1 and rep_latest.score < 100

    rep_head = audit_gitops_infra({**HARDENED_GITOPS_BUNDLE, "gitops": {"targetRevision": "HEAD", "automatedSelfHeal": True}})
    assert rep_head.failed_count == 1 and rep_head.critical_failures == 0

    rep_bool = audit_gitops_infra({**HARDENED_GITOPS_BUNDLE, "database": {"tlsEnforced": True, "backupRetentionDays": True}})
    assert rep_bool.failed_count == 1


def test_dependency_failure_missing_file_and_pack(tmp_path: Path) -> None:
    with pytest.raises(PreflightConfigError) as exc_pack:
        audit_gitops_infra(HARDENED_GITOPS_BUNDLE, packs_dir=tmp_path / "missing-packs")
    assert exc_pack.value.code == "PACK_NOT_FOUND"

    proc = subprocess.run([sys.executable, "-m", "cloud_preflight.cli", "audit-gitops", str(tmp_path / "missing.json")], capture_output=True, text=True)
    assert proc.returncode == 1
    assert json.loads(proc.stderr)["error"] == "SPEC_NOT_FOUND"


def test_invariant_determinism_and_gitops_benchmark() -> None:
    rep1, rep2 = audit_gitops_infra(HARDENED_GITOPS_BUNDLE), audit_gitops_infra(HARDENED_GITOPS_BUNDLE)
    assert 0 <= rep1.score <= 100 and rep1.score == rep2.score
    assert rep1.passed_count + rep1.failed_count == rep1.evaluated_rules_count
    assert all(f.source_url.startswith("https://") for f in rep1.findings)
    flawed = audit_gitops_infra(FLAWED_GITOPS_BUNDLE)
    assert flawed.passed is False and flawed.critical_failures >= 1 and flawed.score == 0
    bench = run_gitops_benchmark()
    assert bench["before_gitops_controls_caught"] == 0 and bench["after_gitops_controls_caught"] == 7
    assert bench["flawed_gitops_score"] == 0 and bench["hardened_gitops_score"] == 100


def test_cli_audit_gitops_exit_code_2_and_ledger(tmp_path: Path) -> None:
    bundle_path, ledger_path = tmp_path / "flawed-bundle.json", tmp_path / "ledger.jsonl"
    bundle_path.write_text(json.dumps(FLAWED_GITOPS_BUNDLE), encoding="utf-8")
    proc = subprocess.run([sys.executable, "-m", "cloud_preflight.cli", "audit-gitops", str(bundle_path), "--ledger", str(ledger_path)], capture_output=True, text=True)
    assert proc.returncode == 2
    payload = json.loads(proc.stdout)
    assert payload["score"] == 0 and payload["failed_count"] == 7
    assert ledger_path.is_file() and len(ledger_path.read_text(encoding="utf-8").splitlines()) == 1
