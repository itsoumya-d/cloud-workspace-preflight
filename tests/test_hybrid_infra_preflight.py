"""Tests for on-premises and multi-cloud hybrid infrastructure preflight validator."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from cloud_preflight.hybrid_infra_preflight import (
    HybridInfraError,
    evaluate_hybrid_infra_suite,
    load_architecture_file,
    main,
    validate_hybrid_architecture,
)


def _valid_arch(**overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "architecture_id": "hybrid-data-cloud-01",
        "environment": "on_prem",
        "cloud_targets": ["on_prem", "aws"],
        "platforms": ["openstack", "kubernetes", "ceph", "spark"],
        "control_plane_nodes": 3,
        "ceph_replication_factor": 3,
        "ceph_failure_domains": 3,
        "storage_encryption_at_rest": True,
        "tls_in_transit": True,
        "network_isolation": True,
        "backup_tested": True,
        "runbook_url": "https://docs.internal.example/runbooks/hybrid-data-cloud-01",
        "python_automation": True,
        "data_nodes": 4,
    }
    base.update(overrides)
    return base


def test_normal_hybrid_architecture_passes_with_digest() -> None:
    res = validate_hybrid_architecture(_valid_arch())
    assert res["approved"] is True
    assert res["failed_ids"] == []
    assert res["passed_checks"] == res["total_checks"]
    assert len(res["manifest_sha256"]) == 64
    assert res["manifest_sha256"] == validate_hybrid_architecture(_valid_arch())["manifest_sha256"]


def test_empty_input_rejected() -> None:
    with pytest.raises(HybridInfraError, match="empty"):
        validate_hybrid_architecture({})


def test_malformed_input_types_and_unknown_platform_rejected() -> None:
    with pytest.raises(HybridInfraError, match="environment"):
        validate_hybrid_architecture(_valid_arch(environment="home_lab"))
    with pytest.raises(HybridInfraError, match="platforms"):
        validate_hybrid_architecture(_valid_arch(platforms=["openstack", "mystery_os"]))
    with pytest.raises(HybridInfraError, match="integer"):
        validate_hybrid_architecture(_valid_arch(control_plane_nodes=2.5))


def test_boundary_odd_quorum_ceph_replication_and_spark_nodes() -> None:
    # Exact minimums pass
    boundary_ok = _valid_arch(control_plane_nodes=3, ceph_replication_factor=3, ceph_failure_domains=3, data_nodes=2)
    assert validate_hybrid_architecture(boundary_ok)["approved"] is True
    # Even quorum (4) and under-replicated Ceph (2) fail closed
    bad = _valid_arch(control_plane_nodes=4, ceph_replication_factor=2, ceph_failure_domains=2, data_nodes=1)
    res = validate_hybrid_architecture(bad)
    assert res["approved"] is False
    for cid in ("control_plane_quorum", "ceph_replication", "data_platform_capacity"):
        assert cid in res["failed_ids"]


def test_missing_or_corrupt_architecture_file_raises_error(tmp_path: Path) -> None:
    with pytest.raises(HybridInfraError, match="missing"):
        load_architecture_file(tmp_path / "missing.json")
    bad = tmp_path / "bad.json"
    bad.write_text("{broken", encoding="utf-8")
    with pytest.raises(HybridInfraError, match="malformed"):
        load_architecture_file(bad)
    arr = tmp_path / "arr.json"
    arr.write_text("[]", encoding="utf-8")
    with pytest.raises(HybridInfraError, match="object"):
        load_architecture_file(arr)


def test_property_check_conservation_and_security_controls() -> None:
    weak = _valid_arch(
        storage_encryption_at_rest=False,
        tls_in_transit=False,
        network_isolation=False,
        backup_tested=False,
        runbook_url="http://insecure.example/runbook",
        python_automation=False,
    )
    res = validate_hybrid_architecture(weak)
    assert res["approved"] is False
    assert res["passed_checks"] + len(res["failed_ids"]) == res["total_checks"]
    for cid in ("storage_encryption", "tls_in_transit", "network_isolation", "backup_tested", "handover_runbook", "iac_automation"):  # noqa: E501
        assert cid in res["failed_ids"]


def test_eval_suite_and_cli_exit_codes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    report = evaluate_hybrid_infra_suite()
    assert report["baseline_caught"] < report["validator_caught"] == report["total_cases"]
    assert main(["--eval"]) == 0
    assert json.loads(capsys.readouterr().out)["validator_caught"] == report["total_cases"]
    weak_file = tmp_path / "weak.json"
    weak_file.write_text(json.dumps(_valid_arch(tls_in_transit=False)), encoding="utf-8")
    assert main(["--manifest", str(weak_file)]) == 2
