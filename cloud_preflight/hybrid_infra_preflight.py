"""Preflight validator for on-premises and multi-cloud architectures (OpenStack, Kubernetes, Ceph, Spark, Hadoop)."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

VALID_ENVIRONMENTS = ("on_prem", "public_cloud", "hybrid")
VALID_PLATFORMS = ("openstack", "kubernetes", "ceph", "hadoop", "spark")
VALID_TARGETS = ("on_prem", "aws", "azure", "gcp")


class HybridInfraError(ValueError):
    """Raised when a hybrid cloud architecture manifest or file is missing or malformed."""


def _req_pos_int(manifest: Dict[str, Any], key: str) -> int:
    val = manifest.get(key)
    if isinstance(val, bool) or not isinstance(val, int) or val < 0:
        raise HybridInfraError(f"field '{key}' must be a non-negative integer")
    return val


def _manifest_digest(manifest: Dict[str, Any]) -> str:
    canonical = json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def validate_hybrid_architecture(manifest: Dict[str, Any]) -> Dict[str, Any]:
    """Validates an on-premises or multi-cloud architecture manifest against 9 operational controls."""
    if not isinstance(manifest, dict) or not manifest:
        raise HybridInfraError("architecture manifest must be a non-empty dict")
    arch_id = str(manifest.get("architecture_id", "")).strip()
    if not arch_id:
        raise HybridInfraError("architecture_id must be non-empty")
    env = manifest.get("environment")
    if env not in VALID_ENVIRONMENTS:
        raise HybridInfraError(f"environment must be one of {VALID_ENVIRONMENTS}, got {env!r}")

    platforms = manifest.get("platforms")
    if not isinstance(platforms, list) or not platforms or any(p not in VALID_PLATFORMS for p in platforms):
        raise HybridInfraError(f"platforms must be a non-empty list drawn from {VALID_PLATFORMS}")
    targets = manifest.get("cloud_targets")
    if not isinstance(targets, list) or not targets or any(t not in VALID_TARGETS for t in targets):
        raise HybridInfraError(f"cloud_targets must be a non-empty list drawn from {VALID_TARGETS}")

    cp_nodes = _req_pos_int(manifest, "control_plane_nodes")
    ceph_rf = _req_pos_int(manifest, "ceph_replication_factor")
    ceph_fd = _req_pos_int(manifest, "ceph_failure_domains")
    data_nodes = _req_pos_int(manifest, "data_nodes")

    findings: List[Dict[str, str]] = []
    if cp_nodes < 3 or cp_nodes % 2 == 0:
        findings.append({"control_id": "control_plane_quorum", "message": "control_plane_nodes must be odd and >= 3"})
    if "ceph" in platforms and (ceph_rf < 3 or ceph_fd < 3):
        findings.append({"control_id": "ceph_replication", "message": "Ceph requires replication_factor >= 3 and failure_domains >= 3"})  # noqa: E501
    if any(p in platforms for p in ("hadoop", "spark")) and data_nodes < 2:
        findings.append({"control_id": "data_platform_capacity", "message": "Hadoop/Spark workloads require data_nodes >= 2"})  # noqa: E501
    if manifest.get("storage_encryption_at_rest") is not True:
        findings.append({"control_id": "storage_encryption", "message": "storage_encryption_at_rest must be true"})
    if manifest.get("tls_in_transit") is not True:
        findings.append({"control_id": "tls_in_transit", "message": "tls_in_transit must be true"})
    if manifest.get("network_isolation") is not True:
        findings.append({"control_id": "network_isolation", "message": "network_isolation must be true"})
    if manifest.get("backup_tested") is not True:
        findings.append({"control_id": "backup_tested", "message": "backup_tested must be true before handover"})
    runbook = str(manifest.get("runbook_url", "")).strip()
    if not runbook.startswith("https://"):
        findings.append({"control_id": "handover_runbook", "message": "runbook_url must be an https:// link"})
    if manifest.get("python_automation") is not True:
        findings.append({"control_id": "iac_automation", "message": "python_automation must be enabled"})

    total_checks = 9
    failed_ids = [f["control_id"] for f in findings]
    return {
        "architecture_id": arch_id,
        "environment": env,
        "cloud_targets": list(targets),
        "platforms": list(platforms),
        "approved": not findings,
        "total_checks": total_checks,
        "passed_checks": total_checks - len(failed_ids),
        "failed_ids": failed_ids,
        "findings": findings,
        "manifest_sha256": _manifest_digest(manifest),
    }


def load_architecture_file(path: Path) -> Dict[str, Any]:
    if not path.exists():
        raise HybridInfraError(f"missing architecture file: {path}")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise HybridInfraError(f"malformed JSON in {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise HybridInfraError("architecture file root must be a JSON object")
    return raw


def _base_arch(**overrides: Any) -> Dict[str, Any]:
    m: Dict[str, Any] = {
        "architecture_id": "eval-arch",
        "environment": "hybrid",
        "cloud_targets": ["on_prem", "aws", "gcp"],
        "platforms": ["openstack", "kubernetes", "ceph", "hadoop", "spark"],
        "control_plane_nodes": 3,
        "ceph_replication_factor": 3,
        "ceph_failure_domains": 3,
        "storage_encryption_at_rest": True,
        "tls_in_transit": True,
        "network_isolation": True,
        "backup_tested": True,
        "runbook_url": "https://docs.internal.example/runbooks/eval-arch",
        "python_automation": True,
        "data_nodes": 3,
    }
    m.update(overrides)
    return m


def evaluate_hybrid_infra_suite() -> Dict[str, Any]:
    cases = [
        (_base_arch(), True),
        (_base_arch(environment="on_prem", cloud_targets=["on_prem"], platforms=["openstack", "ceph"], data_nodes=0), True),  # noqa: E501
        (_base_arch(environment="public_cloud", cloud_targets=["azure"], platforms=["kubernetes", "spark"], ceph_replication_factor=0, ceph_failure_domains=0), True),  # noqa: E501
        (_base_arch(control_plane_nodes=5, data_nodes=6), True),
        (_base_arch(control_plane_nodes=2), False),
        (_base_arch(control_plane_nodes=4), False),
        (_base_arch(ceph_replication_factor=2), False),
        (_base_arch(data_nodes=1), False),
        (_base_arch(storage_encryption_at_rest=False), False),
        (_base_arch(tls_in_transit=False), False),
        (_base_arch(backup_tested=False), False),
        (_base_arch(runbook_url="http://docs.internal/insecure"), False),
    ]
    baseline_caught = validator_caught = 0
    for arch, want_ok in cases:
        # Baseline only checks non-empty platforms and control_plane_nodes >= 1
        base_ok = bool(arch.get("platforms")) and int(arch.get("control_plane_nodes", 0)) >= 1
        if base_ok == want_ok:
            baseline_caught += 1
        if validate_hybrid_architecture(arch)["approved"] == want_ok:
            validator_caught += 1
    return {"total_cases": len(cases), "baseline_caught": baseline_caught, "validator_caught": validator_caught}


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Hybrid on-prem & public-cloud architecture preflight validator")
    parser.add_argument("--eval", action="store_true", help="Run fixed 12-case architecture preflight suite")
    parser.add_argument("--manifest", type=Path, help="Validate a JSON architecture manifest (exit 2 if blocked)")
    args = parser.parse_args(argv)
    if args.eval:
        print(json.dumps(evaluate_hybrid_infra_suite(), indent=2, sort_keys=True))
        return 0
    if args.manifest:
        res = validate_hybrid_architecture(load_architecture_file(args.manifest))
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0 if res["approved"] else 2
    parser.error("pass --eval or --manifest <path>")
    return 2


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
