"""Kubernetes & GPU AI cluster governance, scheduling, and isolation preflight validator."""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
from typing import Any, Callable, Mapping

_VALID_SCHEDULERS = frozenset({"kueue", "volcano", "slurm", "ray", "default-scheduler-with-quota"})
_VALID_PREEMPTION = frozenset({"reclaim_within_cohort", "priority_queue"})


class GpuGovernanceError(ValueError):
    """Raised when a GPU cluster governance manifest is missing, unreadable, or malformed."""


@dataclass(frozen=True)
class GpuGovernanceReport:
    cluster_id: str
    passed: bool
    score: int
    checked_controls: int
    passed_controls: int
    allocated_gpus: int
    findings: tuple[str, ...]


def _require_bool(spec: Mapping[str, Any], key: str) -> bool:
    if key not in spec or not isinstance(spec[key], bool):
        raise GpuGovernanceError(f"{key} must be a boolean.")
    return spec[key]


def _require_pos_int(spec: Mapping[str, Any], key: str) -> int:
    val = spec.get(key)
    if not isinstance(val, int) or isinstance(val, bool) or val <= 0:
        raise GpuGovernanceError(f"{key} must be a positive integer.")
    return val


def evaluate_gpu_cluster_governance(spec: Mapping[str, Any]) -> GpuGovernanceReport:
    """Validate scheduling, quota isolation, operator readiness, fairness, and DCGM observability."""
    if not isinstance(spec, Mapping) or not spec:
        raise GpuGovernanceError("GPU cluster manifest must be a non-empty JSON object.")

    cluster_id = spec.get("cluster_id")
    if not isinstance(cluster_id, str) or not cluster_id.strip():
        raise GpuGovernanceError("cluster_id must be a non-empty string.")

    scheduler = spec.get("scheduler")
    if not isinstance(scheduler, str):
        raise GpuGovernanceError("scheduler must be a string.")
    preemption = spec.get("preemption_policy")
    if not isinstance(preemption, str):
        raise GpuGovernanceError("preemption_policy must be a string.")

    capacity = _require_pos_int(spec, "cluster_gpu_capacity")
    max_per_tenant = _require_pos_int(spec, "max_gpus_per_tenant")
    isolation = _require_bool(spec, "multi_tenant_isolation_enabled")
    gpu_op = _require_bool(spec, "gpu_operator_enabled")
    rdma = _require_bool(spec, "rdma_enabled")
    net_op = _require_bool(spec, "network_operator_enabled")
    dcgm = _require_bool(spec, "dcgm_metrics_enabled")

    quotas = spec.get("tenant_gpu_quotas")
    if not isinstance(quotas, Mapping) or not quotas:
        raise GpuGovernanceError("tenant_gpu_quotas must be a non-empty mapping of tenant -> int.")
    allocated = 0
    cap_breaches: list[str] = []
    for tenant, q in quotas.items():
        if not isinstance(tenant, str) or not tenant.strip():
            raise GpuGovernanceError("tenant_gpu_quotas contains a blank tenant name.")
        if not isinstance(q, int) or isinstance(q, bool) or q < 0:
            raise GpuGovernanceError(f"tenant_gpu_quotas.{tenant} must be a non-negative integer.")
        allocated += q
        if q > max_per_tenant:
            cap_breaches.append(f"{tenant}({q}>{max_per_tenant})")

    findings: list[str] = []
    controls = 0
    passed = 0

    def check(ok: bool, msg: str) -> None:
        nonlocal controls, passed
        controls += 1
        if ok:
            passed += 1
        else:
            findings.append(msg)

    check(scheduler in _VALID_SCHEDULERS, f"Unsupported scheduler '{scheduler}'. Use one of {sorted(_VALID_SCHEDULERS)}.")
    check(isolation, "multi_tenant_isolation_enabled is false: enable Namespace ResourceQuota, LimitRange, and NetworkPolicy.")
    check(allocated <= capacity, f"GPU overcommit: allocated {allocated} > cluster_gpu_capacity {capacity}.")
    check(not cap_breaches, f"Tenant GPU cap exceeded: {', '.join(cap_breaches)}.")
    check(gpu_op, "gpu_operator_enabled is false: install Kubernetes GPU Operator for device plugins and MIG.")
    check((not rdma) or net_op, "rdma_enabled is true without network_operator_enabled: enable NVIDIA Network Operator.")
    check(preemption in _VALID_PREEMPTION, f"Invalid preemption_policy '{preemption}'. Use one of {sorted(_VALID_PREEMPTION)}.")
    check(dcgm, "dcgm_metrics_enabled is false: export DCGM GPU utilization and XID error metrics.")

    score = int(round((passed / controls) * 100))
    return GpuGovernanceReport(
        cluster_id=cluster_id.strip(),
        passed=not findings,
        score=score,
        checked_controls=controls,
        passed_controls=passed,
        allocated_gpus=allocated,
        findings=tuple(findings),
    )


def evaluate_gpu_cluster_file(
    path: Path | str,
    reader: Callable[[Path], str] | None = None,
) -> GpuGovernanceReport:
    """Load and validate a GPU cluster governance JSON manifest from disk or an injected reader."""
    p = Path(path)
    read_fn = reader if reader is not None else (lambda target: target.read_text(encoding="utf-8"))
    try:
        raw = read_fn(p)
    except FileNotFoundError as exc:
        raise GpuGovernanceError(f"GPU cluster manifest not found: {p}") from exc
    except Exception as exc:
        raise GpuGovernanceError(f"Failed to read GPU cluster manifest '{p}': {exc}") from exc
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise GpuGovernanceError(f"Malformed JSON in '{p}': {exc}") from exc
    return evaluate_gpu_cluster_governance(parsed)


def run_gpu_governance_eval() -> dict[str, int]:
    """Run a 12-case deterministic suite comparing capacity-only check vs governance gate."""
    def base(**kw: Any) -> dict[str, Any]:
        d: dict[str, Any] = {
            "cluster_id": "eval-cluster",
            "scheduler": "kueue",
            "cluster_gpu_capacity": 64,
            "tenant_gpu_quotas": {"train": 32, "serve": 24},
            "max_gpus_per_tenant": 40,
            "multi_tenant_isolation_enabled": True,
            "gpu_operator_enabled": True,
            "rdma_enabled": True,
            "network_operator_enabled": True,
            "preemption_policy": "reclaim_within_cohort",
            "dcgm_metrics_enabled": True,
        }
        d.update(kw)
        return d

    cases = [
        (base(), True),
        (base(scheduler="volcano", rdma_enabled=False, network_operator_enabled=False), True),
        (base(scheduler="slurm", preemption_policy="priority_queue"), True),
        (base(tenant_gpu_quotas={"train": 32, "serve": 32}, max_gpus_per_tenant=32), True),
        (base(scheduler="ad-hoc-cron"), False),
        (base(multi_tenant_isolation_enabled=False), False),
        (base(tenant_gpu_quotas={"train": 40, "serve": 32}), False),
        (base(tenant_gpu_quotas={"train": 48, "serve": 8}, max_gpus_per_tenant=40), False),
        (base(gpu_operator_enabled=False), False),
        (base(rdma_enabled=True, network_operator_enabled=False), False),
        (base(preemption_policy="none"), False),
        (base(dcgm_metrics_enabled=False), False),
    ]
    naive_ok = sum(1 for spec, exp in cases if (int(spec["cluster_gpu_capacity"]) > 0) == exp)
    gate_ok = sum(1 for spec, exp in cases if evaluate_gpu_cluster_governance(spec).passed == exp)
    return {"total": len(cases), "naive_correct": naive_ok, "gate_correct": gate_ok}


if __name__ == "__main__":
    print(json.dumps(run_gpu_governance_eval()))
