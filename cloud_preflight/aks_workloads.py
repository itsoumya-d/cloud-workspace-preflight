"""Azure Kubernetes Service (AKS) & Docker workload readiness extraction and auditing."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .preflight import PreflightConfigError, PreflightReport, audit_workspace


def _pinned_image_ok(image: Any) -> bool:
    if not isinstance(image, str):
        return False
    ref = image.strip()
    if not ref or ref.endswith(":latest"):
        return False
    if "@sha256:" in ref:
        return len(ref.split("@sha256:", 1)[1]) >= 16
    last_segment = ref.rsplit("/", 1)[-1]
    return ":" in last_segment and bool(last_segment.split(":", 1)[1].strip())


def _non_empty_dict(obj: Any) -> dict[str, Any]:
    return obj if isinstance(obj, dict) else {}


def _deployment_checks(dep: dict[str, Any]) -> tuple[bool, bool, bool]:
    containers = dep.get("containers")
    if not isinstance(containers, list) or len(containers) == 0:
        raise PreflightConfigError("MALFORMED_SPEC", "Each AKS deployment must define a non-empty 'containers' list")

    imm_ok = True
    probe_res_ok = True
    for ctr in containers:
        if not isinstance(ctr, dict):
            raise PreflightConfigError("MALFORMED_SPEC", "Each container entry must be a JSON object")
        sec = _non_empty_dict(ctr.get("securityContext"))
        res = _non_empty_dict(ctr.get("resources"))
        req = _non_empty_dict(res.get("requests"))
        lim = _non_empty_dict(res.get("limits"))
        imm_ok = imm_ok and (
            _pinned_image_ok(ctr.get("image"))
            and sec.get("runAsNonRoot") is True
            and sec.get("allowPrivilegeEscalation") is False
        )
        probe_res_ok = probe_res_ok and (
            ctr.get("readinessProbe") is True
            and ctr.get("livenessProbe") is True
            and bool(req.get("cpu"))
            and bool(req.get("memory"))
            and bool(lim.get("cpu"))
            and bool(lim.get("memory"))
        )

    min_rep = dep.get("minReplicas", 0)
    zones = dep.get("availabilityZones", 0)
    pdb = _non_empty_dict(dep.get("podDisruptionBudget"))
    ha_ok = (
        isinstance(min_rep, int) and not isinstance(min_rep, bool) and min_rep >= 2
        and isinstance(zones, int) and not isinstance(zones, bool) and zones >= 2
        and isinstance(pdb.get("minAvailable"), int) and pdb["minAvailable"] >= 1
    )
    return imm_ok, probe_res_ok, ha_ok


def extract_aks_workloads_spec(bundle: dict[str, Any]) -> dict[str, Any]:
    """Normalize an AKS + ACR + async-worker release bundle into a preflight spec."""
    if not isinstance(bundle, dict):
        raise PreflightConfigError("MALFORMED_SPEC", "AKS workload bundle must be a JSON object dictionary")
    if not bundle:
        raise PreflightConfigError("EMPTY_SPEC", "AKS workload bundle must be non-empty")
    deployments = bundle.get("deployments")
    if not isinstance(deployments, list):
        raise PreflightConfigError("MALFORMED_SPEC", "AKS workload bundle must define a 'deployments' list")
    if not deployments:
        raise PreflightConfigError("EMPTY_SPEC", "AKS 'deployments' list must be non-empty")

    reg = _non_empty_dict(bundle.get("registry"))
    acr_ok = (
        reg.get("acrManagedIdentityPull") is True
        and reg.get("acrAdminUserEnabled") is False
        and isinstance(reg.get("loginServer"), str)
        and reg["loginServer"].strip().endswith(".azurecr.io")
    )

    checks = []
    for dep in deployments:
        if not isinstance(dep, dict):
            raise PreflightConfigError("MALFORMED_SPEC", "Each deployment entry must be a JSON object")
        checks.append(_deployment_checks(dep))

    workers = bundle.get("asyncWorkers", [])
    if not isinstance(workers, list) or not workers:
        raise PreflightConfigError("MALFORMED_SPEC", "AKS workload bundle must define a non-empty 'asyncWorkers' list")
    async_ok = True
    for w in workers:
        if not isinstance(w, dict):
            raise PreflightConfigError("MALFORMED_SPEC", "Each asyncWorkers entry must be a JSON object")
        r = w.get("maxRetries")
        async_ok = async_ok and (
            isinstance(r, int) and not isinstance(r, bool) and 1 <= r <= 10
            and w.get("deadLetteringEnabled") is True and w.get("idempotencyKeyRequired") is True
        )

    ret = _non_empty_dict(bundle.get("observability")).get("logAnalyticsRetentionDays")
    return {
        "acr_managed_identity_pull": acr_ok,
        "immutable_non_root_containers": all(c[0] for c in checks),
        "probes_and_bounds_defined": all(c[1] for c in checks),
        "multi_replica_pdb_configured": all(c[2] for c in checks),
        "async_worker_idempotency_ready": async_ok,
        "log_analytics_retention_days": ret if isinstance(ret, (int, float)) and not isinstance(ret, bool) else 0,
    }


def audit_aks_workloads(
    bundle: dict[str, Any],
    *,
    target_name: str = "aks-workloads",
    packs: list[str] | None = None,
    min_score: int = 80,
    packs_dir: Path | None = None,
) -> PreflightReport:
    """Evaluate an AKS + Docker + async-worker release bundle against aks_workloads."""
    chosen = packs if packs is not None else ["aks_workloads"]
    return audit_workspace(
        extract_aks_workloads_spec(bundle),
        chosen,
        target_name=target_name,
        min_score=min_score,
        packs_dir=packs_dir,
    )
