"""GitOps, Kubernetes workload, Terraform state, and database bundle normalization and preflight audit."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .preflight import PreflightConfigError, PreflightReport, audit_workspace

_MUTABLE_REVISIONS = {"", "head", "main", "master"}


def _image_pinned(image: Any) -> bool:
    if not isinstance(image, str):
        return False
    ref = image.strip()
    if not ref or ref.lower().endswith(":latest"):
        return False
    last_seg = ref.rsplit("/", 1)[-1]
    if "@sha256:" in ref:
        return True
    if ":" not in last_seg:
        return False
    tag = last_seg.rsplit(":", 1)[-1].strip().lower()
    return bool(tag) and tag != "latest"


def extract_gitops_infra_spec(bundle: dict[str, Any]) -> dict[str, Any]:
    """Normalize a Kubernetes, GitOps, Terraform state, and database bundle into a preflight manifest."""
    if not isinstance(bundle, dict):
        raise PreflightConfigError("MALFORMED_SPEC", "Infrastructure bundle must be a JSON object dictionary")
    if len(bundle) == 0:
        raise PreflightConfigError("EMPTY_SPEC", "Infrastructure bundle must be non-empty")

    workload = bundle.get("workload")
    if not isinstance(workload, dict):
        raise PreflightConfigError("MALFORMED_SPEC", "Infrastructure bundle must define a 'workload' object")
    containers = workload.get("containers")
    if not isinstance(containers, list):
        raise PreflightConfigError("MALFORMED_SPEC", "Workload must define a 'containers' list")
    if len(containers) == 0:
        raise PreflightConfigError("EMPTY_SPEC", "Workload 'containers' list must be non-empty")

    priv_ok: list[bool] = []
    esc_ok: list[bool] = []
    tag_ok: list[bool] = []
    limits_ok: list[bool] = []

    for entry in containers:
        if not isinstance(entry, dict) or not isinstance(entry.get("image"), str) or not entry["image"].strip():
            raise PreflightConfigError("MALFORMED_SPEC", "Each container must be an object with a non-empty string 'image'")
        sc = entry.get("securityContext") if isinstance(entry.get("securityContext"), dict) else {}
        priv_ok.append(sc.get("privileged") is False)
        esc_ok.append(sc.get("allowPrivilegeEscalation") is False)
        tag_ok.append(_image_pinned(entry["image"]))

        res = entry.get("resources") if isinstance(entry.get("resources"), dict) else {}
        limits = res.get("limits") if isinstance(res.get("limits"), dict) else {}
        cpu = str(limits.get("cpu", "")).strip()
        mem = str(limits.get("memory", "")).strip()
        limits_ok.append(bool(cpu) and bool(mem))

    gitops = bundle.get("gitops")
    if gitops is not None and not isinstance(gitops, dict):
        raise PreflightConfigError("MALFORMED_SPEC", "'gitops' section must be a JSON object when provided")
    gitops_obj = gitops or {}
    rev = str(gitops_obj.get("targetRevision", "")).strip().lower()
    gitops_ok = rev not in _MUTABLE_REVISIONS and gitops_obj.get("automatedSelfHeal") is True

    tf = bundle.get("terraform")
    if tf is not None and not isinstance(tf, dict):
        raise PreflightConfigError("MALFORMED_SPEC", "'terraform' section must be a JSON object when provided")
    tf_obj = tf or {}
    tf_ok = tf_obj.get("backendEncrypted") is True and tf_obj.get("stateLockingEnabled") is True

    db = bundle.get("database")
    if db is not None and not isinstance(db, dict):
        raise PreflightConfigError("MALFORMED_SPEC", "'database' section must be a JSON object when provided")
    db_obj = db or {}
    raw_days = db_obj.get("backupRetentionDays")
    days_ok = isinstance(raw_days, (int, float)) and not isinstance(raw_days, bool) and raw_days > 0
    db_days = raw_days if (db_obj.get("tlsEnforced") is True and days_ok) else 0

    return {
        "privileged_disabled": all(priv_ok),
        "privilege_escalation_disabled": all(esc_ok),
        "immutable_image_tags": all(tag_ok),
        "resource_limits_defined": all(limits_ok),
        "gitops_pinned_and_self_heal": gitops_ok,
        "terraform_state_hardened": tf_ok,
        "db_tls_backup_retention_days": db_days,
    }


def audit_gitops_infra(
    bundle: dict[str, Any],
    *,
    target_name: str = "gitops-infra",
    packs: list[str] | None = None,
    min_score: int = 80,
    packs_dir: Path | None = None,
) -> PreflightReport:
    """Evaluate a Kubernetes, GitOps, Terraform, and database bundle against the gitops_k8s rule pack."""
    spec = extract_gitops_infra_spec(bundle)
    chosen_packs = packs if packs is not None else ["gitops_k8s"]
    return audit_workspace(
        spec,
        chosen_packs,
        target_name=target_name,
        min_score=min_score,
        packs_dir=packs_dir,
    )
