"""Container runtime, CI/CD workflow, Kubernetes/Helm, and IaC automation standardization preflight."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .preflight import PreflightConfigError, PreflightReport, audit_workspace, load_workspace_spec
from .production_readiness import _in_int_range, _redact_url_secrets, _section


def _is_pinned_ref(val: Any, *, field: str) -> bool:
    if val is None:
        return False
    if not isinstance(val, str):
        raise PreflightConfigError("MALFORMED_SPEC", f"'{field}' must be a string when provided")
    cleaned = val.strip().lower()
    if not cleaned or cleaned in {"latest", "dev", "main"} or cleaned.endswith(":latest"):
        return False
    return ("@sha256:" in cleaned) or (":" in cleaned) or any(ch.isdigit() for ch in cleaned)


def extract_platform_pipeline_spec(bundle: dict[str, Any]) -> dict[str, Any]:
    """Normalize container, CI/CD, Kubernetes/Helm, and IaC bundles into flat preflight controls."""
    if not isinstance(bundle, dict):
        raise PreflightConfigError("MALFORMED_SPEC", "Platform pipeline bundle must be a JSON object")
    if len(bundle) == 0:
        raise PreflightConfigError("EMPTY_SPEC", "Platform pipeline bundle must be non-empty")

    ctr = _section(bundle, "container")
    container_ok = (
        ctr.get("privileged") is False
        and ctr.get("runAsNonRoot") is True
        and ctr.get("readOnlyRootFilesystem") is True
        and _is_pinned_ref(ctr.get("imageRef"), field="container.imageRef")
        and _in_int_range(ctr.get("memoryLimitMiB"), "container.memoryLimitMiB", 64, 32768)
    )

    ci = _section(bundle, "cicd")
    cicd_ok = (
        ci.get("actionsPinnedToSha") is True
        and ci.get("permissionsReadOnlyDefault") is True
        and ci.get("oidcFederatedAuth") is True
        and _in_int_range(ci.get("timeoutMinutes"), "cicd.timeoutMinutes", 1, 60)
    )

    k8s = _section(bundle, "k8s")
    k8s_ok = (
        _in_int_range(k8s.get("podDisruptionBudgetMinAvailable"), "k8s.podDisruptionBudgetMinAvailable", 1)
        and k8s.get("livenessAndReadinessProbes") is True
        and _is_pinned_ref(k8s.get("helmChartVersion"), field="k8s.helmChartVersion")
        and _in_int_range(k8s.get("resourceLimitRatio"), "k8s.resourceLimitRatio", 1, 4)
    )

    auto = _section(bundle, "automation")
    auto_ok = (
        auto.get("ansibleCheckModeSafe") is True
        and auto.get("iacRemoteStateLocking") is True
        and _in_int_range(auto.get("driftScheduleHours"), "automation.driftScheduleHours", 1, 24)
    )

    obs = _section(bundle, "observability")
    runbook = obs.get("onCallRunbookUrl")
    if runbook is not None and not isinstance(runbook, str):
        raise PreflightConfigError("MALFORMED_SPEC", "'observability.onCallRunbookUrl' must be a string when provided")
    redacted_url = _redact_url_secrets(runbook or "") if isinstance(runbook, str) else ""
    obs_ok = (
        obs.get("metricsExportEnabled") is True
        and obs.get("structuredContainerLogs") is True
        and obs.get("alertRoutingConfigured") is True
        and redacted_url.startswith("https://")
    )

    return {
        "redacted_runbook_url": redacted_url,
        "container_runtime_isolated": container_ok,
        "github_actions_hardened": cicd_ok,
        "k8s_helm_rollout_safe": k8s_ok,
        "iac_automation_idempotent": auto_ok,
        "platform_observability_ready": obs_ok,
    }


def audit_platform_pipeline(
    bundle: dict[str, Any],
    *,
    target_name: str = "platform-pipeline-bundle",
    packs: list[str] | None = None,
    packs_dir: Path | None = None,
    min_score: int = 80,
) -> PreflightReport:
    """Validate a container, CI/CD, Kubernetes, and IaC platform bundle against platform_pipeline rules."""
    spec = extract_platform_pipeline_spec(bundle)
    return audit_workspace(
        spec,
        list(packs) if packs is not None else ["platform_pipeline"],
        target_name=target_name,
        packs_dir=packs_dir,
        min_score=min_score,
    )


def audit_platform_pipeline_file(
    bundle_path: Path | str,
    *,
    packs: list[str] | None = None,
    packs_dir: Path | None = None,
    min_score: int = 80,
) -> PreflightReport:
    """Load and audit a platform pipeline bundle from a JSON file path."""
    path = Path(bundle_path)
    bundle = load_workspace_spec(path)
    return audit_platform_pipeline(
        bundle,
        target_name=path.name,
        packs=packs,
        packs_dir=packs_dir,
        min_score=min_score,
    )


def evaluate_platform_pipeline_suite(
    cases: dict[str, dict[str, Any]],
    *,
    packs: list[str] | None = None,
    packs_dir: Path | None = None,
) -> dict[str, Any]:
    """Evaluate a named suite of platform pipeline bundles and summarize score separation."""
    if not isinstance(cases, dict) or len(cases) == 0:
        raise PreflightConfigError("EMPTY_SPEC", "Platform pipeline suite must contain at least one named case")
    scores = {
        name: audit_platform_pipeline(bundle, target_name=name, packs=packs, packs_dir=packs_dir).score
        for name, bundle in cases.items()
    }
    degraded = [score for name, score in scores.items() if name != "hardened"]
    return {
        "total_cases": len(scores),
        "scores": scores,
        "hardened_score": scores.get("hardened"),
        "flawed_score": scores.get("flawed"),
        "min_degraded_score": min(degraded) if degraded else None,
        "max_degraded_score": max(degraded) if degraded else None,
    }
