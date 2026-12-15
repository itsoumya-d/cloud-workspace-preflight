"""Event-driven API, automated rollout, observability, and healthcare data recovery preflight."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from .preflight import PreflightConfigError, PreflightReport, audit_workspace, load_workspace_spec

_ALLOWED_TLS_VERSIONS = {"1.2", "1.3"}
_SECRET_QUERY_KEYS = ("token", "key", "secret", "sig", "password", "auth")


def _section(bundle: dict[str, Any], name: str) -> dict[str, Any]:
    val = bundle.get(name)
    if val is None:
        return {}
    if not isinstance(val, dict):
        raise PreflightConfigError("MALFORMED_SPEC", f"'{name}' section must be a JSON object when provided")
    return val


def _in_int_range(val: Any, field: str, low: int, high: int | None = None) -> bool:
    if val is None:
        return False
    if isinstance(val, bool) or not isinstance(val, int):
        raise PreflightConfigError("MALFORMED_SPEC", f"'{field}' must be an integer when provided")
    return val >= low if high is None else low <= val <= high


def _redact_url_secrets(raw_url: str) -> str:
    parsed = urlsplit(raw_url.strip())
    if not parsed.query:
        return raw_url.strip()
    pairs: list[str] = []
    for part in parsed.query.split("&"):
        if "=" in part:
            k, v = part.split("=", 1)
            pairs.append(f"{k}=REDACTED" if any(s in k.lower() for s in _SECRET_QUERY_KEYS) else f"{k}={v}")
        elif part:
            pairs.append(part)
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "&".join(pairs), ""))


def extract_production_readiness_spec(bundle: dict[str, Any]) -> dict[str, Any]:
    """Normalize an event-driven production API & rollout bundle into flat preflight controls."""
    if not isinstance(bundle, dict):
        raise PreflightConfigError("MALFORMED_SPEC", "Production readiness bundle must be a JSON object")
    if len(bundle) == 0:
        raise PreflightConfigError("EMPTY_SPEC", "Production readiness bundle must be non-empty")

    queue = _section(bundle, "queue")
    queue_ok = (
        queue.get("deadLetterQueueEnabled") is True
        and _in_int_range(queue.get("maxDeliveryRetries"), "queue.maxDeliveryRetries", 1, 10)
        and _in_int_range(queue.get("idempotencyTtlSeconds"), "queue.idempotencyTtlSeconds", 60)
        and _in_int_range(queue.get("prefetchConcurrency"), "queue.prefetchConcurrency", 1, 250)
    )

    rollout = _section(bundle, "rollout")
    rollout_ok = (
        _in_int_range(rollout.get("minReplicas"), "rollout.minReplicas", 2)
        and _in_int_range(rollout.get("canaryStepPercent"), "rollout.canaryStepPercent", 5, 50)
        and rollout.get("autoRollbackOnErrorRate") is True
        and _in_int_range(rollout.get("maxErrorRateBps"), "rollout.maxErrorRateBps", 1, 500)
        and _in_int_range(rollout.get("healthCheckGraceSeconds"), "rollout.healthCheckGraceSeconds", 10)
    )

    obs = _section(bundle, "observability")
    runbook = obs.get("onCallRunbookUrl")
    if runbook is not None and not isinstance(runbook, str):
        raise PreflightConfigError("MALFORMED_SPEC", "'observability.onCallRunbookUrl' must be a string when provided")
    redacted_url = _redact_url_secrets(runbook or "") if isinstance(runbook, str) else ""
    obs_ok = (
        obs.get("structuredTracingEnabled") is True
        and obs.get("errorBudgetBurnAlertEnabled") is True
        and _in_int_range(obs.get("syntheticProbeIntervalSeconds"), "observability.syntheticProbeIntervalSeconds", 10, 300)
        and redacted_url.startswith("https://")
    )

    data = _section(bundle, "dataProtection")
    tls_ver = data.get("tlsMinVersion")
    if tls_ver is not None and not isinstance(tls_ver, str):
        raise PreflightConfigError("MALFORMED_SPEC", "'dataProtection.tlsMinVersion' must be a string when provided")
    recovery_ok = (
        data.get("encryptionAtRestEnabled") is True
        and str(tls_ver or "").strip() in _ALLOWED_TLS_VERSIONS
        and _in_int_range(data.get("auditRetentionDays"), "dataProtection.auditRetentionDays", 2190)
        and data.get("encryptedBackupsEnabled") is True
        and _in_int_range(data.get("restoreTestedDaysAgo"), "dataProtection.restoreTestedDaysAgo", 0, 90)
        and data.get("publicDbAccessDisabled") is True
    )

    boundary = _section(bundle, "apiBoundary")
    boundary_ok = (
        _in_int_range(boundary.get("queryDepthLimit"), "apiBoundary.queryDepthLimit", 1, 12)
        and _in_int_range(boundary.get("rateLimitRpm"), "apiBoundary.rateLimitRpm", 10, 10000)
        and boundary.get("introspectionDisabledInProd") is True
        and _in_int_range(boundary.get("payloadLimitKb"), "apiBoundary.payloadLimitKb", 16, 2048)
    )

    return {
        "redacted_runbook_url": redacted_url,
        "queue_dlq_resilience_ok": queue_ok,
        "rollout_auto_rollback_ok": rollout_ok,
        "observability_runbook_ready": obs_ok,
        "healthcare_data_recovery_ok": recovery_ok,
        "api_boundary_hardened_ok": boundary_ok,
    }


def audit_production_readiness(
    bundle: dict[str, Any],
    *,
    target_name: str = "production-readiness-bundle",
    packs: list[str] | None = None,
    packs_dir: Path | None = None,
    min_score: int = 80,
) -> PreflightReport:
    """Validate an event-driven production service bundle against production_readiness rules."""
    spec = extract_production_readiness_spec(bundle)
    return audit_workspace(
        spec,
        list(packs) if packs is not None else ["production_readiness"],
        target_name=target_name,
        packs_dir=packs_dir,
        min_score=min_score,
    )


def audit_production_readiness_file(
    bundle_path: Path | str,
    *,
    packs: list[str] | None = None,
    packs_dir: Path | None = None,
    min_score: int = 80,
) -> PreflightReport:
    """Load and audit a production readiness bundle from a JSON file path."""
    path = Path(bundle_path)
    bundle = load_workspace_spec(path)
    return audit_production_readiness(
        bundle,
        target_name=path.name,
        packs=packs,
        packs_dir=packs_dir,
        min_score=min_score,
    )


def evaluate_production_readiness_suite(
    cases: dict[str, dict[str, Any]],
    *,
    packs: list[str] | None = None,
    packs_dir: Path | None = None,
) -> dict[str, Any]:
    """Evaluate a named suite of production readiness bundles and summarize score separation."""
    if not isinstance(cases, dict) or len(cases) == 0:
        raise PreflightConfigError("EMPTY_SPEC", "Production readiness suite must contain at least one named case")
    scores = {
        name: audit_production_readiness(bundle, target_name=name, packs=packs, packs_dir=packs_dir).score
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
