"""Azure ARM/Bicep JSON deployment manifest extraction and preflight auditing."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .preflight import PreflightConfigError, PreflightReport, audit_workspace

_ALLOWED_TLS = {"TLS1_2", "TLS1_3", "1.2", "1.3"}


def _tls_ok(raw: Any) -> bool:
    return isinstance(raw, str) and raw.strip().upper() in _ALLOWED_TLS


def extract_arm_deployment_spec(template: dict[str, Any]) -> dict[str, Any]:
    """Normalize an Azure ARM/Bicep JSON deployment template into a preflight manifest."""
    if not isinstance(template, dict):
        raise PreflightConfigError("MALFORMED_SPEC", "ARM deployment template must be a JSON object dictionary")
    if len(template) == 0:
        raise PreflightConfigError("EMPTY_SPEC", "ARM deployment template must be non-empty")

    resources = template.get("resources")
    if not isinstance(resources, list):
        raise PreflightConfigError("MALFORMED_SPEC", "ARM deployment template must define a 'resources' list")
    if len(resources) == 0:
        raise PreflightConfigError("EMPTY_SPEC", "ARM deployment 'resources' list must be non-empty")

    https_checks: list[bool] = []
    blob_checks: list[bool] = []
    tls_checks: list[bool] = []
    kv_checks: list[bool] = []
    identity_types: list[str] = []

    for res in resources:
        if not isinstance(res, dict) or not isinstance(res.get("type"), str) or not res["type"].strip():
            raise PreflightConfigError("MALFORMED_SPEC", "Each ARM resource entry must be an object with a string 'type'")
        rtype = res["type"].strip().lower()
        props = res.get("properties") if isinstance(res.get("properties"), dict) else {}

        if rtype == "microsoft.storage/storageaccounts":
            https_checks.append(props.get("supportsHttpsTrafficOnly") is True)
            blob_checks.append(props.get("allowBlobPublicAccess") is False)
            tls_checks.append(_tls_ok(props.get("minimumTlsVersion")))
        elif rtype == "microsoft.web/sites":
            https_checks.append(props.get("httpsOnly") is True)
            site_cfg = props.get("siteConfig") if isinstance(props.get("siteConfig"), dict) else {}
            tls_checks.append(_tls_ok(site_cfg.get("minTlsVersion")))
        elif rtype == "microsoft.keyvault/vaults":
            kv_checks.append(props.get("enableRbacAuthorization") is True)

        identity = res.get("identity")
        if isinstance(identity, dict) and isinstance(identity.get("type"), str):
            identity_types.append(identity["type"].strip())

    raw_retention = template.get("diagnosticRetentionDays")
    if raw_retention is None and isinstance(template.get("parameters"), dict):
        log_param = template["parameters"].get("logRetentionDays")
        if isinstance(log_param, dict):
            raw_retention = log_param.get("defaultValue")
    retention_days = (
        raw_retention
        if isinstance(raw_retention, (int, float)) and not isinstance(raw_retention, bool)
        else 0
    )

    has_managed_id = any(
        "systemassigned" in t.lower() or "userassigned" in t.lower() for t in identity_types
    ) and not any(t.lower() == "none" for t in identity_types)

    return {
        "https_only_enforced": bool(https_checks) and all(https_checks),
        "public_blob_access_disabled": bool(blob_checks) and all(blob_checks),
        "tls_1_2_or_higher": bool(tls_checks) and all(tls_checks),
        "key_vault_rbac_enabled": bool(kv_checks) and all(kv_checks),
        "managed_identity_enabled": has_managed_id,
        "diagnostic_logs_retention_days": retention_days,
    }


def audit_azure_deployment(
    template: dict[str, Any],
    *,
    target_name: str = "azure-deployment",
    packs: list[str] | None = None,
    min_score: int = 80,
    packs_dir: Path | None = None,
) -> PreflightReport:
    """Evaluate an Azure ARM/Bicep JSON template against the azure_deploy rule pack."""
    spec = extract_arm_deployment_spec(template)
    chosen_packs = packs if packs is not None else ["azure_deploy"]
    return audit_workspace(
        spec,
        chosen_packs,
        target_name=target_name,
        min_score=min_score,
        packs_dir=packs_dir,
    )
