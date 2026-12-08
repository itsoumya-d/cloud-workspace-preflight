"""Multi-account AWS Landing Zone, Well-Architected, and SRE/DORA preflight evaluator."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .preflight import PreflightConfigError, PreflightReport, audit_workspace

_IAC_TOOLS = {"terraform", "cdk", "cloudformation"}
_REQUIRED_DORA_METRICS = {"deployment_frequency", "lead_time", "change_failure_rate", "mttr"}


def _require_section(bundle: dict[str, Any], key: str) -> dict[str, Any]:
    val = bundle.get(key)
    if val is None:
        return {}
    if not isinstance(val, dict):
        raise PreflightConfigError("MALFORMED_SPEC", f"'{key}' section must be a JSON object when provided")
    return val


def _is_number(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool)


def extract_aws_landing_zone_spec(bundle: dict[str, Any]) -> dict[str, Any]:
    """Normalize a multi-account AWS landing zone and SRE bundle into a flat preflight spec."""
    if not isinstance(bundle, dict):
        raise PreflightConfigError("MALFORMED_SPEC", "AWS landing zone bundle must be a JSON object")
    if len(bundle) == 0:
        raise PreflightConfigError("EMPTY_SPEC", "AWS landing zone bundle must be non-empty")

    orgs = _require_section(bundle, "organizations")
    ous = orgs.get("organizationalUnits")
    if ous is not None:
        if not isinstance(ous, list):
            raise PreflightConfigError("MALFORMED_SPEC", "'organizations.organizationalUnits' must be a list")
        if len(ous) == 0:
            raise PreflightConfigError("EMPTY_SPEC", "'organizations.organizationalUnits' must not be empty")
    ou_count = len([u for u in (ous or []) if isinstance(u, str) and u.strip()])
    scp_ok = (
        orgs.get("scpEnforced") is True
        and orgs.get("denyRootUser") is True
        and orgs.get("regionDenyEnabled") is True
        and ou_count >= 2
    )

    audit = _require_section(bundle, "audit")
    log_acct = str(audit.get("logArchiveAccountId", "")).strip()
    audit_ok = bool(log_acct) and audit.get("kmsEncrypted") is True and audit.get("multiRegionTrail") is True

    identity = _require_section(bundle, "identity")
    identity_ok = (
        identity.get("ssoEnabled") is True
        and identity.get("staticIamKeysAllowed") is False
        and identity.get("oidcFederationOnly") is True
    )

    iac = _require_section(bundle, "iac")
    tool_raw = iac.get("tool")
    if tool_raw is not None and not isinstance(tool_raw, str):
        raise PreflightConfigError("MALFORMED_SPEC", "'iac.tool' must be a string when provided")
    iac_ok = (
        str(tool_raw or "").strip().lower() in _IAC_TOOLS
        and iac.get("moduleSourcePinned") is True
        and iac.get("planApprovalRequired") is True
        and iac.get("remoteStateEncrypted") is True
    )

    res = _require_section(bundle, "resilience")
    rto, rpo = res.get("rtoMinutes"), res.get("rpoMinutes")
    res_ok = (
        res.get("multiAzEnabled") is True
        and res.get("automatedBackupEnabled") is True
        and _is_number(rto)
        and _is_number(rpo)
        and rto > 0
        and 0 < rpo <= rto
    )

    sre = _require_section(bundle, "sre")
    slo, cfr = sre.get("sloAvailabilityTarget"), sre.get("maxChangeFailureRatePct")
    metrics = sre.get("doraMetricsTracked")
    metric_set = {str(m).strip().lower() for m in metrics} if isinstance(metrics, list) else set()
    sre_ok = (
        _is_number(slo)
        and 99.0 <= slo <= 100.0
        and sre.get("errorBudgetAlertEnabled") is True
        and _REQUIRED_DORA_METRICS.issubset(metric_set)
        and _is_number(cfr)
        and 0.0 <= cfr <= 15.0
    )

    return {
        "organizations_scp_enforced": scp_ok,
        "cloudtrail_org_audit_encrypted": audit_ok,
        "iam_identity_center_oidc_hardened": identity_ok,
        "iac_terraform_drift_guard_enabled": iac_ok,
        "well_architected_resilience_verified": res_ok,
        "sre_dora_slo_guardrails_active": sre_ok,
    }


def audit_aws_landing_zone(
    bundle: dict[str, Any],
    *,
    target_name: str = "aws-landing-zone",
    packs: list[str] | None = None,
    min_score: int = 80,
    packs_dir: Path | None = None,
) -> PreflightReport:
    """Evaluate a multi-account AWS Landing Zone and SRE bundle against aws_landing_zone."""
    spec = extract_aws_landing_zone_spec(bundle)
    chosen_packs = packs if packs is not None else ["aws_landing_zone"]
    return audit_workspace(
        spec,
        chosen_packs,
        target_name=target_name,
        min_score=min_score,
        packs_dir=packs_dir,
    )
