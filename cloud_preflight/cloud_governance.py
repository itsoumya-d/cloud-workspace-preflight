"""Cloud architecture governance, migration wave, FinOps, and resilience preflight."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .preflight import PreflightConfigError, PreflightReport, audit_workspace

_REQUIRED_TAGS = {"owner", "environment", "cost_center"}
_MIGRATION_STRATEGIES = {"rehost", "replatform", "refactor", "retire"}
_REDUNDANCY_MODES = {"zrs", "grs", "gzrs", "multi-region"}


def _section(bundle: dict[str, Any], key: str) -> dict[str, Any]:
    val = bundle.get(key)
    if val is None:
        return {}
    if not isinstance(val, dict):
        raise PreflightConfigError("MALFORMED_SPEC", f"'{key}' section must be a JSON object when provided")
    return val


def _is_num(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool)


def extract_cloud_governance_spec(bundle: dict[str, Any]) -> dict[str, Any]:
    """Normalize an enterprise cloud governance and migration readiness bundle into flat controls."""
    if not isinstance(bundle, dict):
        raise PreflightConfigError("MALFORMED_SPEC", "Cloud governance bundle must be a JSON object")
    if len(bundle) == 0:
        raise PreflightConfigError("EMPTY_SPEC", "Cloud governance bundle must be non-empty")

    gov = _section(bundle, "governance")
    policy_mode = gov.get("policyMode")
    if policy_mode is not None and not isinstance(policy_mode, str):
        raise PreflightConfigError("MALFORMED_SPEC", "'governance.policyMode' must be a string when provided")
    policy_ok = (
        str(policy_mode or "").strip().lower() == "enforce"
        and gov.get("wildcardRbacAllowed") is False
        and gov.get("pimJitRequired") is True
        and gov.get("mfaRequired") is True
    )

    fin = _section(bundle, "finops")
    tags = fin.get("requiredTags")
    if tags is not None and not isinstance(tags, list):
        raise PreflightConfigError("MALFORMED_SPEC", "'finops.requiredTags' must be a list when provided")
    tag_set = {str(t).strip().lower() for t in (tags or []) if isinstance(t, str) and t.strip()}
    thresh = fin.get("alertThresholdPct")
    finops_ok = (
        _REQUIRED_TAGS.issubset(tag_set)
        and _is_num(thresh)
        and 50 <= thresh <= 100
        and fin.get("rightsizingEnabled") is True
    )

    mig = _section(bundle, "migration")
    strat = mig.get("strategy")
    if strat is not None and not isinstance(strat, str):
        raise PreflightConfigError("MALFORMED_SPEC", "'migration.strategy' must be a string when provided")
    rto, rpo, rb_win = mig.get("rtoMinutes"), mig.get("rpoMinutes"), mig.get("rollbackWindowMinutes")
    mig_ok = (
        str(strat or "").strip().lower() in _MIGRATION_STRATEGIES
        and mig.get("dependenciesMapped") is True
        and mig.get("cutoverRehearsed") is True
        and _is_num(rb_win)
        and rb_win > 0
        and _is_num(rto)
        and _is_num(rpo)
        and rto > 0
        and 0 < rpo <= rto
    )

    net = _section(bundle, "network")
    tls_ver = net.get("minTlsVersion")
    net_ok = (
        net.get("privateEndpointsRequired") is True
        and net.get("hubSpokeIsolation") is True
        and net.get("publicAdminIngressOpen") is False
        and _is_num(tls_ver)
        and tls_ver >= 1.2
    )

    dr = _section(bundle, "resilience")
    red = dr.get("redundancyMode")
    if red is not None and not isinstance(red, str):
        raise PreflightConfigError("MALFORMED_SPEC", "'resilience.redundancyMode' must be a string when provided")
    drill_days = dr.get("lastDrDrillDays")
    dr_ok = (
        str(red or "").strip().lower() in _REDUNDANCY_MODES
        and _is_num(drill_days)
        and 0 <= drill_days <= 180
    )

    ops = _section(bundle, "operations")
    slo, ret = ops.get("sloTargetPct"), ops.get("logRetentionDays")
    ops_ok = (
        ops.get("adrSignedOff") is True
        and _is_num(slo)
        and 99.0 <= slo <= 100.0
        and _is_num(ret)
        and ret >= 90
    )

    return {
        "policy_guardrails_enforced": policy_ok,
        "finops_budget_tagging_enforced": finops_ok,
        "migration_wave_rollback_verified": mig_ok,
        "network_zero_trust_segmentation": net_ok,
        "dr_resilience_drill_verified": dr_ok,
        "architecture_adr_slo_complete": ops_ok,
    }


def audit_cloud_governance(
    bundle: dict[str, Any],
    *,
    target_name: str = "cloud-governance",
    packs: list[str] | None = None,
    min_score: int = 80,
    packs_dir: Path | None = None,
) -> PreflightReport:
    """Evaluate a cloud architecture governance, FinOps, and migration bundle against cloud_governance."""
    spec = extract_cloud_governance_spec(bundle)
    chosen_packs = packs if packs is not None else ["cloud_governance"]
    return audit_workspace(
        spec,
        chosen_packs,
        target_name=target_name,
        min_score=min_score,
        packs_dir=packs_dir,
    )
