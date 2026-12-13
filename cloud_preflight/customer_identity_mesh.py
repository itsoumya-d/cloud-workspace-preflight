"""Cross-source customer identity unification, supplier data contracts, and GDPR governance preflight."""

from __future__ import annotations

import copy
import math
from pathlib import Path
from typing import Any

from .preflight import PreflightConfigError, PreflightReport, audit_workspace


def _pos_num(val: Any) -> float | None:
    if isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(float(val)):
        return float(val)
    return None


def _section(bundle: dict[str, Any], key: str) -> dict[str, Any]:
    val = bundle.get(key)
    if val is None:
        return {}
    if not isinstance(val, dict):
        raise PreflightConfigError("MALFORMED_SPEC", f"'{key}' must be a JSON object")
    return val


def _non_empty_str_list(val: Any, label: str) -> list[str]:
    if val is None:
        return []
    if not isinstance(val, list):
        raise PreflightConfigError("MALFORMED_SPEC", f"'{label}' must be a JSON list")
    return [str(x).strip() for x in val if isinstance(x, str) and x.strip()]


def _metrics_valid(metrics: dict[str, Any]) -> bool:
    if metrics.get("requireExplicitUnits") is not True:
        return False
    allowed = {u.lower() for u in _non_empty_str_list(metrics.get("allowedUnits"), "metrics.allowedUnits")}
    samples = metrics.get("sampleMetrics")
    if not allowed or not isinstance(samples, list) or not samples:
        return False
    for row in samples:
        if not isinstance(row, dict) or not str(row.get("name", "")).strip():
            return False
        val = _pos_num(row.get("value"))
        unit = str(row.get("unit", "")).strip().lower()
        if val is None or val < 0 or not unit or unit not in allowed:
            return False
    return True


def extract_identity_mesh_spec(bundle: dict[str, Any]) -> dict[str, Any]:
    """Normalize a cross-source customer identity and supplier contract bundle into a preflight spec."""
    if not isinstance(bundle, dict):
        raise PreflightConfigError("MALFORMED_SPEC", "Identity mesh bundle must be a JSON object")
    if not bundle:
        raise PreflightConfigError("EMPTY_SPEC", "Identity mesh bundle must be non-empty")

    src = _section(bundle, "sources")
    idm = _section(bundle, "identity")
    gov = _section(bundle, "governance")
    met = _section(bundle, "metrics")
    wh = _section(bundle, "warehouse")

    systems = _non_empty_str_list(src.get("systems"), "sources.systems")
    ver = str(src.get("schemaVersionPinned", "")).strip().lower()
    src_ok = (
        len(systems) >= 2
        and src.get("supplierContractsEnforced") is True
        and bool(ver)
        and ver not in {"latest", "unversioned", "dev"}
    )

    keys = _non_empty_str_list(idm.get("matchKeys"), "identity.matchKeys")
    surv = _non_empty_str_list(idm.get("survivorshipOrder"), "identity.survivorshipOrder")
    dedup_ok = idm.get("dedupEnabled") is True and bool(keys) and len(surv) >= 2

    rbac = str(gov.get("rbacScopedRole", "")).strip()
    gdpr_ok = (
        gov.get("gdprConsentRequired") is True
        and gov.get("piiMaskingEnabled") is True
        and gov.get("erasureHonored") is True
        and bool(rbac)
    )

    cost = _pos_num(wh.get("maxMonthlyCostUsd"))
    wh_ok = (
        bool(str(wh.get("targetPlatform", "")).strip())
        and wh.get("dbtContractsEnabled") is True
        and cost is not None
        and cost > 0
    )
    endpoint = str(wh.get("activationSyncEndpoint", "")).strip()

    return {
        "supplier_contracts_valid": src_ok,
        "identity_dedup_valid": dedup_ok,
        "gdpr_pii_governed": gdpr_ok,
        "metric_units_explicit": _metrics_valid(met),
        "warehouse_contract_and_cost_valid": wh_ok,
        "activation_endpoint_urls": [endpoint] if endpoint else [],
    }


def audit_identity_mesh(
    bundle: dict[str, Any],
    *,
    target_name: str = "customer-identity-mesh",
    packs: list[str] | None = None,
    packs_dir: Path | None = None,
    min_score: int = 80,
) -> PreflightReport:
    """Audit a customer identity mesh bundle against customer_identity_mesh rules."""
    spec = extract_identity_mesh_spec(bundle)
    return audit_workspace(
        spec,
        packs or ["customer_identity_mesh"],
        target_name=target_name,
        packs_dir=packs_dir,
        min_score=min_score,
    )


def evaluate_identity_mesh_suite() -> dict[str, int]:
    """Run 20 deterministic contract/unit/GDPR test cases and return accuracy counts."""
    base = {
        "sources": {"systems": ["crm", "app"], "supplierContractsEnforced": True, "schemaVersionPinned": "v2026.12"},
        "identity": {"matchKeys": ["hashed_email"], "survivorshipOrder": ["crm", "app"], "dedupEnabled": True},
        "governance": {"gdprConsentRequired": True, "piiMaskingEnabled": True, "erasureHonored": True, "rbacScopedRole": "role_ro"},
        "metrics": {"requireExplicitUnits": True, "allowedUnits": ["minutes", "gbp"], "sampleMetrics": [{"name": "dur", "value": 10.0, "unit": "minutes"}]},
        "warehouse": {"targetPlatform": "snowflake", "dbtContractsEnabled": True, "maxMonthlyCostUsd": 500.0, "activationSyncEndpoint": "https://sync.example/v1"},
    }
    matched = 0
    rejected = 0
    for i in range(20):
        case = copy.deepcopy(base)
        want = i % 5 == 0
        if not want:
            if i % 5 == 1:
                case["metrics"]["sampleMetrics"] = [{"name": "dur", "value": 10.0, "unit": ""}]
            elif i % 5 == 2:
                case["governance"]["piiMaskingEnabled"] = False
            elif i % 5 == 3:
                case["warehouse"]["maxMonthlyCostUsd"] = 0
            else:
                case["warehouse"]["activationSyncEndpoint"] = "http://sync.local"
        rep = audit_identity_mesh(case, target_name=f"case-{i}")
        if rep.passed == want:
            matched += 1
        if not rep.passed:
            rejected += 1
    return {"total_cases": 20, "matched_cases": matched, "rejected_bad_inputs": rejected}
