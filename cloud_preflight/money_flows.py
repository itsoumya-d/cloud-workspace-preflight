"""Multi-currency account, incoming funds, and cross-border outgoing payment preflight."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .preflight import PreflightConfigError, PreflightReport, audit_workspace, load_workspace_spec
from .production_readiness import _in_int_range, _section

_ISO_4217_RE = re.compile(r"^[A-Z]{3}$")
_ALLOWED_RAILS = {"fps", "chaps", "sepa", "swift", "ach", "bacs"}
_ALLOWED_ROUNDING = {"half_even", "half_up"}
_ALLOWED_FEE_MODES = {"sha", "our", "ben"}
_ALLOWED_TLS = {"1.2", "1.3"}
_ALLOWED_UNMATCHED = {"suspense_queue", "exception_queue"}


def _opt_str(val: Any, field: str) -> str:
    if val is None:
        return ""
    if not isinstance(val, str):
        raise PreflightConfigError("MALFORMED_SPEC", f"'{field}' must be a string when provided")
    return val.strip()


def _str_list(val: Any, field: str) -> list[str]:
    if val is None:
        return []
    if not isinstance(val, list) or not all(isinstance(item, str) for item in val):
        raise PreflightConfigError("MALFORMED_SPEC", f"'{field}' must be a list of strings when provided")
    return [item.strip() for item in val if item.strip()]


def _strict_int(val: Any, field: str) -> int | None:
    if val is None:
        return None
    if isinstance(val, bool) or not isinstance(val, int):
        raise PreflightConfigError("MALFORMED_SPEC", f"'{field}' must be an integer when provided")
    return val


def extract_money_flows_spec(bundle: dict[str, Any]) -> dict[str, Any]:
    """Normalize a multi-currency payment flow bundle into flat preflight controls."""
    if not isinstance(bundle, dict):
        raise PreflightConfigError("MALFORMED_SPEC", "Money flows bundle must be a JSON object")
    if not bundle:
        raise PreflightConfigError("EMPTY_SPEC", "Money flows bundle must be non-empty")

    accounts = _section(bundle, "accounts")
    currencies = _str_list(accounts.get("currencies"), "accounts.currencies")
    precision = accounts.get("minorUnitPrecision")
    if precision is not None and not isinstance(precision, dict):
        raise PreflightConfigError("MALFORMED_SPEC", "'accounts.minorUnitPrecision' must be a JSON object when provided")
    precision_map = precision if isinstance(precision, dict) else {}
    debits = _strict_int(accounts.get("ledgerDebitsMinor"), "accounts.ledgerDebitsMinor")
    credits = _strict_int(accounts.get("ledgerCreditsMinor"), "accounts.ledgerCreditsMinor")
    accounts_ok = (
        bool(currencies)
        and all(_ISO_4217_RE.match(c) and _in_int_range(precision_map.get(c), f"accounts.minorUnitPrecision.{c}", 0, 4) for c in currencies)
        and accounts.get("integerMinorUnitsOnly") is True
        and debits is not None and credits is not None and debits >= 0 and debits == credits
    )

    incoming = _section(bundle, "incoming")
    incoming_ok = (
        incoming.get("idempotencyKeyRequired") is True
        and _in_int_range(incoming.get("idempotencyTtlSeconds"), "incoming.idempotencyTtlSeconds", 86400)
        and incoming.get("webhookSignatureVerified") is True
        and incoming.get("segregatedReconciliationAccount") is True
        and _opt_str(incoming.get("unmatchedAction"), "incoming.unmatchedAction") in _ALLOWED_UNMATCHED
    )

    outgoing = _section(bundle, "outgoing")
    rails = _str_list(outgoing.get("settlementRails"), "outgoing.settlementRails")
    max_transfer = _strict_int(outgoing.get("maxTransferMinor"), "outgoing.maxTransferMinor")
    rail_cap = _strict_int(outgoing.get("railCapMinor"), "outgoing.railCapMinor")
    outgoing_ok = (
        bool(rails) and all(r.lower() in _ALLOWED_RAILS for r in rails)
        and max_transfer is not None and rail_cap is not None and 1 <= max_transfer <= rail_cap
        and _in_int_range(outgoing.get("dualApprovalThresholdMinor"), "outgoing.dualApprovalThresholdMinor", 1)
        and outgoing.get("cutoffUtcConfigured") is True
    )

    fx = _section(bundle, "fx")
    fx_ok = (
        fx.get("quoteLocked") is True
        and _in_int_range(fx.get("quoteTtlSeconds"), "fx.quoteTtlSeconds", 1, 300)
        and _opt_str(fx.get("roundingPolicy"), "fx.roundingPolicy").lower() in _ALLOWED_ROUNDING
        and _opt_str(fx.get("feeAttribution"), "fx.feeAttribution").lower() in _ALLOWED_FEE_MODES
    )

    resilience = _section(bundle, "resilience")
    regions = {r.lower() for r in _str_list(resilience.get("activeRegions"), "resilience.activeRegions")}
    resilience_ok = (
        len(regions) >= 2
        and resilience.get("paymentCorrelationTraceEnabled") is True
        and _in_int_range(resilience.get("driftAlertThresholdMinor"), "resilience.driftAlertThresholdMinor", 0, 0)
        and _opt_str(resilience.get("tlsMinVersion"), "resilience.tlsMinVersion") in _ALLOWED_TLS
    )

    return {
        "multi_currency_accounts_ok": accounts_ok,
        "incoming_funds_idempotent_ok": incoming_ok,
        "outgoing_payments_bounded_ok": outgoing_ok,
        "fx_settlement_controls_ok": fx_ok,
        "regional_failover_obs_ok": resilience_ok,
    }


def audit_money_flows(
    bundle: dict[str, Any], *, target_name: str = "money-flows-bundle",
    packs: list[str] | None = None, packs_dir: Path | None = None, min_score: int = 80,
) -> PreflightReport:
    """Validate a multi-currency payment flow bundle against money_flows rules."""
    return audit_workspace(
        extract_money_flows_spec(bundle), list(packs) if packs is not None else ["money_flows"],
        target_name=target_name, packs_dir=packs_dir, min_score=min_score,
    )


def audit_money_flows_file(
    bundle_path: Path | str, *, packs: list[str] | None = None,
    packs_dir: Path | None = None, min_score: int = 80,
) -> PreflightReport:
    """Load and audit a multi-currency payment flow bundle from a JSON file path."""
    path = Path(bundle_path)
    return audit_money_flows(load_workspace_spec(path), target_name=path.name, packs=packs, packs_dir=packs_dir, min_score=min_score)


def evaluate_money_flows_suite(
    cases: dict[str, dict[str, Any]], *, packs: list[str] | None = None, packs_dir: Path | None = None,
) -> dict[str, Any]:
    """Evaluate a named suite of payment flow bundles and summarize score separation."""
    if not isinstance(cases, dict) or not cases:
        raise PreflightConfigError("EMPTY_SPEC", "Money flows suite must contain at least one named case")
    scores = {name: audit_money_flows(b, target_name=name, packs=packs, packs_dir=packs_dir).score for name, b in cases.items()}
    degraded = [s for name, s in scores.items() if name != "hardened"]
    return {
        "total_cases": len(scores), "scores": scores,
        "hardened_score": scores.get("hardened"), "flawed_score": scores.get("flawed"),
        "min_degraded_score": min(degraded) if degraded else None,
        "max_degraded_score": max(degraded) if degraded else None,
    }
