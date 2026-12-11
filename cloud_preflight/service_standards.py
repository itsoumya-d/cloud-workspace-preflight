"""Service engineering, DORA CI/CD, API/event contracts, and AI-assisted delivery standards preflight."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .preflight import PreflightConfigError, PreflightReport, audit_workspace

_VERSIONING_SCHEMES = {"uri", "header", "semver"}


def _section(bundle: dict[str, Any], key: str) -> dict[str, Any]:
    val = bundle.get(key)
    if val is None:
        return {}
    if not isinstance(val, dict):
        raise PreflightConfigError("MALFORMED_SPEC", f"'{key}' section must be a JSON object when provided")
    return val


def _is_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _ledger_entries_balanced(entries: Any) -> bool:
    if entries is None:
        return True
    if not isinstance(entries, list) or len(entries) == 0:
        raise PreflightConfigError("MALFORMED_SPEC", "'ledger.entriesMinorUnits' must be a non-empty list of integers when provided")
    total = 0
    for item in entries:
        if not _is_int(item):
            raise PreflightConfigError("MALFORMED_SPEC", "'ledger.entriesMinorUnits' entries must be integer minor units (no floats or booleans)")
        total += item
    return total == 0


def extract_service_standards_spec(bundle: dict[str, Any]) -> dict[str, Any]:
    """Normalize a service engineering & delivery standards bundle into flat preflight controls."""
    if not isinstance(bundle, dict):
        raise PreflightConfigError("MALFORMED_SPEC", "Service standards bundle must be a JSON object")
    if len(bundle) == 0:
        raise PreflightConfigError("EMPTY_SPEC", "Service standards bundle must be non-empty")

    review = _section(bundle, "reviewPolicy")
    approvals = review.get("minApprovals")
    review_ok = (
        _is_int(approvals)
        and approvals >= 2
        and review.get("codeownersRequired") is True
        and review.get("adrRequired") is True
        and review.get("runbookUpdated") is True
    )

    ledger = _section(bundle, "ledger")
    messaging = _section(bundle, "messaging")
    entries_ok = _ledger_entries_balanced(ledger.get("entriesMinorUnits"))
    ledger_ok = (
        ledger.get("usesIntegerMinorUnits") is True
        and ledger.get("debitsEqualCredits") is True
        and entries_ok
        and messaging.get("idempotencyKeyRequired") is True
        and messaging.get("eventDrivenVersioned") is True
    )

    api = _section(bundle, "api")
    scheme = api.get("versioningScheme")
    if scheme is not None and not isinstance(scheme, str):
        raise PreflightConfigError("MALFORMED_SPEC", "'api.versioningScheme' must be a string when provided")
    timeout = api.get("timeoutBudgetMs")
    api_ok = (
        str(scheme or "").strip().lower() in _VERSIONING_SCHEMES
        and api.get("schemaContractValidated") is True
        and _is_int(timeout)
        and 100 <= timeout <= 30000
        and api.get("leakStackTrace") is False
    )

    delivery = _section(bundle, "delivery")
    unit_cnt = delivery.get("unitTestsCount")
    int_cnt = delivery.get("integrationTestsCount")
    cicd_ok = (
        delivery.get("ciRequiredChecksPassed") is True
        and _is_int(unit_cnt)
        and unit_cnt >= 10
        and _is_int(int_cnt)
        and int_cnt >= 2
        and delivery.get("doraMetricsTracked") is True
    )

    ai_gov = _section(bundle, "aiGovernance")
    ai_ok = (
        ai_gov.get("humanReviewRequired") is True
        and ai_gov.get("secretsRedacted") is True
        and ai_gov.get("evalOrTestGateRequired") is True
    )

    obs = _section(bundle, "observability")
    obs_ok = (
        obs.get("structuredLoggingEnabled") is True
        and obs.get("tracingEnabled") is True
        and obs.get("postIncidentReviewRequired") is True
        and obs.get("slosDefined") is True
    )

    return {
        "review_adr_standards_enforced": review_ok,
        "ledger_idempotency_verified": ledger_ok,
        "api_versioning_contract_safe": api_ok,
        "cicd_dora_testing_enforced": cicd_ok,
        "ai_assisted_dev_governed": ai_ok,
        "observability_post_incident_ready": obs_ok,
    }


def audit_service_standards(
    bundle: dict[str, Any],
    *,
    target_name: str = "service-standards",
    packs: list[str] | None = None,
    min_score: int = 80,
    packs_dir: Path | None = None,
) -> PreflightReport:
    """Evaluate a service engineering, DORA CI/CD, API/event contract, and AI governance bundle."""
    spec = extract_service_standards_spec(bundle)
    chosen_packs = packs if packs is not None else ["service_standards"]
    return audit_workspace(
        spec,
        chosen_packs,
        target_name=target_name,
        min_score=min_score,
        packs_dir=packs_dir,
    )
