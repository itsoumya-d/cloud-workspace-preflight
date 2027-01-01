"""Tests for multi-currency account, incoming funds, and cross-border outgoing payment preflight."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from cloud_preflight import (
    PreflightConfigError,
    audit_money_flows,
    audit_money_flows_file,
    evaluate_money_flows_suite,
    extract_money_flows_spec,
)

HARDENED_BUNDLE: dict[str, Any] = {
    "accounts": {"currencies": ["GBP", "EUR", "USD"], "minorUnitPrecision": {"GBP": 2, "EUR": 2, "USD": 2},
                 "integerMinorUnitsOnly": True, "ledgerDebitsMinor": 125_000_00, "ledgerCreditsMinor": 125_000_00},
    "incoming": {"idempotencyKeyRequired": True, "idempotencyTtlSeconds": 86400, "webhookSignatureVerified": True,
                 "segregatedReconciliationAccount": True, "unmatchedAction": "suspense_queue"},
    "outgoing": {"settlementRails": ["fps", "chaps", "sepa", "swift"], "maxTransferMinor": 5_000_000_00,
                 "railCapMinor": 10_000_000_00, "dualApprovalThresholdMinor": 250_000_00, "cutoffUtcConfigured": True},
    "fx": {"quoteLocked": True, "quoteTtlSeconds": 60, "roundingPolicy": "half_even", "feeAttribution": "sha"},
    "resilience": {"activeRegions": ["eu-west-2", "eu-central-1"], "paymentCorrelationTraceEnabled": True,
                   "driftAlertThresholdMinor": 0, "tlsMinVersion": "1.3"},
}

FLAWED_BUNDLE: dict[str, Any] = {
    "accounts": {"currencies": ["gbp"], "minorUnitPrecision": {"gbp": 2}, "integerMinorUnitsOnly": False,
                 "ledgerDebitsMinor": 100_00, "ledgerCreditsMinor": 99_99},
    "incoming": {"idempotencyKeyRequired": False, "idempotencyTtlSeconds": 30, "webhookSignatureVerified": False,
                 "segregatedReconciliationAccount": False, "unmatchedAction": "drop"},
    "outgoing": {"settlementRails": ["wire_custom"], "maxTransferMinor": 20_000_000_00,
                 "railCapMinor": 10_000_000_00, "dualApprovalThresholdMinor": 0, "cutoffUtcConfigured": False},
    "fx": {"quoteLocked": False, "quoteTtlSeconds": 900, "roundingPolicy": "truncate", "feeAttribution": "unknown"},
    "resilience": {"activeRegions": ["eu-west-2"], "paymentCorrelationTraceEnabled": False,
                   "driftAlertThresholdMinor": 500, "tlsMinVersion": "1.0"},
}


def _mutate(section: str, key: str, value: Any) -> dict[str, Any]:
    bundle = copy.deepcopy(HARDENED_BUNDLE)
    bundle[section][key] = value
    return bundle


def test_normal_hardened_and_flawed_scores() -> None:
    hardened = audit_money_flows(HARDENED_BUNDLE, target_name="hardened-money-flows")
    flawed = audit_money_flows(FLAWED_BUNDLE, target_name="flawed-money-flows")
    assert (hardened.passed, hardened.score, hardened.failed_count) == (True, 100, 0)
    assert (flawed.passed, flawed.score, flawed.failed_count) == (False, 0, 5)


def test_empty_input_rejected() -> None:
    with pytest.raises(PreflightConfigError) as exc:
        extract_money_flows_spec({})
    assert exc.value.code == "EMPTY_SPEC"


def test_malformed_inputs_rejected() -> None:
    for bad in ([], _mutate("accounts", "ledgerDebitsMinor", 100.50),
                _mutate("outgoing", "dualApprovalThresholdMinor", True), _mutate("fx", "roundingPolicy", 123)):
        with pytest.raises(PreflightConfigError):
            extract_money_flows_spec(bad)  # type: ignore[arg-type]


def test_boundary_values() -> None:
    edge = copy.deepcopy(HARDENED_BUNDLE)
    edge["incoming"]["idempotencyTtlSeconds"] = 86400
    edge["outgoing"]["maxTransferMinor"] = edge["outgoing"]["railCapMinor"]
    edge["outgoing"]["dualApprovalThresholdMinor"] = 1
    edge["fx"]["quoteTtlSeconds"] = 300
    edge["resilience"]["tlsMinVersion"] = "1.2"
    assert audit_money_flows(edge).failed_count == 0
    for mut in (("incoming", "idempotencyTtlSeconds", 86399), ("outgoing", "maxTransferMinor", 10_000_000_01),
                ("fx", "quoteTtlSeconds", 301), ("resilience", "driftAlertThresholdMinor", 1)):
        assert audit_money_flows(_mutate(*mut)).failed_count == 1


def test_missing_or_corrupt_file_and_unknown_pack(tmp_path: Path) -> None:
    with pytest.raises(PreflightConfigError):
        audit_money_flows_file(tmp_path / "missing.json")
    bad = tmp_path / "bad.json"
    bad.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(PreflightConfigError):
        audit_money_flows_file(bad)
    with pytest.raises(PreflightConfigError):
        audit_money_flows(HARDENED_BUNDLE, packs=["nonexistent_pack"])


def test_zero_sum_ledger_and_suite_separation_property(tmp_path: Path) -> None:
    cases = {
        "hardened": HARDENED_BUNDLE, "flawed": FLAWED_BUNDLE,
        "unbalanced_ledger": _mutate("accounts", "ledgerCreditsMinor", 124_999_99),
        "float_balances": _mutate("accounts", "integerMinorUnitsOnly", False),
        "no_idempotency": _mutate("incoming", "idempotencyKeyRequired", False),
        "unsigned_webhook": _mutate("incoming", "webhookSignatureVerified", False),
        "silent_drop": _mutate("incoming", "unmatchedAction", "drop"),
        "over_rail_cap": _mutate("outgoing", "maxTransferMinor", 10_000_000_01),
        "no_dual_approval": _mutate("outgoing", "dualApprovalThresholdMinor", 0),
        "stale_fx_quote": _mutate("fx", "quoteTtlSeconds", 600),
        "single_region": _mutate("resilience", "activeRegions", ["eu-west-2"]),
        "weak_tls": _mutate("resilience", "tlsMinVersion", "1.1"),
    }
    summary = evaluate_money_flows_suite(cases)
    assert (summary["total_cases"], summary["hardened_score"], summary["flawed_score"]) == (12, 100, 0)
    assert summary["max_degraded_score"] == 80
    f = tmp_path / "hardened.json"
    f.write_text(json.dumps(HARDENED_BUNDLE), encoding="utf-8")
    assert audit_money_flows_file(f).score == 100
