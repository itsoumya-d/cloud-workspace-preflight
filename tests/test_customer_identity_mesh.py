"""Tests for cross-source customer identity unification, supplier data contracts, and GDPR activation preflight."""

from __future__ import annotations

import copy
from pathlib import Path

import pytest

from cloud_preflight import (
    PreflightConfigError,
    audit_identity_mesh,
    evaluate_identity_mesh_suite,
    verify_report,
)
from cloud_preflight.cli import main

HARDENED_IDM_BUNDLE = {
    "sources": {
        "systems": ["membership_db", "member_app", "coaching_api", "payments_ledger"],
        "supplierContractsEnforced": True,
        "schemaVersionPinned": "v2026.12",
    },
    "identity": {
        "matchKeys": ["hashed_email", "member_external_id"],
        "survivorshipOrder": ["membership_db", "payments_ledger", "member_app", "coaching_api"],
        "dedupEnabled": True,
    },
    "governance": {
        "gdprConsentRequired": True,
        "piiMaskingEnabled": True,
        "erasureHonored": True,
        "rbacScopedRole": "role_domain_identity_rw",
    },
    "metrics": {
        "requireExplicitUnits": True,
        "allowedUnits": ["minutes", "gbp", "steps"],
        "sampleMetrics": [
            {"name": "session_duration", "value": 45.0, "unit": "minutes"},
            {"name": "monthly_fee", "value": 69.0, "unit": "gbp"},
        ],
    },
    "warehouse": {
        "targetPlatform": "snowflake",
        "dbtContractsEnabled": True,
        "maxMonthlyCostUsd": 2500.0,
        "activationSyncEndpoint": "https://sync.internal.example/v1/member-profile",
    },
}


def _case(overrides: dict | None = None) -> dict:
    b = copy.deepcopy(HARDENED_IDM_BUNDLE)
    for sec, vals in (overrides or {}).items():
        b[sec].update(vals)
    return b


def test_normal_hardened_and_flawed_identity_mesh() -> None:
    ok = audit_identity_mesh(HARDENED_IDM_BUNDLE, target_name="member-mesh")
    assert ok.passed is True
    assert ok.score == 100
    assert ok.evaluated_rules_count == 6

    bad = _case({
        "sources": {"supplierContractsEnforced": False},
        "identity": {"dedupEnabled": False},
        "governance": {"piiMaskingEnabled": False},
        "metrics": {"sampleMetrics": [{"name": "session_duration", "value": 30.0, "unit": ""}]},
        "warehouse": {"activationSyncEndpoint": "http://sync.local"},
    })
    fail = audit_identity_mesh(bad, target_name="bad-mesh")
    assert fail.passed is False
    assert fail.score == 15
    assert fail.failed_count == 5
    v = verify_report(ok.to_dict())
    assert v["passed"] is True
    assert v["score"] == 100


def test_empty_or_missing_manifest_raises() -> None:
    with pytest.raises(PreflightConfigError) as exc:
        audit_identity_mesh({})
    assert exc.value.code == "EMPTY_SPEC"


def test_malformed_sections_and_unitless_metrics_rejected() -> None:
    with pytest.raises(PreflightConfigError) as exc:
        audit_identity_mesh({"sources": "bad"})
    assert exc.value.code == "MALFORMED_SPEC"

    bad_bool = _case({"warehouse": {"maxMonthlyCostUsd": True}})
    res = audit_identity_mesh(bad_bool, min_score=100)
    assert res.passed is False


def test_boundary_explicit_units_and_cost_limits() -> None:
    exact_zero_cost = _case({"warehouse": {"maxMonthlyCostUsd": 0}})
    res_zero = audit_identity_mesh(exact_zero_cost)
    assert any(f.rule_id == "IDM-COST-001" for f in res_zero.findings)

    unitless = _case({"metrics": {"sampleMetrics": [{"name": "steps", "value": 100, "unit": "unknown_unit"}]}})
    res_unit = audit_identity_mesh(unitless)
    assert any(f.rule_id == "IDM-UNIT-001" for f in res_unit.findings)


def test_missing_pack_and_cli_missing_file(tmp_path: Path, capsys) -> None:
    with pytest.raises(PreflightConfigError) as exc:
        audit_identity_mesh(HARDENED_IDM_BUNDLE, packs=["no_such_pack"])
    assert exc.value.code == "PACK_NOT_FOUND"

    rc = main(["audit-identity-mesh", str(tmp_path / "missing.json")])
    assert rc == 1
    assert "SPEC_NOT_FOUND" in capsys.readouterr().err


def test_deterministic_20_bad_input_suite_and_conservation() -> None:
    rep1 = audit_identity_mesh(HARDENED_IDM_BUNDLE)
    rep2 = audit_identity_mesh(HARDENED_IDM_BUNDLE)
    assert rep1.score == rep2.score
    assert rep1.passed_count + rep1.failed_count == rep1.evaluated_rules_count

    suite = evaluate_identity_mesh_suite()
    assert suite["total_cases"] == 20
    assert suite["matched_cases"] == 20
    assert suite["rejected_bad_inputs"] > 0
