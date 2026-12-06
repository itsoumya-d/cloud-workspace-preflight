"""Tests for AI gateway, model routing, spend attribution, and MCP runtime preflight."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from cloud_preflight import PreflightConfigError, audit_ai_platform, verify_report
from cloud_preflight.bench import FLAWED_AI_PLATFORM_BUNDLE, HARDENED_AI_PLATFORM_BUNDLE
from cloud_preflight.cli import main


def test_normal_hardened_and_flawed_ai_platform_bundles() -> None:
    hardened = audit_ai_platform(HARDENED_AI_PLATFORM_BUNDLE, target_name="prod-ai-gw")
    assert hardened.passed is True
    assert hardened.score == 100
    assert hardened.failed_count == 0
    assert hardened.evaluated_rules_count == 6

    flawed = audit_ai_platform(FLAWED_AI_PLATFORM_BUNDLE, target_name="flawed-ai-gw")
    assert flawed.passed is False
    assert flawed.score == 0
    assert flawed.failed_count == 6
    assert flawed.critical_failures == 3


def test_empty_inputs_raise_empty_spec() -> None:
    with pytest.raises(PreflightConfigError) as exc_empty:
        audit_ai_platform({})
    assert exc_empty.value.code == "EMPTY_SPEC"

    with pytest.raises(PreflightConfigError) as exc_routes:
        audit_ai_platform({"gateway": {"authEnabled": True, "routes": []}})
    assert exc_routes.value.code == "EMPTY_SPEC"


def test_malformed_inputs_raise_malformed_spec() -> None:
    with pytest.raises(PreflightConfigError) as exc_type:
        audit_ai_platform("not-a-dict")  # type: ignore[arg-type]
    assert exc_type.value.code == "MALFORMED_SPEC"

    with pytest.raises(PreflightConfigError) as exc_route:
        audit_ai_platform({"gateway": {"routes": [{"provider": "anthropic"}]}, "mcp_servers": []})
    assert exc_route.value.code == "MALFORMED_SPEC"

    with pytest.raises(PreflightConfigError) as exc_mcp:
        audit_ai_platform({"gateway": {"routes": [{"provider": "openai", "model": "gpt-5"}]}, "mcp_servers": "bad"})
    assert exc_mcp.value.code == "MALFORMED_SPEC"


def test_boundary_values_for_budget_and_timeout() -> None:
    zero_budget = json.loads(json.dumps(HARDENED_AI_PLATFORM_BUNDLE))
    zero_budget["gateway"]["routes"][0]["spendBudgetUsd"] = 0
    zero_budget["gateway"]["routes"][0]["timeoutMs"] = 0
    rep_zero = audit_ai_platform(zero_budget)
    failed_ids = {f.rule_id for f in rep_zero.findings if not f.passed}
    assert "AI-COST-001" in failed_ids
    assert "AI-GW-002" in failed_ids

    min_positive = json.loads(json.dumps(HARDENED_AI_PLATFORM_BUNDLE))
    min_positive["gateway"]["routes"][0]["spendBudgetUsd"] = 0.01
    min_positive["gateway"]["routes"][0]["timeoutMs"] = 1
    rep_min = audit_ai_platform(min_positive)
    assert rep_min.passed is True
    assert rep_min.score == 100


def test_dependency_failure_missing_pack_and_cli_missing_file(tmp_path: Path) -> None:
    with pytest.raises(PreflightConfigError) as exc_pack:
        audit_ai_platform(HARDENED_AI_PLATFORM_BUNDLE, packs_dir=tmp_path / "missing-packs")
    assert exc_pack.value.code == "PACK_NOT_FOUND"

    rc = main(["audit-ai-platform", str(tmp_path / "does-not-exist.json")])
    assert rc == 1


def test_property_score_conservation_monotonicity_and_rubric() -> None:
    hardened_rep = audit_ai_platform(HARDENED_AI_PLATFORM_BUNDLE)
    assert hardened_rep.passed_count + hardened_rep.failed_count == hardened_rep.evaluated_rules_count
    assert 0 <= hardened_rep.score <= hardened_rep.max_score == 100

    rubric = verify_report(hardened_rep.to_dict())
    assert rubric["score"] == 100

    degraded = json.loads(json.dumps(HARDENED_AI_PLATFORM_BUNDLE))
    degraded["mcp_servers"].append({"name": "shell-unpinned", "version": "latest", "endpoint": "http://mcp.internal", "allowedTools": [], "unrestrictedShell": True})
    degraded_rep = audit_ai_platform(degraded)
    assert degraded_rep.score <= hardened_rep.score
    assert degraded_rep.score < 100


def test_cli_audit_ai_platform_writes_ledger(tmp_path: Path) -> None:
    bundle_path = tmp_path / "ai.json"
    ledger_path = tmp_path / "ledger.jsonl"
    bundle_path.write_text(json.dumps(HARDENED_AI_PLATFORM_BUNDLE), encoding="utf-8")
    assert main(["audit-ai-platform", str(bundle_path), "--ledger", str(ledger_path)]) == 0
    lines = ledger_path.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 1
    assert json.loads(lines[0])["score"] == 100
