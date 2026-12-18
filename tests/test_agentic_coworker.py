"""Tests for enterprise AI coworker, LangGraph/MCP/A2A, React/FastAPI, and Kubernetes preflight."""

from __future__ import annotations

import copy
import json
from pathlib import Path
import pytest

from cloud_preflight import (
    PreflightConfigError,
    audit_agentic_coworker,
    audit_agentic_coworker_file,
    evaluate_agentic_coworker_suite,
    verify_report,
)
from cloud_preflight.cli import main

HARDENED_COWORKER_BUNDLE: dict[str, object] = {
    "orchestrator": {"framework": "langgraph", "checkpointingEnabled": True, "maxRecursionLimit": 12, "idempotentResumeKey": True, "deadLetterFallback": "dlq-coworker"},
    "protocols": {"mcpServers": [{"name": "docs-kb", "version": "1.4.2", "allowedTools": ["search_docs"], "endpoint": "https://mcp.internal.example/docs"}], "a2aSignedTokens": True, "allowUnboundedTools": False},
    "guardrails": {"humanApprovalRequired": True, "tenantIsolationEnabled": True, "secretRedactionEnabled": True},
    "runtime": {"frontend": "react", "backend": "fastapi", "healthEndpoint": "/healthz", "k8sRunAsNonRoot": True, "cpuMillicores": 500, "memoryMib": 1024, "probesConfigured": True},
    "observability": {"otelTracingEnabled": True, "offlineEvalPassRatePct": 94.0, "evalCaseCount": 12, "liveLlmInUnitTests": False},
    "endpoints": ["https://coworker-api.internal.example", "https://a2a.internal.example/agent"],
}


def _flawed_bundle() -> dict[str, object]:
    return {
        "orchestrator": {"framework": "langgraph", "checkpointingEnabled": False, "maxRecursionLimit": 0, "idempotentResumeKey": False, "deadLetterFallback": ""},
        "protocols": {"mcpServers": [{"name": "kb", "version": "latest", "allowedTools": []}], "a2aSignedTokens": False, "allowUnboundedTools": True},
        "guardrails": {"humanApprovalRequired": False, "tenantIsolationEnabled": False, "secretRedactionEnabled": False},
        "runtime": {"frontend": "react", "backend": "unknown", "healthEndpoint": "", "k8sRunAsNonRoot": False, "cpuMillicores": 0, "memoryMib": 0, "probesConfigured": False},
        "observability": {"otelTracingEnabled": False, "offlineEvalPassRatePct": 60.0, "evalCaseCount": 3, "liveLlmInUnitTests": True},
        "endpoints": ["http://insecure-agent.internal.example"],
    }


def test_normal_hardened_and_flawed_coworker_bundles() -> None:
    hardened = audit_agentic_coworker(HARDENED_COWORKER_BUNDLE, target_name="prod-coworker")
    assert hardened.passed is True and hardened.score == 100 and hardened.failed_count == 0 and hardened.evaluated_rules_count == 6
    flawed = audit_agentic_coworker(_flawed_bundle(), target_name="flawed-coworker")
    assert flawed.passed is False and flawed.score == 0 and flawed.failed_count == 6


def test_empty_input_raises_empty_spec() -> None:
    with pytest.raises(PreflightConfigError) as exc_empty:
        audit_agentic_coworker({})
    assert exc_empty.value.code == "EMPTY_SPEC"
    bad_servers = copy.deepcopy(HARDENED_COWORKER_BUNDLE)
    bad_servers["protocols"]["mcpServers"] = []  # type: ignore[index]
    with pytest.raises(PreflightConfigError) as exc_mcp:
        audit_agentic_coworker(bad_servers)
    assert exc_mcp.value.code == "EMPTY_SPEC"


def test_malformed_input_raises_malformed_spec() -> None:
    with pytest.raises(PreflightConfigError) as exc_type:
        audit_agentic_coworker(["bad"])  # type: ignore[arg-type]
    assert exc_type.value.code == "MALFORMED_SPEC"
    bad_num = copy.deepcopy(HARDENED_COWORKER_BUNDLE)
    bad_num["orchestrator"]["maxRecursionLimit"] = "12"  # type: ignore[index]
    with pytest.raises(PreflightConfigError) as exc_num:
        audit_agentic_coworker(bad_num)
    assert exc_num.value.code == "MALFORMED_SPEC"


def test_boundary_values_for_recursion_eval_rate_and_resources() -> None:
    over = copy.deepcopy(HARDENED_COWORKER_BUNDLE)
    over["orchestrator"]["maxRecursionLimit"] = 26  # type: ignore[index]
    over["observability"]["offlineEvalPassRatePct"] = 89.9  # type: ignore[index]
    failed = {f.rule_id for f in audit_agentic_coworker(over).findings if not f.passed}
    assert "ACW-001" in failed and "ACW-005" in failed
    exact = copy.deepcopy(HARDENED_COWORKER_BUNDLE)
    exact["orchestrator"]["maxRecursionLimit"] = 25  # type: ignore[index]
    exact["observability"]["offlineEvalPassRatePct"] = 90.0  # type: ignore[index]
    exact["observability"]["evalCaseCount"] = 10  # type: ignore[index]
    assert audit_agentic_coworker(exact).score == 100


def test_dependency_failure_missing_pack_and_cli_missing_file(tmp_path: Path) -> None:
    with pytest.raises(PreflightConfigError) as exc_pack:
        audit_agentic_coworker(HARDENED_COWORKER_BUNDLE, packs_dir=tmp_path / "missing")
    assert exc_pack.value.code == "PACK_NOT_FOUND"
    with pytest.raises(PreflightConfigError) as exc_file:
        audit_agentic_coworker_file(tmp_path / "absent.json")
    assert exc_file.value.code == "SPEC_NOT_FOUND"
    assert main(["audit-agentic-coworker", str(tmp_path / "absent.json")]) == 1


def test_property_score_conservation_monotonicity_and_rubric() -> None:
    rep = audit_agentic_coworker(HARDENED_COWORKER_BUNDLE)
    assert rep.passed_count + rep.failed_count == rep.evaluated_rules_count and 0 <= rep.score <= rep.max_score == 100
    assert verify_report(rep.to_dict())["score"] == 100
    degraded = copy.deepcopy(HARDENED_COWORKER_BUNDLE)
    degraded["guardrails"]["humanApprovalRequired"] = False  # type: ignore[index]
    assert audit_agentic_coworker(degraded).score < rep.score


def test_eval_suite_and_cli_ledger(tmp_path: Path) -> None:
    suite = evaluate_agentic_coworker_suite()
    assert suite["total_cases"] == 12 and suite["baseline_score"] < suite["after_score"] == 12
    bundle_path = tmp_path / "coworker.json"
    ledger_path = tmp_path / "ledger.jsonl"
    bundle_path.write_text(json.dumps(HARDENED_COWORKER_BUNDLE), encoding="utf-8")
    assert main(["audit-agentic-coworker", str(bundle_path), "--ledger", str(ledger_path)]) == 0
    assert len(ledger_path.read_text(encoding="utf-8").strip().splitlines()) == 1
