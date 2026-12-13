"""Tests for production RAG, guardrail, and cost/latency routing preflight."""

from __future__ import annotations

import copy
from pathlib import Path

import pytest

from cloud_preflight import (
    PreflightConfigError,
    audit_rag_llm_ops,
    evaluate_rag_llm_ops_suite,
    verify_report,
)
from cloud_preflight.cli import main

HARDENED_RAG_BUNDLE = {
    "retrieval": {
        "topK": 8,
        "chunkTokens": 512,
        "embeddingModel": "text-embedding-3-large@2026-01",
        "similarityThreshold": 0.72,
        "vectorEndpoint": "https://vec.internal.example/v1/query",
    },
    "prompts": {
        "version": "v2.4.1",
        "structuredSchemaEnforced": True,
        "contextDelimiter": "<retrieved_context>",
    },
    "guardrails": {
        "promptInjectionGuard": True,
        "toolAllowlist": ["sql_read", "schema_lookup"],
        "maxToolSteps": 6,
    },
    "routing": {
        "semanticCacheEnabled": True,
        "tieredModelRouter": True,
        "p95LatencyBudgetMs": 4500,
        "maxCostPerTaskUsd": 0.04,
    },
    "evaluation": {
        "goldenCaseCount": 16,
        "minFaithfulnessScore": 0.90,
        "seed": 42,
    },
}


def _case(overrides: dict | None = None) -> dict:
    b = copy.deepcopy(HARDENED_RAG_BUNDLE)
    for sec, vals in (overrides or {}).items():
        b[sec].update(vals)
    return b


def test_normal_hardened_and_flawed_rag_bundles() -> None:
    ok = audit_rag_llm_ops(HARDENED_RAG_BUNDLE, target_name="prod-rag")
    assert ok.passed is True
    assert ok.score == 100
    assert ok.evaluated_rules_count == 6

    bad = _case({
        "retrieval": {"topK": 40, "similarityThreshold": 0.3, "vectorEndpoint": "http://vec.local"},
        "prompts": {"version": "latest", "structuredSchemaEnforced": False},
        "guardrails": {"promptInjectionGuard": False, "maxToolSteps": 25},
        "routing": {"semanticCacheEnabled": False, "p95LatencyBudgetMs": 30000},
        "evaluation": {"goldenCaseCount": 4, "minFaithfulnessScore": 0.5},
    })
    fail = audit_rag_llm_ops(bad, target_name="bad-rag")
    assert fail.passed is False
    assert fail.score == 0
    assert fail.failed_count == 6


def test_empty_inputs_raise_empty_spec() -> None:
    with pytest.raises(PreflightConfigError) as exc:
        audit_rag_llm_ops({})
    assert exc.value.code == "EMPTY_SPEC"


def test_malformed_inputs_raise_malformed_spec() -> None:
    for bad in ("not-a-dict", {"retrieval": "bad"}, {"retrieval": {}, "guardrails": {"toolAllowlist": "sql"}}):
        with pytest.raises(PreflightConfigError) as exc:
            audit_rag_llm_ops(bad)  # type: ignore[arg-type]
        assert exc.value.code == "MALFORMED_SPEC"


def test_boundary_values_for_retrieval_tools_and_eval_counts() -> None:
    assert audit_rag_llm_ops(_case({"retrieval": {"topK": 20}, "guardrails": {"maxToolSteps": 12}, "evaluation": {"goldenCaseCount": 12}})).passed is True
    over_k = audit_rag_llm_ops(_case({"retrieval": {"topK": 21}}))
    over_steps = audit_rag_llm_ops(_case({"guardrails": {"maxToolSteps": 13}}))
    under_eval = audit_rag_llm_ops(_case({"evaluation": {"goldenCaseCount": 11}}))
    assert "RAG-RET-001" in {f.rule_id for f in over_k.findings if not f.passed}
    assert "RAG-SEC-001" in {f.rule_id for f in over_steps.findings if not f.passed}
    assert "RAG-EVAL-001" in {f.rule_id for f in under_eval.findings if not f.passed}


def test_dependency_failure_missing_pack_and_cli_missing_file(tmp_path: Path) -> None:
    with pytest.raises(PreflightConfigError) as exc:
        audit_rag_llm_ops(HARDENED_RAG_BUNDLE, packs_dir=tmp_path / "missing")
    assert exc.value.code == "PACK_NOT_FOUND"
    assert main(["audit-rag-llm-ops", str(tmp_path / "missing.json")]) == 1


def test_property_idempotence_conservation_and_fixed_12_case_eval_suite() -> None:
    cases = [
        {"name": "01-hardened", "bundle": _case(), "expected_passed": True},
        {"name": "02-unpinned-embed", "bundle": _case({"retrieval": {"embeddingModel": "latest"}}), "expected_passed": False},
        {"name": "03-huge-chunks", "bundle": _case({"retrieval": {"chunkTokens": 4096}}), "expected_passed": False},
        {"name": "04-low-similarity", "bundle": _case({"retrieval": {"similarityThreshold": 0.45}}), "expected_passed": False},
        {"name": "05-unpinned-prompt", "bundle": _case({"prompts": {"version": "unversioned"}}), "expected_passed": False},
        {"name": "06-no-schema", "bundle": _case({"prompts": {"structuredSchemaEnforced": False}}), "expected_passed": False},
        {"name": "07-no-delimiter", "bundle": _case({"prompts": {"contextDelimiter": ""}}), "expected_passed": False},
        {"name": "08-no-injection-guard", "bundle": _case({"guardrails": {"promptInjectionGuard": False}}), "expected_passed": False},
        {"name": "09-empty-tools", "bundle": _case({"guardrails": {"toolAllowlist": []}}), "expected_passed": False},
        {"name": "10-no-cache-or-router", "bundle": _case({"routing": {"semanticCacheEnabled": False}}), "expected_passed": False},
        {"name": "11-low-faithfulness", "bundle": _case({"evaluation": {"minFaithfulnessScore": 0.70}}), "expected_passed": False},
        {"name": "12-plain-http-endpoint", "bundle": _case({"retrieval": {"vectorEndpoint": "http://10.0.0.5:8000"}}), "expected_passed": False},
    ]
    r1 = evaluate_rag_llm_ops_suite(cases)
    r2 = evaluate_rag_llm_ops_suite(cases)
    assert r1["cases_in"] == 12
    assert r1["matched"] == 12
    assert r1["matched"] + r1["mismatched"] == r1["cases_in"]
    assert r2["matched"] == r1["matched"]
    rep = audit_rag_llm_ops(HARDENED_RAG_BUNDLE)
    assert rep.passed_count + rep.failed_count == rep.evaluated_rules_count
    assert verify_report(rep.to_dict())["score"] == 100
