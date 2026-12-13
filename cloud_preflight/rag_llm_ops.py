"""Production RAG, prompt-guardrail, and cost/latency model routing preflight validator."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .preflight import PreflightConfigError, PreflightReport, audit_workspace


def _num(val: Any) -> float | None:
    if isinstance(val, (int, float)) and not isinstance(val, bool):
        return float(val)
    return None


def _require_section(bundle: dict[str, Any], key: str) -> dict[str, Any]:
    val = bundle.get(key)
    if val is None:
        return {}
    if not isinstance(val, dict):
        raise PreflightConfigError("MALFORMED_SPEC", f"'{key}' must be a JSON object")
    return val


def extract_rag_llm_ops_spec(bundle: dict[str, Any]) -> dict[str, Any]:
    """Normalize a production RAG/agent deployment manifest into a preflight spec."""
    if not isinstance(bundle, dict):
        raise PreflightConfigError("MALFORMED_SPEC", "RAG/LLM-ops bundle must be a JSON object")
    if not bundle:
        raise PreflightConfigError("EMPTY_SPEC", "RAG/LLM-ops bundle must be non-empty")

    ret = _require_section(bundle, "retrieval")
    prompts = _require_section(bundle, "prompts")
    guards = _require_section(bundle, "guardrails")
    routing = _require_section(bundle, "routing")
    ev = _require_section(bundle, "evaluation")

    top_k = _num(ret.get("topK"))
    chunk_tok = _num(ret.get("chunkTokens"))
    sim = _num(ret.get("similarityThreshold"))
    embed = str(ret.get("embeddingModel", "")).strip().lower()
    retrieval_ok = (
        top_k is not None and 1 <= top_k <= 20
        and chunk_tok is not None and 1 <= chunk_tok <= 1024
        and sim is not None and 0.60 <= sim <= 1.0
        and bool(embed) and "latest" not in embed and "unversioned" not in embed
    )

    pver = str(prompts.get("version", "")).strip().lower()
    prompt_ok = (
        bool(pver) and pver not in {"latest", "unversioned", "dev"}
        and prompts.get("structuredSchemaEnforced") is True
        and bool(str(prompts.get("contextDelimiter", "")).strip())
    )

    tools = guards.get("toolAllowlist")
    if tools is not None and not isinstance(tools, list):
        raise PreflightConfigError("MALFORMED_SPEC", "'guardrails.toolAllowlist' must be a list")
    steps = _num(guards.get("maxToolSteps"))
    tools_ok = isinstance(tools, list) and len(tools) > 0 and all(isinstance(t, str) and bool(t.strip()) for t in tools)
    guardrails_ok = (
        guards.get("promptInjectionGuard") is True
        and tools_ok
        and steps is not None and 1 <= steps <= 12
    )

    p95 = _num(routing.get("p95LatencyBudgetMs"))
    cost = _num(routing.get("maxCostPerTaskUsd"))
    routing_ok = (
        routing.get("semanticCacheEnabled") is True
        and routing.get("tieredModelRouter") is True
        and p95 is not None and 0 < p95 <= 15000
        and cost is not None and cost > 0
    )

    cases_n = _num(ev.get("goldenCaseCount"))
    faith = _num(ev.get("minFaithfulnessScore"))
    eval_ok = (
        cases_n is not None and cases_n >= 12
        and faith is not None and 0.85 <= faith <= 1.0
        and isinstance(ev.get("seed"), int) and not isinstance(ev.get("seed"), bool)
    )

    endpoint = str(ret.get("vectorEndpoint", "")).strip()
    return {
        "retrieval_contract_valid": retrieval_ok,
        "prompt_output_contract_valid": prompt_ok,
        "agent_guardrails_enforced": guardrails_ok,
        "cost_latency_routing_configured": routing_ok,
        "golden_eval_gate_ready": eval_ok,
        "vector_endpoint_urls": [endpoint] if endpoint else [],
    }


def audit_rag_llm_ops(
    bundle: dict[str, Any],
    *,
    target_name: str = "rag-llm-ops",
    packs: list[str] | None = None,
    min_score: int = 80,
    packs_dir: Path | None = None,
) -> PreflightReport:
    """Audit a RAG, prompt-guardrail, and cost/latency routing bundle."""
    spec = extract_rag_llm_ops_spec(bundle)
    return audit_workspace(
        spec,
        packs if packs is not None else ["rag_llm_ops"],
        target_name=target_name,
        min_score=min_score,
        packs_dir=packs_dir,
    )


def evaluate_rag_llm_ops_suite(
    cases: list[dict[str, Any]],
    *,
    packs_dir: Path | None = None,
) -> dict[str, Any]:
    """Run fixed offline eval cases deterministically and return case accounting."""
    if not isinstance(cases, list) or not cases:
        raise PreflightConfigError("EMPTY_SPEC", "Evaluation suite must be a non-empty list of cases")
    results: list[dict[str, Any]] = []
    matched = 0
    for idx, case in enumerate(cases):
        if not isinstance(case, dict) or "bundle" not in case or "expected_passed" not in case:
            raise PreflightConfigError("MALFORMED_SPEC", f"Eval case {idx} missing 'bundle' or 'expected_passed'")
        name = str(case.get("name") or f"case-{idx + 1}")
        report = audit_rag_llm_ops(case["bundle"], target_name=name, packs_dir=packs_dir)
        is_match = report.passed is bool(case["expected_passed"])
        if is_match:
            matched += 1
        results.append({"name": name, "passed": report.passed, "expected": bool(case["expected_passed"]), "matched": is_match, "score": report.score})
    total = len(cases)
    return {"cases_in": total, "matched": matched, "mismatched": total - matched, "results": results}
