"""OpenTelemetry GenAI tracing, responsible-AI safety, and copilot preflight validator."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .preflight import PreflightConfigError, PreflightReport, audit_workspace

REQUIRED_OTEL_GENAI_ATTRS = frozenset({
    "gen_ai.system",
    "gen_ai.request.model",
    "gen_ai.usage.input_tokens",
    "gen_ai.usage.output_tokens",
})
VALID_FALLBACK_BEHAVIORS = frozenset({"refuse", "escalate", "safe_default"})


def _num(val: Any) -> float | None:
    if isinstance(val, (int, float)) and not isinstance(val, bool):
        return float(val)
    return None


def _section(bundle: dict[str, Any], key: str) -> dict[str, Any]:
    val = bundle.get(key)
    if val is None:
        return {}
    if not isinstance(val, dict):
        raise PreflightConfigError("MALFORMED_SPEC", f"'{key}' must be a JSON object")
    return val


def _str_list(val: Any, field_name: str) -> list[str]:
    if val is None:
        return []
    if not isinstance(val, list) or not all(isinstance(x, str) for x in val):
        raise PreflightConfigError("MALFORMED_SPEC", f"'{field_name}' must be a list of strings")
    return [x.strip() for x in val if x.strip()]


def extract_responsible_ai_spec(bundle: dict[str, Any]) -> dict[str, Any]:
    """Normalize an AI tracing, privacy, guardrail, copilot, and eval manifest into a preflight spec."""
    if not isinstance(bundle, dict):
        raise PreflightConfigError("MALFORMED_SPEC", "Responsible-AI tracing bundle must be a JSON object")
    if not bundle:
        raise PreflightConfigError("EMPTY_SPEC", "Responsible-AI tracing bundle must be non-empty")

    tracing = _section(bundle, "tracing")
    privacy = _section(bundle, "privacy")
    safety = _section(bundle, "safety")
    copilot = _section(bundle, "copilot")
    evaluation = _section(bundle, "evaluation")

    attrs = set(_str_list(tracing.get("requiredSpanAttributes"), "tracing.requiredSpanAttributes"))
    sample_rate = _num(tracing.get("samplingRate"))
    export_ms = _num(tracing.get("spanExporterTimeoutMs"))
    trace_ok = (
        tracing.get("otelEnabled") is True
        and REQUIRED_OTEL_GENAI_ATTRS.issubset(attrs)
        and sample_rate is not None and 0.0 < sample_rate <= 1.0
        and export_ms is not None and 0.0 < export_ms <= 10000.0
    )

    blocked_patterns = _str_list(privacy.get("blockedPatterns"), "privacy.blockedPatterns")
    privacy_ok = (
        privacy.get("redactBeforeExport") is True
        and len(blocked_patterns) > 0
        and privacy.get("rawPromptLogging") is False
    )

    max_tox = _num(safety.get("maxToxicityScore"))
    fallback = str(safety.get("fallbackBehavior", "")).strip().lower()
    safety_ok = (
        max_tox is not None and 0.0 < max_tox <= 0.35
        and safety.get("biasAuditEnabled") is True
        and safety.get("humanApprovalForMutations") is True
        and fallback in VALID_FALLBACK_BEHAVIORS
    )

    tools = _str_list(copilot.get("allowedTools"), "copilot.allowedTools")
    max_steps = _num(copilot.get("maxToolSteps"))
    copilot_ok = (
        len(tools) > 0
        and "*" not in tools
        and max_steps is not None and 1.0 <= max_steps <= 10.0
        and copilot.get("sandboxedExecution") is True
    )

    ds_count = _num(evaluation.get("goldenDatasetCount"))
    groundedness = _num(evaluation.get("minGroundednessScore"))
    seed = evaluation.get("seed")
    eval_ok = (
        ds_count is not None and ds_count >= 12.0
        and groundedness is not None and 0.85 <= groundedness <= 1.0
        and evaluation.get("regressionBlockEnabled") is True
        and isinstance(seed, int) and not isinstance(seed, bool)
    )

    endpoint = str(tracing.get("collectorEndpoint", "")).strip()
    return {
        "trace_telemetry_valid": trace_ok,
        "pii_redaction_gate_valid": privacy_ok,
        "safety_guardrails_valid": safety_ok,
        "copilot_tool_scope_valid": copilot_ok,
        "responsible_eval_gate_valid": eval_ok,
        "collector_endpoint_urls": [endpoint] if endpoint else [],
    }


def audit_responsible_ai_tracing(
    bundle: dict[str, Any],
    *,
    target_name: str = "responsible-ai-tracing",
    packs: list[str] | None = None,
    min_score: int = 80,
    packs_dir: Path | None = None,
) -> PreflightReport:
    """Audit a GenAI OpenTelemetry tracing, responsible-AI guardrail, and copilot bundle."""
    spec = extract_responsible_ai_spec(bundle)
    return audit_workspace(
        spec,
        packs if packs is not None else ["responsible_ai_tracing"],
        target_name=target_name,
        min_score=min_score,
        packs_dir=packs_dir,
    )


def evaluate_responsible_ai_suite(
    cases: list[dict[str, Any]],
    *,
    packs_dir: Path | None = None,
) -> dict[str, Any]:
    """Run fixed offline eval cases deterministically and return matched/mismatched accounting."""
    if not isinstance(cases, list) or not cases:
        raise PreflightConfigError("EMPTY_SPEC", "Evaluation suite must be a non-empty list of cases")
    results: list[dict[str, Any]] = []
    matched = 0
    for idx, case in enumerate(cases):
        if not isinstance(case, dict) or "bundle" not in case or "expected_passed" not in case:
            raise PreflightConfigError("MALFORMED_SPEC", f"Eval case {idx} missing 'bundle' or 'expected_passed'")
        name = str(case.get("name") or f"case-{idx + 1}")
        report = audit_responsible_ai_tracing(case["bundle"], target_name=name, packs_dir=packs_dir)
        is_match = report.passed is bool(case["expected_passed"])
        if is_match:
            matched += 1
        results.append({
            "name": name,
            "passed": report.passed,
            "expected": bool(case["expected_passed"]),
            "matched": is_match,
            "score": report.score,
        })
    total = len(cases)
    return {"cases_in": total, "matched": matched, "mismatched": total - matched, "results": results}
