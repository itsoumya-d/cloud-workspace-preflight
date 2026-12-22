"""Tests for OpenTelemetry GenAI tracing, responsible-AI safety, and copilot preflight."""

from __future__ import annotations

import copy
from pathlib import Path

import pytest

from cloud_preflight import (
    PreflightConfigError,
    audit_responsible_ai_tracing,
    evaluate_responsible_ai_suite,
    verify_report,
)
from cloud_preflight.cli import main

HARDENED_RAI_BUNDLE = {
    "tracing": {
        "otelEnabled": True,
        "requiredSpanAttributes": [
            "gen_ai.system",
            "gen_ai.request.model",
            "gen_ai.usage.input_tokens",
            "gen_ai.usage.output_tokens",
        ],
        "samplingRate": 0.25,
        "spanExporterTimeoutMs": 5000,
        "collectorEndpoint": "https://otel.internal.example/v1/traces",
    },
    "privacy": {
        "redactBeforeExport": True,
        "blockedPatterns": ["email", "ssn", "api_key"],
        "rawPromptLogging": False,
    },
    "safety": {
        "maxToxicityScore": 0.20,
        "biasAuditEnabled": True,
        "humanApprovalForMutations": True,
        "fallbackBehavior": "escalate",
    },
    "copilot": {
        "allowedTools": ["trace_query", "dataset_diff", "eval_run"],
        "maxToolSteps": 6,
        "sandboxedExecution": True,
    },
    "evaluation": {
        "goldenDatasetCount": 16,
        "minGroundednessScore": 0.90,
        "regressionBlockEnabled": True,
        "seed": 42,
    },
}


def _case(overrides: dict | None = None) -> dict:
    b = copy.deepcopy(HARDENED_RAI_BUNDLE)
    for sec, vals in (overrides or {}).items():
        b[sec].update(vals)
    return b


def test_normal_hardened_and_flawed_bundles() -> None:
    ok = audit_responsible_ai_tracing(HARDENED_RAI_BUNDLE, target_name="prod-copilot")
    assert ok.passed is True
    assert ok.score == 100
    assert ok.evaluated_rules_count == 6

    bad = _case({
        "tracing": {"otelEnabled": False, "samplingRate": 0.0, "collectorEndpoint": "http://otel.local"},
        "privacy": {"redactBeforeExport": False, "blockedPatterns": [], "rawPromptLogging": True},
        "safety": {"maxToxicityScore": 0.85, "biasAuditEnabled": False, "humanApprovalForMutations": False},
        "copilot": {"allowedTools": ["*"], "maxToolSteps": 20, "sandboxedExecution": False},
        "evaluation": {"goldenDatasetCount": 3, "minGroundednessScore": 0.4, "regressionBlockEnabled": False},
    })
    fail = audit_responsible_ai_tracing(bad, target_name="bad-copilot")
    assert fail.passed is False
    assert fail.score == 0
    assert fail.failed_count == 6


def test_empty_input_raises_empty_spec() -> None:
    with pytest.raises(PreflightConfigError) as exc:
        audit_responsible_ai_tracing({})
    assert exc.value.code == "EMPTY_SPEC"


def test_malformed_inputs_raise_malformed_spec() -> None:
    for bad in (
        "not-a-dict",
        {"tracing": "bad"},
        {"tracing": {}, "privacy": {"blockedPatterns": "ssn"}},
        {"tracing": {}, "copilot": {"allowedTools": "all"}},
    ):
        with pytest.raises(PreflightConfigError) as exc:
            audit_responsible_ai_tracing(bad)  # type: ignore[arg-type]
        assert exc.value.code == "MALFORMED_SPEC"


def test_boundary_values_for_sampling_toxicity_steps_and_dataset() -> None:
    bound_ok = _case({
        "tracing": {"samplingRate": 1.0, "spanExporterTimeoutMs": 10000},
        "safety": {"maxToxicityScore": 0.35},
        "copilot": {"maxToolSteps": 10},
        "evaluation": {"goldenDatasetCount": 12, "minGroundednessScore": 0.85},
    })
    assert audit_responsible_ai_tracing(bound_ok).passed is True

    bad_tox = audit_responsible_ai_tracing(_case({"safety": {"maxToxicityScore": 0.36}}))
    bad_steps = audit_responsible_ai_tracing(_case({"copilot": {"maxToolSteps": 11}}))
    bad_ds = audit_responsible_ai_tracing(_case({"evaluation": {"goldenDatasetCount": 11}}))
    assert "RAI-SAFE-001" in {f.rule_id for f in bad_tox.findings if not f.passed}
    assert "RAI-COPILOT-001" in {f.rule_id for f in bad_steps.findings if not f.passed}
    assert "RAI-EVAL-001" in {f.rule_id for f in bad_ds.findings if not f.passed}


def test_dependency_failure_missing_pack_and_cli_missing_file(tmp_path: Path) -> None:
    with pytest.raises(PreflightConfigError) as exc:
        audit_responsible_ai_tracing(HARDENED_RAI_BUNDLE, packs_dir=tmp_path / "missing")
    assert exc.value.code == "PACK_NOT_FOUND"
    assert main(["audit-responsible-ai", str(tmp_path / "missing.json")]) == 1


def test_property_invariants_and_12_case_eval_suite() -> None:
    cases = [
        {"name": "01-hardened", "bundle": _case(), "expected_passed": True},
        {"name": "02-otel-disabled", "bundle": _case({"tracing": {"otelEnabled": False}}), "expected_passed": False},
        {"name": "03-missing-semconv-attr", "bundle": _case({"tracing": {"requiredSpanAttributes": ["gen_ai.system"]}}), "expected_passed": False},
        {"name": "04-zero-sampling", "bundle": _case({"tracing": {"samplingRate": 0}}), "expected_passed": False},
        {"name": "05-raw-prompt-logging", "bundle": _case({"privacy": {"rawPromptLogging": True}}), "expected_passed": False},
        {"name": "06-no-pii-redaction", "bundle": _case({"privacy": {"redactBeforeExport": False}}), "expected_passed": False},
        {"name": "07-high-toxicity-cap", "bundle": _case({"safety": {"maxToxicityScore": 0.5}}), "expected_passed": False},
        {"name": "08-no-human-approval", "bundle": _case({"safety": {"humanApprovalForMutations": False}}), "expected_passed": False},
        {"name": "09-wildcard-tool-scope", "bundle": _case({"copilot": {"allowedTools": ["*"]}}), "expected_passed": False},
        {"name": "10-excessive-tool-steps", "bundle": _case({"copilot": {"maxToolSteps": 15}}), "expected_passed": False},
        {"name": "11-small-eval-dataset", "bundle": _case({"evaluation": {"goldenDatasetCount": 6}}), "expected_passed": False},
        {"name": "12-plain-http-collector", "bundle": _case({"tracing": {"collectorEndpoint": "http://10.0.0.8:4318"}}), "expected_passed": False},
    ]
    r1 = evaluate_responsible_ai_suite(cases)
    r2 = evaluate_responsible_ai_suite(cases)
    assert r1["cases_in"] == 12
    assert r1["matched"] == 12
    assert r1["matched"] + r1["mismatched"] == r1["cases_in"]
    assert r2["matched"] == r1["matched"]
    rep = audit_responsible_ai_tracing(HARDENED_RAI_BUNDLE)
    assert rep.passed_count + rep.failed_count == rep.evaluated_rules_count
    assert verify_report(rep.to_dict())["score"] == 100
