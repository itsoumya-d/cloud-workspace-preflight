"""Tests for conversational speech/text NLP chatbot and enterprise connector preflight."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from cloud_preflight import PreflightConfigError, audit_conversational_ai, verify_report
from cloud_preflight.bench import (
    FLAWED_CONVERSATIONAL_AI_BUNDLE,
    HARDENED_CONVERSATIONAL_AI_BUNDLE,
    run_conversational_ai_benchmark,
)
from cloud_preflight.cli import main


def test_normal_hardened_and_flawed_conversational_ai_bundles() -> None:
    hardened = audit_conversational_ai(HARDENED_CONVERSATIONAL_AI_BUNDLE, target_name="prod-conv-ai")
    assert hardened.passed is True
    assert hardened.score == 100
    assert hardened.failed_count == 0
    assert hardened.evaluated_rules_count == 6

    flawed = audit_conversational_ai(FLAWED_CONVERSATIONAL_AI_BUNDLE, target_name="flawed-conv-ai")
    assert flawed.passed is False
    assert flawed.score == 0
    assert flawed.failed_count == 6
    assert flawed.critical_failures == 3


def test_empty_inputs_raise_empty_spec() -> None:
    with pytest.raises(PreflightConfigError) as exc_empty:
        audit_conversational_ai({})
    assert exc_empty.value.code == "EMPTY_SPEC"

    with pytest.raises(PreflightConfigError) as exc_conn:
        audit_conversational_ai({
            "channels": {
                "text": {"enabled": True, "minConfidence": 0.8},
                "speech": {"enabled": True, "asrTimeoutMs": 500, "minConfidence": 0.8},
            },
            "connectors": [],
        })
    assert exc_conn.value.code == "EMPTY_SPEC"


def test_malformed_inputs_raise_malformed_spec() -> None:
    with pytest.raises(PreflightConfigError) as exc_type:
        audit_conversational_ai("invalid")  # type: ignore[arg-type]
    assert exc_type.value.code == "MALFORMED_SPEC"

    with pytest.raises(PreflightConfigError) as exc_conf:
        audit_conversational_ai({
            "channels": {
                "text": {"enabled": True, "minConfidence": 1.4},
                "speech": {"enabled": True, "asrTimeoutMs": 500, "minConfidence": 0.8},
            },
            "connectors": [{"system": "erp"}],
        })
    assert exc_conf.value.code == "MALFORMED_SPEC"


def test_boundary_asr_confidence_and_eval_count() -> None:
    below = json.loads(json.dumps(HARDENED_CONVERSATIONAL_AI_BUNDLE))
    below["channels"]["speech"]["minConfidence"] = 0.69
    below["evaluation"]["evalCaseCount"] = 9
    rep_fail = audit_conversational_ai(below)
    failed_ids = {f.rule_id for f in rep_fail.findings if not f.passed}
    assert {"CONV-NLP-001", "CONV-EVAL-001"} <= failed_ids

    exact = json.loads(json.dumps(HARDENED_CONVERSATIONAL_AI_BUNDLE))
    exact["channels"]["speech"]["minConfidence"] = 0.70
    exact["channels"]["speech"]["asrTimeoutMs"] = 3000
    exact["evaluation"]["evalCaseCount"] = 10
    rep_ok = audit_conversational_ai(exact)
    assert rep_ok.passed is True
    assert rep_ok.score == 100


def test_dependency_failure_missing_pack_and_cli_missing_file(tmp_path: Path) -> None:
    with pytest.raises(PreflightConfigError) as exc_pack:
        audit_conversational_ai(HARDENED_CONVERSATIONAL_AI_BUNDLE, packs_dir=tmp_path / "missing")
    assert exc_pack.value.code == "PACK_NOT_FOUND"

    assert main(["audit-conversational-ai", str(tmp_path / "missing-bundle.json")]) == 1


def test_property_score_conservation_and_benchmark() -> None:
    rep = audit_conversational_ai(HARDENED_CONVERSATIONAL_AI_BUNDLE)
    assert rep.passed_count + rep.failed_count == rep.evaluated_rules_count
    assert 0 <= rep.score <= rep.max_score == 100
    assert verify_report(rep.to_dict())["score"] == 100

    summary = run_conversational_ai_benchmark()
    assert summary["before_conv_controls_caught"] == 0
    assert summary["after_conv_controls_caught"] == 6
    assert summary["hardened_conv_score"] == 100
