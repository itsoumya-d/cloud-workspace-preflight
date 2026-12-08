"""Tests for AWS API Gateway QA & X-Ray preflight validator."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from cloud_preflight import PreflightConfigError, audit_api_gateway_qa, extract_api_gateway_qa_spec
from cloud_preflight.bench import FLAWED_API_QA_BUNDLE, HARDENED_API_QA_BUNDLE, run_api_gateway_qa_benchmark
from cloud_preflight.cli import main


def test_normal_hardened_and_flawed_api_gateway_qa_bundles() -> None:
    flawed = audit_api_gateway_qa(FLAWED_API_QA_BUNDLE, target_name="flawed-api")
    assert flawed.passed is False
    assert flawed.score == 0
    assert flawed.failed_count == 6

    hardened = audit_api_gateway_qa(HARDENED_API_QA_BUNDLE, target_name="hardened-api")
    assert hardened.passed is True
    assert hardened.score == 100
    assert hardened.failed_count == 0


def test_empty_api_qa_inputs_raise_empty_spec() -> None:
    with pytest.raises(PreflightConfigError) as exc_empty:
        extract_api_gateway_qa_spec({})
    assert exc_empty.value.code == "EMPTY_SPEC"

    with pytest.raises(PreflightConfigError) as exc_routes:
        extract_api_gateway_qa_spec({"routes": []})
    assert exc_routes.value.code == "EMPTY_SPEC"


def test_malformed_api_qa_inputs_raise_malformed_spec() -> None:
    with pytest.raises(PreflightConfigError):
        extract_api_gateway_qa_spec(["not", "a", "dict"])  # type: ignore[arg-type]

    with pytest.raises(PreflightConfigError) as exc_bad_timeout:
        extract_api_gateway_qa_spec({"routes": [{"path": "/v1/orders", "timeoutMs": "fast"}]})
    assert exc_bad_timeout.value.code == "MALFORMED_SPEC"


def test_boundary_api_gateway_29s_timeout_and_error_codes() -> None:
    spec = {
        "wafEnabled": True,
        "xrayTracingEnabled": True,
        "sampleRate": 0.1,
        "cloudwatchAlarmsEnabled": True,
        "errorHandling": {"expectedCodes": [400, 401, 429, 500], "leakStackTrace": False},
        "testSuite": {"functionalCases": 5, "edgeCases": 3, "securityCases": 3, "ciGateEnabled": True},
        "routes": [
            {"path": "/v1/equity", "authType": "jwt", "rateLimitRps": 1, "burstLimit": 1, "timeoutMs": 29000, "endpoint": "https://api.example.com/v1/equity"}
        ],
    }
    report = audit_api_gateway_qa(spec, target_name="boundary-api")
    assert report.passed is True
    assert report.score == 100

    over_limit = json.loads(json.dumps(spec))
    over_limit["routes"][0]["timeoutMs"] = 29001
    failed = audit_api_gateway_qa(over_limit, target_name="over-29s", min_score=90)
    assert failed.passed is False
    assert failed.score == 85
    assert failed.failed_count == 1


def test_dependency_failure_missing_pack_and_cli_missing_file(tmp_path: Path, capsys) -> None:
    with pytest.raises(PreflightConfigError) as exc_pack:
        audit_api_gateway_qa(HARDENED_API_QA_BUNDLE, packs=["nonexistent_pack"])
    assert exc_pack.value.code == "PACK_NOT_FOUND"

    missing = tmp_path / "missing-api-qa.json"
    rc = main(["audit-api-qa", str(missing)])
    err = json.loads(capsys.readouterr().err)
    assert rc == 1
    assert err["error"] == "SPEC_NOT_FOUND"


def test_property_score_conservation_cli_ledger_and_benchmark(tmp_path: Path, capsys) -> None:
    bundle_file = tmp_path / "api-qa.json"
    bundle_file.write_text(json.dumps(HARDENED_API_QA_BUNDLE), encoding="utf-8")
    ledger = tmp_path / "api-qa-ledger.jsonl"

    assert main(["audit-api-qa", str(bundle_file), "--ledger", str(ledger)]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["passed_count"] + payload["failed_count"] == payload["evaluated_rules_count"]
    assert 0 <= payload["score"] <= 100
    assert len(ledger.read_text(encoding="utf-8").splitlines()) == 1

    bench = run_api_gateway_qa_benchmark()
    assert bench["before_api_qa_controls_caught"] == 0
    assert bench["after_api_qa_controls_caught"] == 6
    assert bench["hardened_api_qa_score"] == 100
    assert bench["api_qa_p95_ms"] < 25.0
