"""Tests for declarative rubric verification, bounded mechanical repair, and JSONL ledger."""

from __future__ import annotations

import copy
import json
import subprocess
import sys
from pathlib import Path

import pytest

from cloud_preflight import (
    PreflightConfigError,
    load_rubric,
    repair_and_verify,
    verify_report,
)
from cloud_preflight.bench import BROKEN_MECHANICAL_REPORT, run_verify_repair_benchmark


def _non_mechanical_policy_report() -> dict:
    return {
        "target_name": "prod-cluster",
        "packs_evaluated": ["aws", "k8s"],
        "score": 60,
        "max_score": 100,
        "passed": False,
        "evaluated_rules_count": 2,
        "passed_count": 1,
        "failed_count": 1,
        "critical_failures": 1,
        "findings": [
            {
                "rule_id": "AWS-IAM-001",
                "pack": "aws",
                "severity": "critical",
                "passed": False,
                "field": "iam_actions",
                "message": "Wildcard IAM actions must not be used.",
                "remediation": "Replace s3:* with least-privilege permissions.",
                "source_url": "https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html",
            },
            {
                "rule_id": "K8S-SEC-001",
                "pack": "k8s",
                "severity": "high",
                "passed": True,
                "field": "run_as_non_root",
                "message": "Containers must run as non-root.",
                "remediation": "Set run_as_non_root = true.",
                "source_url": "https://kubernetes.io/docs/concepts/configuration/manage-resources-containers/",
            },
        ],
    }


def test_broken_mechanical_fixture_repairs_and_passes(tmp_path: Path) -> None:
    ledger = tmp_path / "verify_repair.jsonl"
    original = copy.deepcopy(BROKEN_MECHANICAL_REPORT)
    before = verify_report(original)
    assert before["passed"] is False
    assert before["score"] < before["threshold"]

    outcome = repair_and_verify(original, ledger_path=ledger)
    assert outcome["before_score"] == before["score"]
    assert outcome["after_score"] == 100
    assert outcome["passed"] is True
    assert 1 <= outcome["rounds_executed"] <= 3
    assert len(outcome["repairs_applied"]) >= 3
    assert outcome["human_review_required"] == []

    # Input dict was not mutated in-place; repaired payload is normalized
    assert original == BROKEN_MECHANICAL_REPORT
    repaired = outcome["report"]
    assert repaired["target_name"] == "default-workspace"
    assert repaired["max_score"] == 100
    assert repaired["score"] == 100
    assert repaired["failed_count"] == 0

    lines = [json.loads(line) for line in ledger.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(lines) == outcome["rounds_executed"]
    assert all("round" in entry and "score" in entry and "repairs_applied" in entry for entry in lines)


def test_non_mechanical_policy_failure_reported_and_untouched(tmp_path: Path) -> None:
    ledger = tmp_path / "human_review.jsonl"
    report = _non_mechanical_policy_report()
    outcome = repair_and_verify(report, ledger_path=ledger)

    assert outcome["passed"] is False
    assert outcome["after_score"] < 100
    assert any(item["rule_id"] == "AWS-IAM-001" for item in outcome["human_review_required"])
    # Never "fix" a critical policy verdict by mutating findings or passed
    assert outcome["report"]["findings"][0]["passed"] is False
    assert outcome["report"]["critical_failures"] == 1
    assert outcome["report"]["passed"] is False


def test_empty_and_malformed_inputs_rejected() -> None:
    with pytest.raises(PreflightConfigError) as exc_empty:
        verify_report({})
    assert exc_empty.value.code == "EMPTY_SPEC"

    with pytest.raises(PreflightConfigError) as exc_bad:
        repair_and_verify(["not-a-dict"])  # type: ignore[arg-type]
    assert exc_bad.value.code == "MALFORMED_SPEC"


def test_boundary_max_rounds_respected(tmp_path: Path) -> None:
    bad_url_report = _non_mechanical_policy_report()
    bad_url_report["findings"][0]["source_url"] = "not-a-url"
    ledger = tmp_path / "rounds.jsonl"
    outcome = repair_and_verify(bad_url_report, max_rounds=1, ledger_path=ledger)
    assert outcome["rounds_executed"] == 1
    assert outcome["passed"] is False


def test_missing_or_malformed_rubric_raises_clear_error(tmp_path: Path) -> None:
    with pytest.raises(PreflightConfigError) as exc_missing:
        load_rubric(tmp_path / "missing_rubric.json")
    assert exc_missing.value.code == "RUBRIC_NOT_FOUND"

    bad_rubric = tmp_path / "bad_rubric.json"
    bad_rubric.write_text("{invalid json", encoding="utf-8")
    with pytest.raises(PreflightConfigError) as exc_bad:
        load_rubric(bad_rubric)
    assert exc_bad.value.code == "MALFORMED_RUBRIC"


def test_invariants_score_bounds_and_benchmark() -> None:
    bench = run_verify_repair_benchmark()
    assert 0 <= bench["before_verify_score"] < bench["rubric_threshold"]
    assert bench["after_repair_score"] == 100
    assert bench["repair_rounds"] <= 3
    assert bench["non_mechanical_escalated"] == 1


def test_cli_verify_repair_and_ledger(tmp_path: Path) -> None:
    broken_file = tmp_path / "broken.json"
    policy_file = tmp_path / "policy_fail.json"
    ledger = tmp_path / "cli_ledger.jsonl"
    broken_file.write_text(json.dumps(BROKEN_MECHANICAL_REPORT), encoding="utf-8")
    policy_file.write_text(json.dumps(_non_mechanical_policy_report()), encoding="utf-8")

    proc_ok = subprocess.run(
        [sys.executable, "-m", "cloud_preflight.cli", "verify-repair", str(broken_file), "--ledger", str(ledger)],
        capture_output=True,
        text=True,
    )
    assert proc_ok.returncode == 0
    assert json.loads(proc_ok.stdout)["passed"] is True

    proc_human = subprocess.run(
        [sys.executable, "-m", "cloud_preflight.cli", "verify-repair", str(policy_file), "--ledger", str(ledger)],
        capture_output=True,
        text=True,
    )
    assert proc_human.returncode == 2
    assert len(json.loads(proc_human.stdout)["human_review_required"]) == 1
