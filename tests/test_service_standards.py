"""Tests for service engineering, DORA CI/CD, API/event contracts, and AI delivery standards."""

from __future__ import annotations

import json
import random
import subprocess
import sys
from pathlib import Path

import pytest

from cloud_preflight import (
    PreflightConfigError,
    audit_service_standards,
    extract_service_standards_spec,
)
from cloud_preflight.bench import (
    FLAWED_SERVICE_STANDARDS_BUNDLE,
    HARDENED_SERVICE_STANDARDS_BUNDLE,
    run_service_standards_benchmark,
)


def test_normal_hardened_service_standards_passes() -> None:
    report = audit_service_standards(HARDENED_SERVICE_STANDARDS_BUNDLE, target_name="hardened-service")
    assert report.passed is True
    assert report.score == 100
    assert report.evaluated_rules_count == 6
    assert report.failed_count == 0
    assert report.critical_failures == 0


def test_empty_service_standards_bundle_rejected() -> None:
    with pytest.raises(PreflightConfigError) as exc_empty:
        extract_service_standards_spec({})
    assert exc_empty.value.code == "EMPTY_SPEC"


def test_malformed_service_standards_and_float_ledger_rejected() -> None:
    with pytest.raises(PreflightConfigError) as exc_root:
        extract_service_standards_spec(["invalid"])  # type: ignore[arg-type]
    assert exc_root.value.code == "MALFORMED_SPEC"

    with pytest.raises(PreflightConfigError) as exc_scheme:
        audit_service_standards({
            **HARDENED_SERVICE_STANDARDS_BUNDLE,
            "api": {**HARDENED_SERVICE_STANDARDS_BUNDLE["api"], "versioningScheme": 123},
        })
    assert exc_scheme.value.code == "MALFORMED_SPEC"

    with pytest.raises(PreflightConfigError) as exc_float:
        audit_service_standards({
            **HARDENED_SERVICE_STANDARDS_BUNDLE,
            "ledger": {
                **HARDENED_SERVICE_STANDARDS_BUNDLE["ledger"],
                "entriesMinorUnits": [100.5, -100.5],
            },
        })
    assert exc_float.value.code == "MALFORMED_SPEC"


def test_boundary_approvals_timeouts_tests_and_ledger_balance() -> None:
    below_approvals = {
        **HARDENED_SERVICE_STANDARDS_BUNDLE,
        "reviewPolicy": {**HARDENED_SERVICE_STANDARDS_BUNDLE["reviewPolicy"], "minApprovals": 1},
    }
    assert audit_service_standards(below_approvals).failed_count == 1

    over_timeout = {
        **HARDENED_SERVICE_STANDARDS_BUNDLE,
        "api": {**HARDENED_SERVICE_STANDARDS_BUNDLE["api"], "timeoutBudgetMs": 30001},
    }
    assert audit_service_standards(over_timeout).failed_count == 1

    low_tests = {
        **HARDENED_SERVICE_STANDARDS_BUNDLE,
        "delivery": {**HARDENED_SERVICE_STANDARDS_BUNDLE["delivery"], "unitTestsCount": 9},
    }
    assert audit_service_standards(low_tests).failed_count == 1

    unbalanced_ledger = {
        **HARDENED_SERVICE_STANDARDS_BUNDLE,
        "ledger": {**HARDENED_SERVICE_STANDARDS_BUNDLE["ledger"], "entriesMinorUnits": [12500, -12400]},
    }
    assert audit_service_standards(unbalanced_ledger).failed_count == 1

    exact_edge = {
        **HARDENED_SERVICE_STANDARDS_BUNDLE,
        "reviewPolicy": {**HARDENED_SERVICE_STANDARDS_BUNDLE["reviewPolicy"], "minApprovals": 2},
        "api": {**HARDENED_SERVICE_STANDARDS_BUNDLE["api"], "timeoutBudgetMs": 100},
        "delivery": {**HARDENED_SERVICE_STANDARDS_BUNDLE["delivery"], "unitTestsCount": 10, "integrationTestsCount": 2},
        "ledger": {**HARDENED_SERVICE_STANDARDS_BUNDLE["ledger"], "entriesMinorUnits": [5000, -5000]},
    }
    assert audit_service_standards(exact_edge).passed is True


def test_dependency_failure_missing_pack_and_cli_file(tmp_path: Path) -> None:
    with pytest.raises(PreflightConfigError) as exc_pack:
        audit_service_standards(HARDENED_SERVICE_STANDARDS_BUNDLE, packs_dir=tmp_path / "missing-packs")
    assert exc_pack.value.code == "PACK_NOT_FOUND"

    proc = subprocess.run(
        [sys.executable, "-m", "cloud_preflight.cli", "audit-service-standards", str(tmp_path / "missing.json")],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 1
    assert json.loads(proc.stderr)["error"] == "SPEC_NOT_FOUND"


def test_invariant_determinism_counts_bounds_and_ledger_zero_sum_property() -> None:
    rng = random.Random(42)
    entries: list[int] = []
    for _ in range(25):
        amt = rng.randint(100, 99999)
        entries.extend([amt, -amt])
    bundle = {
        **HARDENED_SERVICE_STANDARDS_BUNDLE,
        "ledger": {**HARDENED_SERVICE_STANDARDS_BUNDLE["ledger"], "entriesMinorUnits": entries},
    }
    r1 = audit_service_standards(bundle)
    r2 = audit_service_standards(bundle)
    assert r1.passed is True
    assert 0 <= r1.score <= 100 and r1.score == r2.score
    assert r1.passed_count + r1.failed_count == r1.evaluated_rules_count
    assert all(f.source_url.startswith("https://") for f in r1.findings)

    flawed = audit_service_standards(FLAWED_SERVICE_STANDARDS_BUNDLE)
    assert flawed.passed is False and flawed.critical_failures == 2 and flawed.score == 0

    bench = run_service_standards_benchmark()
    assert bench["before_service_standards_controls_caught"] == 0
    assert bench["after_service_standards_controls_caught"] == 6
    assert bench["flawed_service_standards_score"] == 0 and bench["hardened_service_standards_score"] == 100


def test_cli_audit_service_standards_exit_code_2_and_ledger(tmp_path: Path) -> None:
    bundle = tmp_path / "flawed-std.json"
    ledger = tmp_path / "std-ledger.jsonl"
    bundle.write_text(json.dumps(FLAWED_SERVICE_STANDARDS_BUNDLE), encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, "-m", "cloud_preflight.cli", "audit-service-standards", str(bundle), "--ledger", str(ledger)],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 2
    payload = json.loads(proc.stdout)
    assert payload["passed"] is False
    assert payload["score"] == 0
    assert ledger.is_file() and len(ledger.read_text(encoding="utf-8").splitlines()) == 1
