"""Tests for Application Framework, cloud-agent sandbox isolation, and migration workflow preflight."""

from __future__ import annotations

import json
from pathlib import Path
import random
import pytest

from cloud_preflight import (
    PreflightConfigError,
    audit_application_framework,
    audit_application_framework_file,
    evaluate_application_framework_suite,
    extract_application_framework_spec,
)
from cloud_preflight.cli import main

HARDENED_FRAMEWORK_BUNDLE = {
    "template": {
        "runtime": "python",
        "templateVersion": "2.4.1",
        "sharedLibraries": ["platform-observability==1.8.0", "auth-middleware==3.1.2"],
    },
    "agentSandbox": {
        "isolatedExecution": True,
        "readOnlyRepoMount": True,
        "iamWildcardActions": False,
        "requiresHumanPrApproval": True,
    },
    "awsRuntime": {
        "target": "ecs-fargate",
        "cpuUnits": 512,
        "memoryMib": 1024,
        "healthCheckPath": "/healthz",
        "nonRootUser": True,
    },
    "ciQualityGate": {
        "unitTestsPassed": True,
        "lintAndContractsPassed": True,
        "evalFixturesPassed": True,
    },
    "migrationPlan": {
        "rollbackTarget": "v2.4.0",
        "canaryStepPct": 10,
        "errorBudgetAbortBps": 50,
    },
    "costGovernance": {
        "costTrackedPerPr": True,
        "maxRunBudgetUsd": 2.5,
        "otelTracingEnabled": True,
        "secretRedacted": True,
    },
}


def test_normal_hardened_application_framework_and_cli(tmp_path: Path) -> None:
    report = audit_application_framework(HARDENED_FRAMEWORK_BUNDLE, target_name="svc-framework")
    assert report.passed is True
    assert report.score == 100
    assert report.evaluated_rules_count == 6
    assert report.failed_count == 0

    bundle_path = tmp_path / "framework.json"
    ledger_path = tmp_path / "ledger.jsonl"
    bundle_path.write_text(json.dumps(HARDENED_FRAMEWORK_BUNDLE), encoding="utf-8")
    rc = main(["audit-app-framework", str(bundle_path), "--ledger", str(ledger_path)])
    assert rc == 0
    assert len(ledger_path.read_text(encoding="utf-8").splitlines()) == 1


def test_empty_application_framework_bundle_rejected() -> None:
    with pytest.raises(PreflightConfigError) as exc:
        extract_application_framework_spec({})
    assert exc.value.code == "EMPTY_SPEC"


def test_malformed_application_framework_inputs_rejected() -> None:
    with pytest.raises(PreflightConfigError) as exc_root:
        extract_application_framework_spec(["invalid"])  # type: ignore[arg-type]
    assert exc_root.value.code == "MALFORMED_SPEC"

    bad_bool = {
        **HARDENED_FRAMEWORK_BUNDLE,
        "migrationPlan": {**HARDENED_FRAMEWORK_BUNDLE["migrationPlan"], "canaryStepPct": True},
    }
    with pytest.raises(PreflightConfigError) as exc_bool:
        audit_application_framework(bad_bool)
    assert exc_bool.value.code == "MALFORMED_SPEC"


def test_boundary_values_for_canary_cpu_memory_and_budget() -> None:
    edge_pass = {
        **HARDENED_FRAMEWORK_BUNDLE,
        "awsRuntime": {**HARDENED_FRAMEWORK_BUNDLE["awsRuntime"], "cpuUnits": 256, "memoryMib": 512},
        "migrationPlan": {**HARDENED_FRAMEWORK_BUNDLE["migrationPlan"], "canaryStepPct": 50, "errorBudgetAbortBps": 200},
    }
    assert audit_application_framework(edge_pass).failed_count == 0

    over_canary = {
        **HARDENED_FRAMEWORK_BUNDLE,
        "migrationPlan": {**HARDENED_FRAMEWORK_BUNDLE["migrationPlan"], "canaryStepPct": 51},
    }
    rep = audit_application_framework(over_canary)
    assert rep.failed_count == 1
    assert [f.rule_id for f in rep.findings if not f.passed] == ["APPFW-005"]

    low_mem = {
        **HARDENED_FRAMEWORK_BUNDLE,
        "awsRuntime": {**HARDENED_FRAMEWORK_BUNDLE["awsRuntime"], "memoryMib": 511},
    }
    assert [f.rule_id for f in audit_application_framework(low_mem).findings if not f.passed] == ["APPFW-003"]


def test_dependency_missing_file_or_missing_pack_raises_clear_error(tmp_path: Path) -> None:
    with pytest.raises(PreflightConfigError) as exc_file:
        audit_application_framework_file(tmp_path / "missing.json")
    assert exc_file.value.code == "SPEC_NOT_FOUND"

    with pytest.raises(PreflightConfigError) as exc_pack:
        audit_application_framework(HARDENED_FRAMEWORK_BUNDLE, packs=["nonexistent_pack"])
    assert exc_pack.value.code == "PACK_NOT_FOUND"


def test_property_deterministic_eval_suite_and_idempotency() -> None:
    rng = random.Random(202612)
    cases = []
    for i in range(12):
        ok = i % 2 == 0
        runtime = rng.choice(["spring-boot", "nodejs", "python"])
        bundle = {
            **HARDENED_FRAMEWORK_BUNDLE,
            "template": {
                "runtime": runtime,
                "templateVersion": "1.2.0" if ok else "",
                "sharedLibraries": ["core-telemetry==1.0.0"] if ok else [],
            },
            "agentSandbox": {
                **HARDENED_FRAMEWORK_BUNDLE["agentSandbox"],
                "iamWildcardActions": not ok,
                "requiresHumanPrApproval": ok,
            },
        }
        cases.append({"name": f"case-{i}", "bundle": bundle, "expected_passed": ok})

    s1 = evaluate_application_framework_suite(cases)
    s2 = evaluate_application_framework_suite(cases)
    assert s1["total"] == 12
    assert s1["matched"] == 12
    assert s1["accuracy_pct"] == 100.0
    assert s1["matched"] == s2["matched"]
    assert s1["results"] == s2["results"]
