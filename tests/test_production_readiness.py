"""Tests for event-driven API, rollout rollback, observability, and HIPAA recovery preflight."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from cloud_preflight import (
    PreflightConfigError,
    audit_production_readiness,
    audit_production_readiness_file,
    evaluate_production_readiness_suite,
    extract_production_readiness_spec,
)

HARDENED_BUNDLE: dict[str, Any] = {
    "queue": {"deadLetterQueueEnabled": True, "maxDeliveryRetries": 5, "idempotencyTtlSeconds": 3600, "prefetchConcurrency": 32},
    "rollout": {"minReplicas": 3, "canaryStepPercent": 20, "autoRollbackOnErrorRate": True, "maxErrorRateBps": 150, "healthCheckGraceSeconds": 30},
    "observability": {"structuredTracingEnabled": True, "errorBudgetBurnAlertEnabled": True, "syntheticProbeIntervalSeconds": 60, "onCallRunbookUrl": "https://runbooks.internal.example/api-service"},
    "dataProtection": {"encryptionAtRestEnabled": True, "tlsMinVersion": "1.2", "auditRetentionDays": 2190, "encryptedBackupsEnabled": True, "restoreTestedDaysAgo": 14, "publicDbAccessDisabled": True},
    "apiBoundary": {"queryDepthLimit": 8, "rateLimitRpm": 1200, "introspectionDisabledInProd": True, "payloadLimitKb": 512},
}

FLAWED_BUNDLE: dict[str, Any] = {
    "queue": {"deadLetterQueueEnabled": False, "maxDeliveryRetries": 0, "idempotencyTtlSeconds": 10, "prefetchConcurrency": 0},
    "rollout": {"minReplicas": 1, "canaryStepPercent": 100, "autoRollbackOnErrorRate": False, "maxErrorRateBps": 1200, "healthCheckGraceSeconds": 2},
    "observability": {"structuredTracingEnabled": False, "errorBudgetBurnAlertEnabled": False, "syntheticProbeIntervalSeconds": 600, "onCallRunbookUrl": "http://insecure.local"},
    "dataProtection": {"encryptionAtRestEnabled": True, "tlsMinVersion": "1.0", "auditRetentionDays": 365, "encryptedBackupsEnabled": False, "restoreTestedDaysAgo": 180, "publicDbAccessDisabled": False},
    "apiBoundary": {"queryDepthLimit": 30, "rateLimitRpm": 50000, "introspectionDisabledInProd": False, "payloadLimitKb": 8192},
}


def test_normal_hardened_production_bundle_and_cli_passes(tmp_path: Path) -> None:
    report = audit_production_readiness(HARDENED_BUNDLE, target_name="hardened-prod")
    assert report.passed is True
    assert report.score == 100
    assert report.evaluated_rules_count == 5
    assert report.failed_count == 0

    bundle_path = tmp_path / "prod-bundle.json"
    ledger_path = tmp_path / "prod-ledger.jsonl"
    bundle_path.write_text(json.dumps(HARDENED_BUNDLE), encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, "-m", "cloud_preflight.cli", "audit-production-readiness", str(bundle_path), "--ledger", str(ledger_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    payload = json.loads(proc.stdout)
    assert payload["passed"] is True and payload["score"] == 100
    assert ledger_path.is_file() and len(ledger_path.read_text(encoding="utf-8").splitlines()) == 1


def test_empty_production_bundle_rejected() -> None:
    with pytest.raises(PreflightConfigError) as exc_info:
        extract_production_readiness_spec({})
    assert exc_info.value.code == "EMPTY_SPEC"


def test_malformed_production_bundle_and_types_rejected() -> None:
    with pytest.raises(PreflightConfigError) as exc_root:
        extract_production_readiness_spec(["not-an-object"])  # type: ignore[arg-type]
    assert exc_root.value.code == "MALFORMED_SPEC"

    bad_bool = {**HARDENED_BUNDLE, "queue": {**HARDENED_BUNDLE["queue"], "maxDeliveryRetries": True}}
    with pytest.raises(PreflightConfigError) as exc_bool:
        audit_production_readiness(bad_bool)
    assert exc_bool.value.code == "MALFORMED_SPEC"

    bad_url = {**HARDENED_BUNDLE, "observability": {**HARDENED_BUNDLE["observability"], "onCallRunbookUrl": 42}}
    with pytest.raises(PreflightConfigError) as exc_url:
        audit_production_readiness(bad_url)
    assert exc_url.value.code == "MALFORMED_SPEC"


def test_boundary_values_for_queue_canary_retention_and_api() -> None:
    exact_edge = {
        "queue": {"deadLetterQueueEnabled": True, "maxDeliveryRetries": 10, "idempotencyTtlSeconds": 60, "prefetchConcurrency": 250},
        "rollout": {"minReplicas": 2, "canaryStepPercent": 5, "autoRollbackOnErrorRate": True, "maxErrorRateBps": 500, "healthCheckGraceSeconds": 10},
        "observability": {"structuredTracingEnabled": True, "errorBudgetBurnAlertEnabled": True, "syntheticProbeIntervalSeconds": 300, "onCallRunbookUrl": "https://runbooks.example/oncall"},
        "dataProtection": {"encryptionAtRestEnabled": True, "tlsMinVersion": "1.3", "auditRetentionDays": 2190, "encryptedBackupsEnabled": True, "restoreTestedDaysAgo": 90, "publicDbAccessDisabled": True},
        "apiBoundary": {"queryDepthLimit": 12, "rateLimitRpm": 10, "introspectionDisabledInProd": True, "payloadLimitKb": 2048},
    }
    assert audit_production_readiness(exact_edge).failed_count == 0

    over_retries = {**exact_edge, "queue": {**exact_edge["queue"], "maxDeliveryRetries": 11}}
    over_bps = {**exact_edge, "rollout": {**exact_edge["rollout"], "maxErrorRateBps": 501}}
    under_hipaa = {**exact_edge, "dataProtection": {**exact_edge["dataProtection"], "auditRetentionDays": 2189}}
    assert audit_production_readiness(over_retries).failed_count == 1
    assert audit_production_readiness(over_bps).failed_count == 1
    assert audit_production_readiness(under_hipaa).failed_count == 1


def test_missing_dependency_file_or_pack_raises_clear_error(tmp_path: Path) -> None:
    with pytest.raises(PreflightConfigError) as exc_file:
        audit_production_readiness_file(tmp_path / "does-not-exist.json")
    assert exc_file.value.code == "SPEC_NOT_FOUND"

    with pytest.raises(PreflightConfigError) as exc_pack:
        audit_production_readiness(HARDENED_BUNDLE, packs=["nonexistent_pack"])
    assert exc_pack.value.code == "PACK_NOT_FOUND"


def test_property_flawed_scores_strictly_below_hardened_and_runbook_url_redacted() -> None:
    cases = {
        "hardened": HARDENED_BUNDLE,
        "flawed": FLAWED_BUNDLE,
        "no_dlq": {**HARDENED_BUNDLE, "queue": {**HARDENED_BUNDLE["queue"], "deadLetterQueueEnabled": False}},
        "no_rollback": {**HARDENED_BUNDLE, "rollout": {**HARDENED_BUNDLE["rollout"], "autoRollbackOnErrorRate": False}},
        "bad_tls": {**HARDENED_BUNDLE, "dataProtection": {**HARDENED_BUNDLE["dataProtection"], "tlsMinVersion": "1.1"}},
        "introspection_on": {**HARDENED_BUNDLE, "apiBoundary": {**HARDENED_BUNDLE["apiBoundary"], "introspectionDisabledInProd": False}},
    }
    summary = evaluate_production_readiness_suite(cases)
    assert summary["total_cases"] == 6
    assert summary["hardened_score"] == 100
    assert summary["flawed_score"] == 0
    assert summary["min_degraded_score"] < summary["hardened_score"]
    flawed_report = audit_production_readiness(FLAWED_BUNDLE)
    assert all(f.source_url.startswith("https://") and f.remediation for f in flawed_report.findings)
    spec = extract_production_readiness_spec({
        **HARDENED_BUNDLE,
        "observability": {**HARDENED_BUNDLE["observability"], "onCallRunbookUrl": "https://runbooks.example/svc?token=sk-secret-123"},
    })
    assert "sk-secret-123" not in spec["redacted_runbook_url"]
