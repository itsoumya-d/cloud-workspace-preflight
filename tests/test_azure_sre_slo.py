"""Unit tests for Azure SRE multi-window SLO burn rates and AKS readiness audit."""

from __future__ import annotations

import pytest

from cloud_preflight import (
    AlertSeverity,
    AzurePlatformPosture,
    PreflightConfigError,
    ServiceWindowMetrics,
    SloTarget,
    audit_azure_sre_suite,
    evaluate_service_slo,
)


def _healthy_posture(*, iac_tool: str = "bicep") -> AzurePlatformPosture:
    return AzurePlatformPosture(
        log_analytics_retention_days=90,
        diagnostic_logs_enabled=True,
        oncall_action_group_configured=True,
        aks_availability_zones=3,
        hpa_min_replicas=3,
        hpa_max_replicas=12,
        iac_tool=iac_tool,
        iac_drift_count=0,
        open_overdue_postmortems=0,
    )


def test_validation_guards() -> None:
    with pytest.raises(PreflightConfigError):
        SloTarget("", 99.9, 250.0)
    with pytest.raises(PreflightConfigError):
        SloTarget("api", 100.0, 250.0)
    with pytest.raises(PreflightConfigError):
        SloTarget("api", 99.9, 0.0)
    with pytest.raises(PreflightConfigError):
        SloTarget("api", float("nan"), 250.0)
    with pytest.raises(PreflightConfigError):
        SloTarget("api", 99.9, 250.0, page_fast_burn=0.0)
    with pytest.raises(PreflightConfigError):
        ServiceWindowMetrics(-0.1, 0.0, 0.0, 100.0)
    with pytest.raises(PreflightConfigError):
        ServiceWindowMetrics(0.0, 0.0, 0.0, -5.0)
    with pytest.raises(PreflightConfigError):
        AzurePlatformPosture(30, True, True, 2, 2, 4, "cloudformation", 0, 0)
    with pytest.raises(PreflightConfigError):
        AzurePlatformPosture(30, True, True, 2, 4, 2, "terraform", 0, 0)
    with pytest.raises(PreflightConfigError):
        audit_azure_sre_suite("prod", [])


def test_healthy_service_passes_zero_findings() -> None:
    target = SloTarget("bim-sync-api", target_availability_pct=99.9, p99_latency_budget_ms=300.0)
    metrics = ServiceWindowMetrics(0.0005, 0.0004, 0.0003, 185.0)
    res = evaluate_service_slo(target, metrics, _healthy_posture(iac_tool="bicep"))

    assert res.alert_severity == AlertSeverity.OK
    assert res.freeze_deployments is False
    assert res.latency_breached is False
    assert res.findings == ()
    assert res.budget_consumed_pct == pytest.approx(30.0)


def test_multi_window_page_alert_and_platform_posture_findings() -> None:
    target = SloTarget("model-viewer", target_availability_pct=99.9, p99_latency_budget_ms=250.0)
    # error_budget = 0.001; fast=0.02 (20x burn), slow=0.008 (8x burn), monthly=0.0012 (120% consumed)
    metrics = ServiceWindowMetrics(0.02, 0.008, 0.0012, 340.0)
    weak_posture = AzurePlatformPosture(
        log_analytics_retention_days=14,
        diagnostic_logs_enabled=False,
        oncall_action_group_configured=False,
        aks_availability_zones=1,
        hpa_min_replicas=1,
        hpa_max_replicas=1,
        iac_tool="terraform",
        iac_drift_count=3,
        open_overdue_postmortems=2,
    )
    res = evaluate_service_slo(target, metrics, weak_posture, min_retention_days=30)

    assert res.alert_severity == AlertSeverity.PAGE
    assert res.freeze_deployments is True
    assert res.latency_breached is True
    assert len(res.findings) == 10
    assert any("Log Analytics retention" in f for f in res.findings)
    assert any("terraform detected 3 drifted" in f for f in res.findings)
    assert any("overdue postmortem" in f for f in res.findings)


def test_ticket_alert_and_suite_digest_with_duplicate_guard() -> None:
    t1 = SloTarget("auth-gateway", target_availability_pct=99.9, p99_latency_budget_ms=200.0)
    t2 = SloTarget("workflow-engine", target_availability_pct=99.9, p99_latency_budget_ms=400.0)
    m_ok = ServiceWindowMetrics(0.0005, 0.0004, 0.0002, 120.0)
    m_ticket = ServiceWindowMetrics(0.002, 0.004, 0.0005, 310.0)  # slow burn 4x >= 3.0x ticket

    report = audit_azure_sre_suite(
        "prod-nz",
        [
            (t1, m_ok, _healthy_posture()),
            (t2, m_ticket, _healthy_posture(iac_tool="terraform")),
        ],
    )
    assert report.services_evaluated == 2
    assert report.services_passing == 1
    assert report.page_alerts == 0
    assert report.ticket_alerts == 1
    assert report.freeze_recommended is False
    assert len(report.readiness_digest) == 64

    with pytest.raises(PreflightConfigError):
        audit_azure_sre_suite("prod-nz", [(t1, m_ok, _healthy_posture()), (t1, m_ok, _healthy_posture())])
