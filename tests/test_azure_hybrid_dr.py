import pytest

from cloud_preflight.azure_hybrid_dr import (
    AzureFinOpsResource,
    HybridHostSpec,
    audit_hybrid_infrastructure,
    benchmark_hybrid_preflight,
)
from cloud_preflight.preflight import PreflightConfigError


def test_healthy_hybrid_infrastructure_passes() -> None:
    report = audit_hybrid_infrastructure(
        "ANZ-Prod",
        hosts=[
            HybridHostSpec(
                host_id="win-core-01",
                environment="onprem_vm",
                os_family="Windows Server 2022",
                patch_age_days=4,
                max_patch_age_days=14,
                critical_cves_open=0,
                backup_rpo_hours=2,
                max_rpo_hours=4,
                last_dr_drill_days=30,
                max_dr_drill_days=90,
            )
        ],
        finops_resources=[
            AzureFinOpsResource(
                resource_id="vm-web-01",
                kind="vm",
                monthly_cost_nzd=320.0,
                budget_cap_nzd=400.0,
                attached=True,
                avg_cpu_pct=38.0,
                tags_complete=True,
            )
        ],
    )
    assert report.passed is True
    assert report.patch_compliance_pct == 100.0
    assert report.dr_readiness_pct == 100.0
    assert report.recoverable_monthly_nzd == 0.0
    assert report.findings == []


def test_empty_and_malformed_hybrid_specs_rejected() -> None:
    with pytest.raises(PreflightConfigError) as exc_empty:
        audit_hybrid_infrastructure("ANZ", [], [])
    assert exc_empty.value.code == "EMPTY_SPEC"

    with pytest.raises(PreflightConfigError) as exc_bad:
        audit_hybrid_infrastructure(
            "ANZ",
            [
                HybridHostSpec(
                    host_id="vm-1",
                    environment="azure_vm",
                    os_family="Windows Server",
                    patch_age_days=-1,
                    max_patch_age_days=14,
                    critical_cves_open=0,
                    backup_rpo_hours=1,
                    max_rpo_hours=4,
                    last_dr_drill_days=10,
                    max_dr_drill_days=90,
                )
            ],
            [],
        )
    assert exc_bad.value.code == "MALFORMED_SPEC"


def test_detects_patch_cve_dr_and_finops_failures() -> None:
    report = audit_hybrid_infrastructure(
        "ANZ-Hybrid",
        hosts=[
            HybridHostSpec(
                host_id="az-vm-09",
                environment="azure_vm",
                os_family="Windows Server 2022",
                patch_age_days=22,
                max_patch_age_days=14,
                critical_cves_open=1,
                backup_rpo_hours=8,
                max_rpo_hours=4,
                last_dr_drill_days=105,
                max_dr_drill_days=90,
            )
        ],
        finops_resources=[
            AzureFinOpsResource(
                resource_id="orphan-disk-1",
                kind="managed_disk",
                monthly_cost_nzd=150.0,
                budget_cap_nzd=100.0,
                attached=False,
                tags_complete=False,
            ),
            AzureFinOpsResource(
                resource_id="idle-vm-2",
                kind="vm",
                monthly_cost_nzd=400.0,
                budget_cap_nzd=350.0,
                attached=True,
                avg_cpu_pct=1.5,
                tags_complete=True,
            ),
        ],
    )
    codes = {f.code for f in report.findings}
    assert report.passed is False
    assert {
        "PATCH_WINDOW_BREACH",
        "CRITICAL_VULNERABILITY_OPEN",
        "BACKUP_RPO_BREACH",
        "DR_RECOVERY_DRILL_STALE",
        "ORPHANED_CLOUD_RESOURCE",
        "UNDERUTILIZED_VM_FINOPS",
        "AZURE_BUDGET_CAP_EXCEEDED",
        "GOVERNANCE_TAGS_MISSING",
    }.issubset(codes)
    assert report.recoverable_monthly_nzd == 350.0


def test_hybrid_benchmark_outperforms_naive() -> None:
    m = benchmark_hybrid_preflight()
    assert m["naive_flagged"] == 0
    assert m["governed_findings"] == 8
    assert m["recoverable_monthly_nzd"] == 480.0
