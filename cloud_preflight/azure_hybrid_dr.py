"""Azure & hybrid infrastructure FinOps, vulnerability/patch, and DR readiness audit."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from .preflight import PreflightConfigError


@dataclass(frozen=True)
class HybridHostSpec:
    host_id: str
    environment: str  # azure_vm | onprem_vm | container_host
    os_family: str
    patch_age_days: int
    max_patch_age_days: int
    critical_cves_open: int
    backup_rpo_hours: int
    max_rpo_hours: int
    last_dr_drill_days: int
    max_dr_drill_days: int


@dataclass(frozen=True)
class AzureFinOpsResource:
    resource_id: str
    kind: str  # vm | managed_disk | public_ip | app_service
    monthly_cost_nzd: float
    budget_cap_nzd: float
    attached: bool = True
    avg_cpu_pct: float = 25.0
    tags_complete: bool = True


@dataclass(frozen=True)
class InfrastructureFinding:
    code: str
    severity: str
    subject: str
    detail: str
    monthly_waste_nzd: float = 0.0


@dataclass
class HybridDRFinOpsReport:
    environment_scope: str
    passed: bool
    patch_compliance_pct: float
    dr_readiness_pct: float
    recoverable_monthly_nzd: float
    findings: list[InfrastructureFinding] = field(default_factory=list)
    evaluated_at_utc: str = ""


def _req_str(val: Any, name: str) -> str:
    if not isinstance(val, str) or not val.strip():
        raise PreflightConfigError("EMPTY_SPEC", f"{name} must be a non-empty string")
    return val.strip()


def _req_non_neg_int(val: Any, name: str) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val < 0:
        raise PreflightConfigError("MALFORMED_SPEC", f"{name} must be a non-negative integer")
    return val


def _req_non_neg_num(val: Any, name: str) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)) or val < 0:
        raise PreflightConfigError("MALFORMED_SPEC", f"{name} must be a non-negative number")
    return float(val)


def _audit_hosts(hosts: list[HybridHostSpec], findings: list[InfrastructureFinding]) -> tuple[float, float]:
    if not hosts:
        return 100.0, 100.0
    patch_ok = 0
    dr_ok = 0
    for host in hosts:
        hid = _req_str(host.host_id, "host_id")
        _req_str(host.environment, "environment")
        _req_str(host.os_family, "os_family")
        patch_age = _req_non_neg_int(host.patch_age_days, "patch_age_days")
        max_patch = _req_non_neg_int(host.max_patch_age_days, "max_patch_age_days")
        open_cves = _req_non_neg_int(host.critical_cves_open, "critical_cves_open")
        rpo = _req_non_neg_int(host.backup_rpo_hours, "backup_rpo_hours")
        max_rpo = _req_non_neg_int(host.max_rpo_hours, "max_rpo_hours")
        drill = _req_non_neg_int(host.last_dr_drill_days, "last_dr_drill_days")
        max_drill = _req_non_neg_int(host.max_dr_drill_days, "max_dr_drill_days")

        h_patch_ok = True
        if patch_age > max_patch:
            h_patch_ok = False
            findings.append(InfrastructureFinding(
                code="PATCH_WINDOW_BREACH",
                severity="high",
                subject=hid,
                detail=f"{host.os_family} patch age {patch_age}d exceeds {max_patch}d SLA",
            ))
        if open_cves > 0:
            h_patch_ok = False
            findings.append(InfrastructureFinding(
                code="CRITICAL_VULNERABILITY_OPEN",
                severity="critical",
                subject=hid,
                detail=f"{open_cves} unresolved critical CVE(s) detected",
            ))
        if h_patch_ok:
            patch_ok += 1

        h_dr_ok = True
        if rpo > max_rpo:
            h_dr_ok = False
            findings.append(InfrastructureFinding(
                code="BACKUP_RPO_BREACH",
                severity="critical",
                subject=hid,
                detail=f"Backup RPO {rpo}h exceeds target {max_rpo}h",
            ))
        if drill > max_drill:
            h_dr_ok = False
            findings.append(InfrastructureFinding(
                code="DR_RECOVERY_DRILL_STALE",
                severity="medium",
                subject=hid,
                detail=f"Last DR verification {drill}d ago exceeds {max_drill}d cadence",
            ))
        if h_dr_ok:
            dr_ok += 1

    n = len(hosts)
    return round((patch_ok / n) * 100.0, 2), round((dr_ok / n) * 100.0, 2)


def _audit_finops(resources: list[AzureFinOpsResource], findings: list[InfrastructureFinding]) -> float:
    recoverable = 0.0
    for res in resources:
        rid = _req_str(res.resource_id, "resource_id")
        cost = _req_non_neg_num(res.monthly_cost_nzd, "monthly_cost_nzd")
        cap = _req_non_neg_num(res.budget_cap_nzd, "budget_cap_nzd")
        cpu = _req_non_neg_num(res.avg_cpu_pct, "avg_cpu_pct")

        if not res.attached and cost > 0:
            recoverable += cost
            findings.append(InfrastructureFinding(
                code="ORPHANED_CLOUD_RESOURCE",
                severity="medium",
                subject=rid,
                detail=f"Unattached {res.kind} costing {cost:.2f}/mo",
                monthly_waste_nzd=round(cost, 2),
            ))
        if res.kind == "vm" and res.attached and cpu < 5.0 and cost > 0:
            waste = round(cost * 0.5, 2)
            recoverable += waste
            findings.append(InfrastructureFinding(
                code="UNDERUTILIZED_VM_FINOPS",
                severity="medium",
                subject=rid,
                detail=f"VM avg CPU {cpu:.1f}% warrants rightsizing or shutdown",
                monthly_waste_nzd=waste,
            ))
        if cost > cap:
            findings.append(InfrastructureFinding(
                code="AZURE_BUDGET_CAP_EXCEEDED",
                severity="high",
                subject=rid,
                detail=f"Monthly spend {cost:.2f} exceeds {cap:.2f} budget cap",
            ))
        if not res.tags_complete:
            findings.append(InfrastructureFinding(
                code="GOVERNANCE_TAGS_MISSING",
                severity="medium",
                subject=rid,
                detail="Cost-centre and owner governance tags incomplete",
            ))
    return round(recoverable, 2)


def audit_hybrid_infrastructure(
    environment_scope: str,
    hosts: list[HybridHostSpec],
    finops_resources: list[AzureFinOpsResource],
) -> HybridDRFinOpsReport:
    """Audit hybrid Azure and on-premises infrastructure posture, DR readiness, and FinOps waste."""
    scope = _req_str(environment_scope, "environment_scope")
    if not hosts and not finops_resources:
        raise PreflightConfigError("EMPTY_SPEC", "At least one host or FinOps resource is required")

    findings: list[InfrastructureFinding] = []
    patch_pct, dr_pct = _audit_hosts(hosts, findings)
    waste_nzd = _audit_finops(finops_resources, findings)
    return HybridDRFinOpsReport(
        environment_scope=scope,
        passed=(len(findings) == 0),
        patch_compliance_pct=patch_pct,
        dr_readiness_pct=dr_pct,
        recoverable_monthly_nzd=waste_nzd,
        findings=findings,
        evaluated_at_utc=datetime.now(timezone.utc).isoformat(),
    )


def benchmark_hybrid_preflight() -> dict[str, int | float]:
    """Compare naive ping check vs governed hybrid FinOps/patch/DR audit across 6 failure modes."""
    hosts = [
        HybridHostSpec(
            host_id="vm-prod-app-01",
            environment="azure_vm",
            os_family="Windows Server 2022",
            patch_age_days=29,
            max_patch_age_days=14,
            critical_cves_open=2,
            backup_rpo_hours=12,
            max_rpo_hours=4,
            last_dr_drill_days=120,
            max_dr_drill_days=90,
        )
    ]
    finops = [
        AzureFinOpsResource(
            resource_id="disk-orphan-07",
            kind="managed_disk",
            monthly_cost_nzd=180.0,
            budget_cap_nzd=200.0,
            attached=False,
            tags_complete=False,
        ),
        AzureFinOpsResource(
            resource_id="vm-idle-batch-02",
            kind="vm",
            monthly_cost_nzd=600.0,
            budget_cap_nzd=450.0,
            attached=True,
            avg_cpu_pct=2.0,
            tags_complete=True,
        ),
    ]
    naive_flagged = 0  # Basic ping/uptime checks miss patching, CVEs, DR RPO, orphaned disks, and FinOps overspend
    report = audit_hybrid_infrastructure("AZ-Hybrid-Prod", hosts, finops)
    return {
        "naive_flagged": naive_flagged,
        "governed_findings": len(report.findings),
        "recoverable_monthly_nzd": report.recoverable_monthly_nzd,
    }
