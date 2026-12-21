"""Azure SRE multi-window SLO burn-rate evaluator, Log Analytics alert audit, and AKS resilience gate."""

from __future__ import annotations

import hashlib
import json
import math
from collections.abc import Sequence
from dataclasses import dataclass, field
from enum import Enum

from .preflight import PreflightConfigError


class AlertSeverity(str, Enum):
    OK = "OK"
    TICKET = "TICKET"
    PAGE = "PAGE"


def _req_str(val: str, name: str) -> str:
    if not isinstance(val, str) or not val.strip():
        raise PreflightConfigError("EMPTY_SPEC", f"{name} must be a non-empty string")
    return val.strip()


def _req_finite(val: float, name: str) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(float(val)):
        raise PreflightConfigError("MALFORMED_SPEC", f"{name} must be finite numeric")
    return float(val)


def _req_int_ge(val: int, minimum: int, name: str) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val < minimum:
        raise PreflightConfigError("MALFORMED_SPEC", f"{name} must be an integer >= {minimum}")
    return val


@dataclass(frozen=True)
class SloTarget:
    """Service-level objective and multi-window error-budget burn thresholds."""

    service_name: str
    target_availability_pct: float
    p99_latency_budget_ms: float
    page_fast_burn: float = 14.4
    page_slow_burn: float = 6.0
    ticket_burn: float = 3.0

    def __post_init__(self) -> None:
        _req_str(self.service_name, "service_name")
        avail = _req_finite(self.target_availability_pct, "target_availability_pct")
        if avail <= 90.0 or avail >= 100.0:
            raise PreflightConfigError("MALFORMED_SPEC", "target_availability_pct must be strictly in (90.0, 100.0)")
        p99 = _req_finite(self.p99_latency_budget_ms, "p99_latency_budget_ms")
        if p99 <= 0:
            raise PreflightConfigError("MALFORMED_SPEC", "p99_latency_budget_ms must be > 0")
        for attr in ("page_fast_burn", "page_slow_burn", "ticket_burn"):
            if _req_finite(getattr(self, attr), attr) <= 0:
                raise PreflightConfigError("MALFORMED_SPEC", f"{attr} must be > 0")


@dataclass(frozen=True)
class ServiceWindowMetrics:
    """Observed fast/slow error rates and latency over rolling monitoring windows."""

    fast_window_error_rate: float
    slow_window_error_rate: float
    monthly_error_rate: float
    observed_p99_ms: float

    def __post_init__(self) -> None:
        for attr in ("fast_window_error_rate", "slow_window_error_rate", "monthly_error_rate"):
            v = _req_finite(getattr(self, attr), attr)
            if v < 0.0 or v > 1.0:
                raise PreflightConfigError("MALFORMED_SPEC", f"{attr} must be in [0.0, 1.0]")
        if _req_finite(self.observed_p99_ms, "observed_p99_ms") < 0:
            raise PreflightConfigError("MALFORMED_SPEC", "observed_p99_ms must be >= 0")


@dataclass(frozen=True)
class AzurePlatformPosture:
    """Operational telemetry, IaC drift, and AKS resilience configuration for an Azure service."""

    log_analytics_retention_days: int
    diagnostic_logs_enabled: bool
    oncall_action_group_configured: bool
    aks_availability_zones: int
    hpa_min_replicas: int
    hpa_max_replicas: int
    iac_tool: str  # terraform | bicep
    iac_drift_count: int
    open_overdue_postmortems: int

    def __post_init__(self) -> None:
        _req_int_ge(self.log_analytics_retention_days, 0, "log_analytics_retention_days")
        _req_int_ge(self.aks_availability_zones, 1, "aks_availability_zones")
        min_r = _req_int_ge(self.hpa_min_replicas, 1, "hpa_min_replicas")
        max_r = _req_int_ge(self.hpa_max_replicas, min_r, "hpa_max_replicas")
        if max_r < min_r:
            raise PreflightConfigError("MALFORMED_SPEC", "hpa_max_replicas must be >= hpa_min_replicas")
        tool = _req_str(self.iac_tool, "iac_tool").lower()
        if tool not in ("terraform", "bicep"):
            raise PreflightConfigError("MALFORMED_SPEC", "iac_tool must be 'terraform' or 'bicep'")
        _req_int_ge(self.iac_drift_count, 0, "iac_drift_count")
        _req_int_ge(self.open_overdue_postmortems, 0, "open_overdue_postmortems")


@dataclass(frozen=True)
class SloEvaluationResult:
    service_name: str
    error_budget_fraction: float
    fast_burn_rate: float
    slow_burn_rate: float
    budget_consumed_pct: float
    latency_breached: bool
    alert_severity: AlertSeverity
    freeze_deployments: bool
    findings: tuple[str, ...]


@dataclass(frozen=True)
class AzureSreAuditReport:
    environment: str
    services_evaluated: int
    services_passing: int
    page_alerts: int
    ticket_alerts: int
    freeze_recommended: bool
    results: tuple[SloEvaluationResult, ...] = field(default_factory=tuple)
    readiness_digest: str = ""


def evaluate_service_slo(
    target: SloTarget,
    metrics: ServiceWindowMetrics,
    posture: AzurePlatformPosture,
    *,
    min_retention_days: int = 30,
) -> SloEvaluationResult:
    """Evaluate error-budget burn rate, latency SLO, and Azure/AKS resilience posture."""
    _req_int_ge(min_retention_days, 1, "min_retention_days")
    error_budget = 1.0 - (target.target_availability_pct / 100.0)
    fast_burn = metrics.fast_window_error_rate / error_budget
    slow_burn = metrics.slow_window_error_rate / error_budget
    consumed_pct = (metrics.monthly_error_rate / error_budget) * 100.0
    latency_breached = metrics.observed_p99_ms > target.p99_latency_budget_ms

    findings: list[str] = []
    if fast_burn >= target.page_fast_burn and slow_burn >= target.page_slow_burn:
        severity = AlertSeverity.PAGE
        findings.append(f"multi-window burn alert: fast={fast_burn:.2f}x slow={slow_burn:.2f}x")
    elif slow_burn >= target.ticket_burn or fast_burn >= target.page_fast_burn:
        severity = AlertSeverity.TICKET
        findings.append(f"elevated burn rate: fast={fast_burn:.2f}x slow={slow_burn:.2f}x")
    else:
        severity = AlertSeverity.OK

    if latency_breached:
        findings.append(
            f"p99 latency {metrics.observed_p99_ms:.1f}ms exceeds {target.p99_latency_budget_ms:.1f}ms budget"
        )
    if consumed_pct >= 100.0:
        findings.append(f"monthly error budget exhausted ({consumed_pct:.1f}%)")
    if posture.log_analytics_retention_days < min_retention_days:
        findings.append(
            f"Log Analytics retention {posture.log_analytics_retention_days}d < {min_retention_days}d policy"
        )
    if not posture.diagnostic_logs_enabled:
        findings.append("Azure Monitor diagnostic settings disabled")
    if not posture.oncall_action_group_configured:
        findings.append("on-call Action Group missing")
    if posture.aks_availability_zones < 2:
        findings.append(f"AKS node pool spans {posture.aks_availability_zones} zone (< 2 zones)")
    if posture.hpa_min_replicas < 2 or posture.hpa_max_replicas <= posture.hpa_min_replicas:
        findings.append("AKS HPA lacks multi-replica headroom")
    if posture.iac_drift_count > 0:
        findings.append(f"{posture.iac_tool} detected {posture.iac_drift_count} drifted resource(s)")
    if posture.open_overdue_postmortems > 0:
        findings.append(f"{posture.open_overdue_postmortems} overdue postmortem action(s)")

    freeze = consumed_pct >= 100.0 or severity == AlertSeverity.PAGE
    return SloEvaluationResult(
        service_name=target.service_name,
        error_budget_fraction=round(error_budget, 8),
        fast_burn_rate=round(fast_burn, 3),
        slow_burn_rate=round(slow_burn, 3),
        budget_consumed_pct=round(consumed_pct, 2),
        latency_breached=latency_breached,
        alert_severity=severity,
        freeze_deployments=freeze,
        findings=tuple(findings),
    )


def audit_azure_sre_suite(
    environment: str,
    workloads: Sequence[tuple[SloTarget, ServiceWindowMetrics, AzurePlatformPosture]],
    *,
    min_retention_days: int = 30,
) -> AzureSreAuditReport:
    """Evaluate a fleet of Azure services and emit a deterministic SRE readiness digest."""
    env_clean = _req_str(environment, "environment")
    if not workloads:
        raise PreflightConfigError("EMPTY_SPEC", "At least one workload tuple is required")

    seen: set[str] = set()
    results: list[SloEvaluationResult] = []
    for target, metrics, posture in workloads:
        if target.service_name in seen:
            raise PreflightConfigError("MALFORMED_SPEC", f"Duplicate service_name: {target.service_name}")
        seen.add(target.service_name)
        results.append(evaluate_service_slo(target, metrics, posture, min_retention_days=min_retention_days))

    passing = sum(1 for r in results if not r.findings)
    pages = sum(1 for r in results if r.alert_severity == AlertSeverity.PAGE)
    tickets = sum(1 for r in results if r.alert_severity == AlertSeverity.TICKET)
    freeze = any(r.freeze_deployments for r in results)

    digest_payload = {
        "environment": env_clean,
        "services": [
            {
                "service": r.service_name,
                "severity": r.alert_severity.value,
                "freeze": r.freeze_deployments,
                "findings": list(r.findings),
            }
            for r in results
        ],
    }
    digest = hashlib.sha256(json.dumps(digest_payload, sort_keys=True).encode()).hexdigest()

    return AzureSreAuditReport(
        environment=env_clean,
        services_evaluated=len(results),
        services_passing=passing,
        page_alerts=pages,
        ticket_alerts=tickets,
        freeze_recommended=freeze,
        results=tuple(results),
        readiness_digest=digest,
    )
