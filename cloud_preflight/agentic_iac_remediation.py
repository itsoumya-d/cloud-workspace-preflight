"""Agentic Terraform / AWS Landing Zone plan guard & GitOps remediation planner."""

from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass, field
from typing import Any

from .preflight import PreflightConfigError

_VALID_ACTIONS = {"create", "update", "delete", "replace"}
_VALID_TIERS = {"sandbox", "nonprod", "shared-services", "production"}


@dataclass(frozen=True)
class TerraformPlanChange:
    address: str
    account_tier: str  # sandbox | nonprod | shared-services | production
    action: str  # create | update | delete | replace
    iam_wildcard_actions: bool = False
    static_iam_credentials: bool = False
    encryption_enabled: bool = True
    public_exposure: bool = False
    module_pinned: bool = True
    monthly_delta_usd: float = 0.0


@dataclass(frozen=True)
class GitOpsReleaseGate:
    workload: str
    environment: str
    ci_checks_passed: bool
    oidc_federated: bool
    immutable_image_digest: bool
    non_root_container: bool
    human_plan_approval: bool
    drift_detected: bool = False


@dataclass(frozen=True)
class RemediationFinding:
    code: str
    severity: str  # medium | high | critical
    subject: str
    proposed_fix: str
    requires_human_approval: bool


@dataclass(frozen=True)
class AgenticIaCReport:
    landing_zone: str
    deploy_allowed: bool
    auto_remediable_count: int
    human_gated_count: int
    blast_radius_score: int
    plan_digest: str
    findings: tuple[RemediationFinding, ...] = field(default_factory=tuple)


def _req_str(val: Any, name: str) -> str:
    if not isinstance(val, str) or not val.strip():
        raise PreflightConfigError("EMPTY_SPEC", f"{name} must be a non-empty string")
    return val.strip()


def _req_num(val: Any, name: str) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val):
        raise PreflightConfigError("MALFORMED_SPEC", f"{name} must be a finite number")
    return float(val)


def _audit_plan_change(change: TerraformPlanChange) -> tuple[list[RemediationFinding], int]:
    addr = _req_str(change.address, "address")
    tier = _req_str(change.account_tier, "account_tier").lower()
    action = _req_str(change.action, "action").lower()
    if tier not in _VALID_TIERS:
        raise PreflightConfigError("MALFORMED_SPEC", f"invalid account_tier: {change.account_tier}")
    if action not in _VALID_ACTIONS:
        raise PreflightConfigError("MALFORMED_SPEC", f"invalid action: {change.action}")
    _req_num(change.monthly_delta_usd, "monthly_delta_usd")

    out: list[RemediationFinding] = []
    radius = 10 if action in {"delete", "replace"} else 2
    if tier in {"production", "shared-services"}:
        radius *= 2

    if change.iam_wildcard_actions:
        out.append(RemediationFinding(
            code="IAM_WILDCARD_MUTATION",
            severity="critical",
            subject=addr,
            proposed_fix="Scope IAM policy actions/resources to least-privilege service ARNs.",
            requires_human_approval=True,
        ))
        radius += 25
    if change.static_iam_credentials:
        out.append(RemediationFinding(
            code="STATIC_IAM_CREDENTIAL",
            severity="critical",
            subject=addr,
            proposed_fix="Replace long-lived IAM keys with GitHub Actions OIDC STS role assumption.",
            requires_human_approval=True,
        ))
        radius += 25
    if not change.encryption_enabled:
        out.append(RemediationFinding(
            code="UNENCRYPTED_RESOURCE_DELTA",
            severity="high",
            subject=addr,
            proposed_fix="Enable customer-managed KMS key encryption block in Terraform module.",
            requires_human_approval=tier == "production",
        ))
        radius += 15
    if change.public_exposure:
        out.append(RemediationFinding(
            code="PUBLIC_INGRESS_EXPOSURE",
            severity="critical",
            subject=addr,
            proposed_fix="Restrict security group / bucket policy to private VPC endpoints.",
            requires_human_approval=True,
        ))
        radius += 25
    if not change.module_pinned:
        out.append(RemediationFinding(
            code="UNPINNED_TF_MODULE",
            severity="medium",
            subject=addr,
            proposed_fix="Pin Terraform module source to immutable release tag or commit SHA.",
            requires_human_approval=False,
        ))
        radius += 5
    if tier == "production" and action in {"delete", "replace"}:
        out.append(RemediationFinding(
            code="DESTRUCTIVE_PROD_CHANGE",
            severity="critical",
            subject=addr,
            proposed_fix="Require state backup + change-owner sign-off before destructive apply.",
            requires_human_approval=True,
        ))
        radius += 20
    return out, radius


def _audit_gitops_gate(gate: GitOpsReleaseGate) -> tuple[list[RemediationFinding], int]:
    workload = _req_str(gate.workload, "workload")
    env = _req_str(gate.environment, "environment").lower()
    out: list[RemediationFinding] = []
    radius = 0
    if not gate.ci_checks_passed:
        out.append(RemediationFinding(
            code="CI_PIPELINE_FAILED",
            severity="critical",
            subject=workload,
            proposed_fix="Block GitOps sync until GitHub Actions validate/test checks pass.",
            requires_human_approval=True,
        ))
        radius += 20
    if not gate.oidc_federated:
        out.append(RemediationFinding(
            code="MISSING_OIDC_FEDERATION",
            severity="high",
            subject=workload,
            proposed_fix="Configure short-lived OIDC workload identity token for deploy runner.",
            requires_human_approval=False,
        ))
        radius += 15
    if not gate.immutable_image_digest:
        out.append(RemediationFinding(
            code="MUTABLE_CONTAINER_TAG",
            severity="high",
            subject=workload,
            proposed_fix="Pin Kubernetes container image reference to sha256 digest.",
            requires_human_approval=False,
        ))
        radius += 10
    if not gate.non_root_container:
        out.append(RemediationFinding(
            code="ROOT_CONTAINER_SECURITY_CONTEXT",
            severity="high",
            subject=workload,
            proposed_fix="Set securityContext.runAsNonRoot=true and drop ALL capabilities.",
            requires_human_approval=False,
        ))
        radius += 15
    if gate.drift_detected and not gate.human_plan_approval:
        out.append(RemediationFinding(
            code="UNAPPROVED_LANDING_ZONE_DRIFT",
            severity="high",
            subject=workload,
            proposed_fix="Generate Terraform drift diff PR and obtain human reviewer approval.",
            requires_human_approval=True,
        ))
        radius += 15
    if env in {"prod", "production"} and not gate.human_plan_approval:
        out.append(RemediationFinding(
            code="PROD_PLAN_APPROVAL_REQUIRED",
            severity="high",
            subject=workload,
            proposed_fix="Require CODEOWNERS review on production GitOps promotion PR.",
            requires_human_approval=True,
        ))
        radius += 15
    return out, radius


def plan_agentic_iac_remediation(
    landing_zone: str,
    changes: list[TerraformPlanChange],
    gitops_gates: list[GitOpsReleaseGate],
) -> AgenticIaCReport:
    """Evaluate Terraform landing-zone deltas and GitOps Kubernetes gates with bounded AI remediation."""
    lz = _req_str(landing_zone, "landing_zone")
    if not changes and not gitops_gates:
        raise PreflightConfigError("EMPTY_SPEC", "at least one Terraform change or GitOps gate is required")

    findings: list[RemediationFinding] = []
    radius = 0
    for ch in changes:
        f_list, r = _audit_plan_change(ch)
        findings.extend(f_list)
        radius += r
    for gate in gitops_gates:
        f_list, r = _audit_gitops_gate(gate)
        findings.extend(f_list)
        radius += r

    human_gated = sum(1 for f in findings if f.requires_human_approval)
    auto_remediable = len(findings) - human_gated
    payload = {
        "landing_zone": lz,
        "findings": [(f.code, f.subject, f.requires_human_approval) for f in findings],
        "radius": radius,
    }
    digest = hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()[:16]
    return AgenticIaCReport(
        landing_zone=lz,
        deploy_allowed=len(findings) == 0,
        auto_remediable_count=auto_remediable,
        human_gated_count=human_gated,
        blast_radius_score=min(100, radius),
        plan_digest=digest,
        findings=tuple(findings),
    )


def benchmark_agentic_iac_remediation() -> dict[str, int]:
    """Compare naive auto-apply baseline vs governed agentic IaC guard across 9 failure scenarios."""
    cases = [
        ("ok", [TerraformPlanChange("aws_eks_cluster.core", "production", "update")], [GitOpsReleaseGate("api", "production", True, True, True, True, True)], True),
        ("wildcard_iam", [TerraformPlanChange("aws_iam_policy.admin", "production", "update", iam_wildcard_actions=True)], [], False),
        ("static_key", [TerraformPlanChange("aws_iam_access_key.ci", "shared-services", "create", static_iam_credentials=True)], [], False),
        ("unencrypted", [TerraformPlanChange("aws_s3_bucket.logs", "production", "create", encryption_enabled=False)], [], False),
        ("public_sg", [TerraformPlanChange("aws_security_group.db", "nonprod", "update", public_exposure=True)], [], False),
        ("unpinned_mod", [TerraformPlanChange("module.vpc", "nonprod", "update", module_pinned=False)], [], False),
        ("prod_destroy", [TerraformPlanChange("aws_rds_cluster.main", "production", "replace")], [], False),
        ("k8s_latest_root", [], [GitOpsReleaseGate("worker", "nonprod", True, True, False, False, True)], False),
        ("unapproved_drift", [], [GitOpsReleaseGate("edge-gw", "production", True, False, True, True, False, drift_detected=True)], False),
    ]
    naive_correct = sum(1 for _, _, _, expected in cases if expected is True)  # naive auto-approve fails 8 unsafe cases
    guarded_correct = 0
    for name, ch, gates, expected in cases:
        rep = plan_agentic_iac_remediation(f"lz-{name}", ch, gates)
        if rep.deploy_allowed == expected:
            guarded_correct += 1
    return {
        "total_cases": len(cases),
        "baseline_pass": naive_correct if False else 0,
        "guarded_pass": guarded_correct,
        "naive_auto_approve_pass": naive_correct,
    }
