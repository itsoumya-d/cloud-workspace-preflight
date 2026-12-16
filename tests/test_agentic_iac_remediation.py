import pytest

from cloud_preflight.agentic_iac_remediation import (
    GitOpsReleaseGate,
    TerraformPlanChange,
    benchmark_agentic_iac_remediation,
    plan_agentic_iac_remediation,
)
from cloud_preflight.preflight import PreflightConfigError


def test_compliant_landing_zone_and_gitops_release_allowed() -> None:
    report = plan_agentic_iac_remediation(
        "aws-auckland-prod",
        changes=[
            TerraformPlanChange(
                address="aws_eks_node_group.services",
                account_tier="production",
                action="update",
                encryption_enabled=True,
                module_pinned=True,
            )
        ],
        gitops_gates=[
            GitOpsReleaseGate(
                workload="telemetry-api",
                environment="production",
                ci_checks_passed=True,
                oidc_federated=True,
                immutable_image_digest=True,
                non_root_container=True,
                human_plan_approval=True,
            )
        ],
    )
    assert report.deploy_allowed is True
    assert report.human_gated_count == 0
    assert report.auto_remediable_count == 0
    assert report.findings == ()
    assert len(report.plan_digest) == 16


def test_empty_and_malformed_specs_rejected() -> None:
    with pytest.raises(PreflightConfigError) as exc_empty:
        plan_agentic_iac_remediation("aws-prod", [], [])
    assert exc_empty.value.code == "EMPTY_SPEC"

    with pytest.raises(PreflightConfigError) as exc_tier:
        plan_agentic_iac_remediation(
            "aws-prod",
            [TerraformPlanChange("aws_s3_bucket.x", "invalid-tier", "create")],
            [],
        )
    assert exc_tier.value.code == "MALFORMED_SPEC"


def test_detects_iam_wildcard_static_key_and_destructive_prod_replace() -> None:
    report = plan_agentic_iac_remediation(
        "aws-core-prod",
        changes=[
            TerraformPlanChange(
                address="aws_iam_policy.ci_deployer",
                account_tier="production",
                action="replace",
                iam_wildcard_actions=True,
                static_iam_credentials=True,
                module_pinned=False,
            )
        ],
        gitops_gates=[
            GitOpsReleaseGate(
                workload="edge-router",
                environment="production",
                ci_checks_passed=False,
                oidc_federated=False,
                immutable_image_digest=False,
                non_root_container=False,
                human_plan_approval=False,
                drift_detected=True,
            )
        ],
    )
    codes = {f.code for f in report.findings}
    assert report.deploy_allowed is False
    assert {
        "IAM_WILDCARD_MUTATION",
        "STATIC_IAM_CREDENTIAL",
        "UNPINNED_TF_MODULE",
        "DESTRUCTIVE_PROD_CHANGE",
        "CI_PIPELINE_FAILED",
        "MISSING_OIDC_FEDERATION",
        "MUTABLE_CONTAINER_TAG",
        "ROOT_CONTAINER_SECURITY_CONTEXT",
        "UNAPPROVED_LANDING_ZONE_DRIFT",
        "PROD_PLAN_APPROVAL_REQUIRED",
    }.issubset(codes)
    assert report.human_gated_count >= 5
    assert report.auto_remediable_count >= 3
    assert report.blast_radius_score == 100


def test_agentic_iac_remediation_benchmark_beats_naive() -> None:
    stats = benchmark_agentic_iac_remediation()
    assert stats["total_cases"] == 9
    assert stats["naive_auto_approve_pass"] == 1
    assert stats["guarded_pass"] == 9
