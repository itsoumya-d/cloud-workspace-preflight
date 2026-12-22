"""Reproducible benchmark measuring multi-cloud misconfiguration detection before vs. after preflight."""

from __future__ import annotations

import json
import time

from .agent_instructions import audit_agent_instructions, evaluate_agent_instructions_suite
from .ai_platform import audit_ai_platform
from .aks_workloads import audit_aks_workloads
from .api_gateway_qa import audit_api_gateway_qa
from .aws_landing_zone import audit_aws_landing_zone
from .azure_deploy import audit_azure_deployment
from .capacity_preflight import audit_capacity
from .cloud_governance import audit_cloud_governance
from .conversational_ai import audit_conversational_ai
from .dataform_warehouse import audit_warehouse_transform
from .gitops_k8s import audit_gitops_infra
from .media_inference import audit_media_inference
from .preflight import audit_workspace
from .responsible_ai_tracing import audit_responsible_ai_tracing
from .service_preflight import audit_dockerfile_service
from .service_standards import audit_service_standards
from .snowflake_dbt import audit_snowflake_dbt
from .verify_repair import repair_and_verify

BROKEN_MECHANICAL_REPORT = {
    "target_name": "   ",
    "packs_evaluated": ["k8s"],
    "score": 140,
    "passed": False,
    "evaluated_rules_count": 99,
    "passed_count": 0,
    "failed_count": 1,
    "critical_failures": 0,
    "findings": [
        {
            "rule_id": "K8S-RES-001",
            "pack": "k8s",
            "severity": "HIGH ",
            "passed": True,
            "field": "cpu_limit_millicores",
            "message": "Container CPU limits defined.",
            "remediation": "Set cpu_limit_millicores > 0.",
            "source_url": " https://kubernetes.io/docs/concepts/configuration/manage-resources-containers/ ",
        }
    ],
}

FLAWED_ARM_TEMPLATE = {
    "resources": [
        {
            "type": "Microsoft.Storage/storageAccounts",
            "properties": {"supportsHttpsTrafficOnly": False, "allowBlobPublicAccess": True, "minimumTlsVersion": "TLS1_0"},
        },
        {
            "type": "Microsoft.Web/sites",
            "identity": {"type": "None"},
            "properties": {"httpsOnly": False, "siteConfig": {"minTlsVersion": "1.0"}},
        },
        {"type": "Microsoft.KeyVault/vaults", "properties": {"enableRbacAuthorization": False}},
    ],
    "diagnosticRetentionDays": 0,
}

HARDENED_ARM_TEMPLATE = {
    "resources": [
        {
            "type": "Microsoft.Storage/storageAccounts",
            "properties": {"supportsHttpsTrafficOnly": True, "allowBlobPublicAccess": False, "minimumTlsVersion": "TLS1_2"},
        },
        {
            "type": "Microsoft.Web/sites",
            "identity": {"type": "SystemAssigned"},
            "properties": {"httpsOnly": True, "siteConfig": {"minTlsVersion": "1.2"}},
        },
        {"type": "Microsoft.KeyVault/vaults", "properties": {"enableRbacAuthorization": True}},
    ],
    "diagnosticRetentionDays": 30,
}

FLAWED_DOCKERFILE = "FROM python:latest\nCMD [\"uvicorn\", \"main:app\"]"
HARDENED_DOCKERFILE = "FROM python:3.11-slim\nUSER appuser\nHEALTHCHECK CMD curl -f http://127.0.0.1:8000/health\nCMD [\"uvicorn\", \"main:app\"]"
FLAWED_SERVICE_RUNTIME = {"cors_allow_origins": ["*"], "pii_redaction_enabled": False, "tls_in_transit_enforced": False, "data_retention_days": 0, "consent_opt_out_supported": False}
HARDENED_SERVICE_RUNTIME = {"cors_allow_origins": ["https://app.example.com"], "pii_redaction_enabled": True, "tls_in_transit_enforced": True, "data_retention_days": 90, "consent_opt_out_supported": True}

FLAWED_GITOPS_BUNDLE = {
    "workload": {
        "replicas": 1,
        "containers": [{"name": "api", "image": "ghcr.io/example/api:latest", "securityContext": {"privileged": True, "allowPrivilegeEscalation": True}, "resources": {}}],
    },
    "gitops": {"targetRevision": "HEAD", "automatedSelfHeal": False},
    "terraform": {"backendEncrypted": False, "stateLockingEnabled": False},
    "database": {"tlsEnforced": False, "backupRetentionDays": 0},
}
HARDENED_GITOPS_BUNDLE = {
    "workload": {
        "replicas": 2,
        "containers": [{"name": "api", "image": "ghcr.io/example/api:v1.4.2", "securityContext": {"privileged": False, "allowPrivilegeEscalation": False}, "resources": {"limits": {"cpu": "500m", "memory": "512Mi"}}}],
    },
    "gitops": {"targetRevision": "v1.4.2", "automatedSelfHeal": True},
    "terraform": {"backendEncrypted": True, "stateLockingEnabled": True},
    "database": {"tlsEnforced": True, "backupRetentionDays": 14},
}

FLAWED_CAPACITY_SPEC = {
    "hpa_enabled": False,
    "min_replicas": 0,
    "max_replicas": 1,
    "target_cpu_utilization_percent": 0,
    "downscale_stabilization_seconds": 0,
    "readiness_probe_configured": False,
}

HARDENED_CAPACITY_SPEC = {
    "hpa_enabled": True,
    "min_replicas": 3,
    "max_replicas": 12,
    "target_cpu_utilization_percent": 65,
    "downscale_stabilization_seconds": 300,
    "readiness_probe_configured": True,
}

FLAWED_AI_PLATFORM_BUNDLE = {
    "gateway": {"authEnabled": False, "rateLimitPerMin": 0, "routes": [{"provider": "openai", "model": "gpt-4o", "endpoint": "http://gateway.internal/v1", "fallbacks": [], "timeoutMs": 0, "costCenter": "", "spendBudgetUsd": 0}]},
    "mcp_servers": [{"name": "shell-exec", "version": "latest", "endpoint": "http://mcp.internal/sse", "allowedTools": [], "unrestrictedShell": True}],
    "observability": {"otelEnabled": False},
    "evaluation": {"evalGateEnabled": False, "evalCaseCount": 0},
}
HARDENED_AI_PLATFORM_BUNDLE = {
    "gateway": {"authEnabled": True, "rateLimitPerMin": 120, "routes": [{"provider": "anthropic", "model": "claude-sonnet-4-5", "endpoint": "https://gateway.internal/v1", "fallbacks": ["openai/gpt-4o"], "timeoutMs": 8000, "costCenter": "search-assistant", "spendBudgetUsd": 2500}]},
    "mcp_servers": [{"name": "listings-search", "version": "1.2.0", "endpoint": "https://mcp.internal/listings", "allowedTools": ["search_inventory", "get_listing_metadata"], "unrestrictedShell": False}],
    "observability": {"otelEnabled": True},
    "evaluation": {"evalGateEnabled": True, "evalCaseCount": 20},
}

FLAWED_MEDIA_INFERENCE_BUNDLE = {
    "pipelines": [{"name": "tts-stream", "modality": "tts", "sampleRateHz": 8000, "maxDurationSec": 0, "maxBatchSize": 0, "framework": "pytorch", "digest": "latest", "gpuMemoryMb": 0, "p95BudgetMs": 150, "p95LatencyMs": 420, "endpoint": "http://tts.internal/v1"}],
    "queue": {"maxQueueDepth": 0, "workerCount": 0, "dropPolicy": "unbounded"},
    "evaluation": {"evalGateEnabled": False, "metrics": [], "minEvalCases": 0},
}
HARDENED_MEDIA_INFERENCE_BUNDLE = {
    "pipelines": [{"name": "tts-stream", "modality": "tts", "sampleRateHz": 24000, "maxDurationSec": 45, "maxBatchSize": 8, "framework": "pytorch", "digest": "sha256:9f8e7d6c5b4a", "gpuMemoryMb": 8192, "p95BudgetMs": 180, "p95LatencyMs": 118, "endpoint": "https://tts.internal/v1"}],
    "queue": {"maxQueueDepth": 64, "workerCount": 4, "dropPolicy": "shed"},
    "evaluation": {"evalGateEnabled": True, "metrics": ["mos", "wer"], "minEvalCases": 50},
}

BASELINE_FLAWED_WORKSPACE = {
    "iam_actions": ["s3:*", "ec2:*"],
    "ebs_encrypted": False,
    "imdsv2_required": False,
    "ingress_cidrs": ["0.0.0.0/0"],
    "workload_identity_enabled": False,
    "aks_rbac_enabled": False,
    "managed_identity_enabled": False,
    "cpu_limit_millicores": 0,
    "run_as_non_root": False,
    "model_proxy_auth_required": False,
}

COMPLIANT_WORKSPACE = {
    "iam_actions": ["s3:GetObject", "kms:Decrypt"],
    "ebs_encrypted": True,
    "imdsv2_required": True,
    "ingress_cidrs": ["10.24.0.0/16"],
    "workload_identity_enabled": True,
    "aks_rbac_enabled": True,
    "managed_identity_enabled": True,
    "cpu_limit_millicores": 2000,
    "run_as_non_root": True,
    "model_proxy_auth_required": True,
}

FLAWED_WAREHOUSE_BUNDLE = {
    "models": [
        {"name": "stg_shifts", "layer": "bronze"},
        {"name": "mart_hours", "layer": "gold", "materialized": "incremental", "dependsOn": []},
    ],
    "semantic_definitions": [],
    "orchestration": {"retries": 0, "maxStalenessHours": 48, "alertOnStale": False},
    "governance": {"retentionDays": 0, "piiMasked": False},
}

HARDENED_WAREHOUSE_BUNDLE = {
    "models": [
        {"name": "raw_shifts", "layer": "bronze"},
        {"name": "int_shifts", "layer": "silver", "materialized": "incremental", "uniqueKey": ["shift_id"], "partitionBy": "DATE(shift_start)", "dependsOn": ["raw_shifts"], "assertions": ["notNull:shift_id", "uniqueKey:shift_id"]},
        {"name": "mart_payroll", "layer": "gold", "materialized": "incremental", "uniqueKey": ["account_id", "period_date"], "partitionBy": "period_date", "dependsOn": ["int_shifts"], "assertions": ["nonNull:account_id"]},
    ],
    "semantic_definitions": [{"metric": "scheduled_hours", "grain": "account_day", "owner": "data-eng"}],
    "orchestration": {"retries": 2, "maxStalenessHours": 6, "alertOnStale": True},
    "governance": {"retentionDays": 365, "piiMasked": True},
}

FLAWED_AWS_LANDING_ZONE_BUNDLE = {
    "organizations": {"organizationalUnits": ["shared"], "scpEnforced": False, "denyRootUser": False, "regionDenyEnabled": False},
    "audit": {"logArchiveAccountId": "", "kmsEncrypted": False, "multiRegionTrail": False},
    "identity": {"ssoEnabled": False, "staticIamKeysAllowed": True, "oidcFederationOnly": False},
    "iac": {"tool": "terraform", "moduleSourcePinned": False, "planApprovalRequired": False, "remoteStateEncrypted": False},
    "resilience": {"multiAzEnabled": False, "automatedBackupEnabled": False, "rtoMinutes": 0, "rpoMinutes": 0},
    "sre": {"sloAvailabilityTarget": 95.0, "errorBudgetAlertEnabled": False, "doraMetricsTracked": ["mttr"], "maxChangeFailureRatePct": 35.0},
}

HARDENED_AWS_LANDING_ZONE_BUNDLE = {
    "organizations": {"organizationalUnits": ["security", "workloads"], "scpEnforced": True, "denyRootUser": True, "regionDenyEnabled": True},
    "audit": {"logArchiveAccountId": "111122223333", "kmsEncrypted": True, "multiRegionTrail": True},
    "identity": {"ssoEnabled": True, "staticIamKeysAllowed": False, "oidcFederationOnly": True},
    "iac": {"tool": "terraform", "moduleSourcePinned": True, "planApprovalRequired": True, "remoteStateEncrypted": True},
    "resilience": {"multiAzEnabled": True, "automatedBackupEnabled": True, "rtoMinutes": 30, "rpoMinutes": 15},
    "sre": {"sloAvailabilityTarget": 99.9, "errorBudgetAlertEnabled": True, "doraMetricsTracked": ["deployment_frequency", "lead_time", "change_failure_rate", "mttr"], "maxChangeFailureRatePct": 5.0},
}


def run_benchmark() -> dict[str, object]:
    t0 = time.perf_counter()
    flawed = audit_workspace(
        BASELINE_FLAWED_WORKSPACE,
        ["aws", "gcp", "azure", "k8s"],
        target_name="flawed-pilot",
    )
    compliant = audit_workspace(
        COMPLIANT_WORKSPACE,
        ["aws", "gcp", "azure", "k8s"],
        target_name="hardened-pilot",
    )
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    return {
        "commands_from_clean_clone": 1,
        "baseline_without_preflight_caught": 0,
        "after_preflight_caught": flawed.failed_count,
        "total_faults_seeded": flawed.evaluated_rules_count,
        "flawed_score": flawed.score,
        "compliant_score": compliant.score,
        "compliant_passed": compliant.passed,
        "elapsed_ms": elapsed_ms,
    }


def run_service_benchmark() -> dict[str, object]:
    """Measure container web-app and privacy controls caught before vs. after preflight."""
    flawed = audit_dockerfile_service(FLAWED_DOCKERFILE, FLAWED_SERVICE_RUNTIME, target_name="flawed-service")
    hardened = audit_dockerfile_service(HARDENED_DOCKERFILE, HARDENED_SERVICE_RUNTIME, target_name="hardened-service")
    return {
        "before_service_controls_caught": 0,
        "after_service_controls_caught": flawed.failed_count,
        "total_service_controls": flawed.evaluated_rules_count,
        "flawed_service_score": flawed.score,
        "hardened_service_score": hardened.score,
    }


def run_azure_benchmark() -> dict[str, object]:
    """Measure Azure ARM/Bicep deployment controls caught before vs. after preflight."""
    flawed = audit_azure_deployment(FLAWED_ARM_TEMPLATE, target_name="flawed-arm")
    hardened = audit_azure_deployment(HARDENED_ARM_TEMPLATE, target_name="hardened-arm")
    return {
        "before_azure_controls_caught": 0,
        "after_azure_controls_caught": flawed.failed_count,
        "total_azure_controls": flawed.evaluated_rules_count,
        "flawed_azure_score": flawed.score,
        "hardened_azure_score": hardened.score,
    }


def run_verify_repair_benchmark() -> dict[str, object]:
    """Measure before/after rubric score for mechanical repair and human escalation."""
    repaired = repair_and_verify(BROKEN_MECHANICAL_REPORT)
    policy_fail = {
        "target_name": "prod-cluster",
        "packs_evaluated": ["aws"],
        "score": 40,
        "max_score": 100,
        "passed": False,
        "evaluated_rules_count": 1,
        "passed_count": 0,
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
                "remediation": "Replace wildcard actions with least-privilege actions.",
                "source_url": "https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html",
            }
        ],
    }
    escalated = repair_and_verify(policy_fail)
    return {
        "before_verify_score": repaired["before_score"],
        "after_repair_score": repaired["after_score"],
        "rubric_threshold": repaired["threshold"],
        "repair_rounds": repaired["rounds_executed"],
        "non_mechanical_escalated": len(escalated["human_review_required"]),
    }


def run_gitops_benchmark() -> dict[str, object]:
    """Measure Kubernetes, GitOps, Terraform state, and DB controls caught before vs. after preflight."""
    flawed = audit_gitops_infra(FLAWED_GITOPS_BUNDLE, target_name="flawed-gitops")
    hardened = audit_gitops_infra(HARDENED_GITOPS_BUNDLE, target_name="hardened-gitops")
    return {
        "before_gitops_controls_caught": 0,
        "after_gitops_controls_caught": flawed.failed_count,
        "total_gitops_controls": flawed.evaluated_rules_count,
        "flawed_gitops_score": flawed.score,
        "hardened_gitops_score": hardened.score,
    }


def run_capacity_benchmark() -> dict[str, object]:
    """Measure elastic-capacity controls caught before vs. after preflight."""
    flawed = audit_capacity(FLAWED_CAPACITY_SPEC, target_name="flawed-capacity")
    hardened = audit_capacity(HARDENED_CAPACITY_SPEC, target_name="hardened-capacity")
    return {
        "before_capacity_controls_caught": 0,
        "after_capacity_controls_caught": flawed.failed_count,
        "total_capacity_controls": flawed.evaluated_rules_count,
        "flawed_capacity_score": flawed.score,
        "hardened_capacity_score": hardened.score,
    }


def run_ai_platform_benchmark() -> dict[str, object]:
    """Measure AI gateway, routing fallback, cost attribution, and MCP controls caught before vs. after."""
    flawed = audit_ai_platform(FLAWED_AI_PLATFORM_BUNDLE, target_name="flawed-ai-platform")
    hardened = audit_ai_platform(HARDENED_AI_PLATFORM_BUNDLE, target_name="hardened-ai-platform")
    return {
        "before_ai_platform_controls_caught": 0,
        "after_ai_platform_controls_caught": flawed.failed_count,
        "total_ai_platform_controls": flawed.evaluated_rules_count,
        "flawed_ai_platform_score": flawed.score,
        "hardened_ai_platform_score": hardened.score,
    }


def run_warehouse_benchmark() -> dict[str, object]:
    """Measure Dataform medallion, incremental idempotency, and freshness controls caught before vs. after."""
    flawed = audit_warehouse_transform(FLAWED_WAREHOUSE_BUNDLE, target_name="flawed-dw")
    hardened = audit_warehouse_transform(HARDENED_WAREHOUSE_BUNDLE, target_name="hardened-dw")
    return {
        "before_warehouse_controls_caught": 0,
        "after_warehouse_controls_caught": flawed.failed_count,
        "total_warehouse_controls": flawed.evaluated_rules_count,
        "flawed_warehouse_score": flawed.score,
        "hardened_warehouse_score": hardened.score,
    }


def run_media_inference_benchmark(iterations: int = 100) -> dict[str, object]:
    """Measure TTS/avatar ML serving controls caught and p95 evaluation latency under batch load."""
    flawed = audit_media_inference(FLAWED_MEDIA_INFERENCE_BUNDLE, target_name="flawed-media")
    hardened = audit_media_inference(HARDENED_MEDIA_INFERENCE_BUNDLE, target_name="hardened-media")
    latencies: list[float] = []
    for _ in range(iterations):
        t0 = time.perf_counter()
        audit_media_inference(HARDENED_MEDIA_INFERENCE_BUNDLE, target_name="load-media")
        latencies.append((time.perf_counter() - t0) * 1000.0)
    latencies.sort()
    p95_ms = round(latencies[max(0, int(0.95 * len(latencies)) - 1)], 3)
    return {
        "before_media_controls_caught": 0,
        "after_media_controls_caught": flawed.failed_count,
        "total_media_controls": flawed.evaluated_rules_count,
        "flawed_media_score": flawed.score,
        "hardened_media_score": hardened.score,
        "media_p95_ms": p95_ms,
    }


def run_aws_landing_zone_benchmark() -> dict[str, object]:
    """Measure AWS landing zone, Well-Architected, and SRE/DORA controls caught before vs. after preflight."""
    t0 = time.perf_counter()
    flawed = audit_aws_landing_zone(FLAWED_AWS_LANDING_ZONE_BUNDLE, target_name="flawed-aws-lz")
    hardened = audit_aws_landing_zone(HARDENED_AWS_LANDING_ZONE_BUNDLE, target_name="hardened-aws-lz")
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    return {
        "before_aws_lz_controls_caught": 0,
        "after_aws_lz_controls_caught": flawed.failed_count,
        "total_aws_lz_controls": flawed.evaluated_rules_count,
        "flawed_aws_lz_score": flawed.score,
        "hardened_aws_lz_score": hardened.score,
        "aws_lz_elapsed_ms": elapsed_ms,
    }


FLAWED_API_QA_BUNDLE = {
    "wafEnabled": False,
    "xrayTracingEnabled": False,
    "sampleRate": 0.0,
    "cloudwatchAlarmsEnabled": False,
    "errorHandling": {"expectedCodes": [200], "leakStackTrace": True},
    "testSuite": {"functionalCases": 1, "edgeCases": 0, "securityCases": 0, "ciGateEnabled": False},
    "routes": [{"path": "/v1/orders", "authType": "none", "rateLimitRps": 0, "burstLimit": 0, "timeoutMs": 60000, "endpoint": "http://api.internal.local/v1/orders"}],
}
HARDENED_API_QA_BUNDLE = {
    "wafEnabled": True,
    "xrayTracingEnabled": True,
    "sampleRate": 0.25,
    "cloudwatchAlarmsEnabled": True,
    "errorHandling": {"expectedCodes": [400, 401, 429, 500], "leakStackTrace": False},
    "testSuite": {"functionalCases": 8, "edgeCases": 4, "securityCases": 4, "ciGateEnabled": True},
    "routes": [{"path": "/v1/orders", "authType": "jwt", "rateLimitRps": 500, "burstLimit": 1000, "timeoutMs": 5000, "endpoint": "https://api.example.com/v1/orders"}],
}


def run_api_gateway_qa_benchmark(iterations: int = 100) -> dict[str, object]:
    """Measure AWS API Gateway QA controls caught before vs. after preflight and p95 latency."""
    flawed = audit_api_gateway_qa(FLAWED_API_QA_BUNDLE, target_name="flawed-api-qa")
    hardened = audit_api_gateway_qa(HARDENED_API_QA_BUNDLE, target_name="hardened-api-qa")
    latencies: list[float] = []
    for _ in range(iterations):
        t0 = time.perf_counter()
        audit_api_gateway_qa(HARDENED_API_QA_BUNDLE, target_name="load-api-qa")
        latencies.append((time.perf_counter() - t0) * 1000.0)
    latencies.sort()
    p95_ms = round(latencies[max(0, int(0.95 * len(latencies)) - 1)], 3)
    return {
        "before_api_qa_controls_caught": 0,
        "after_api_qa_controls_caught": flawed.failed_count,
        "total_api_qa_controls": flawed.evaluated_rules_count,
        "flawed_api_qa_score": flawed.score,
        "hardened_api_qa_score": hardened.score,
        "api_qa_p95_ms": p95_ms,
    }


FLAWED_CONVERSATIONAL_AI_BUNDLE = {
    "channels": {
        "text": {"enabled": True, "minConfidence": 0.4},
        "speech": {"enabled": False, "asrTimeoutMs": 5500, "minConfidence": 0.5},
    },
    "guardrails": {"promptInjectionCheck": False, "piiRedactionEnabled": False, "requireGrounding": False, "lowConfidenceHandoff": False},
    "evaluation": {"evalGateEnabled": False, "evalCaseCount": 2},
    "connectors": [{"system": "erp", "authType": "none", "scopes": [], "allowUnscopedWrite": True, "endpoint": "http://erp.internal/api"}],
}
HARDENED_CONVERSATIONAL_AI_BUNDLE = {
    "channels": {
        "text": {"enabled": True, "minConfidence": 0.8},
        "speech": {"enabled": True, "asrTimeoutMs": 1200, "minConfidence": 0.78},
    },
    "guardrails": {"promptInjectionCheck": True, "piiRedactionEnabled": True, "requireGrounding": True, "lowConfidenceHandoff": True},
    "evaluation": {"evalGateEnabled": True, "evalCaseCount": 12},
    "connectors": [{"system": "work-orders", "authType": "oauth2", "scopes": ["tickets:read"], "allowUnscopedWrite": False, "endpoint": "https://api.example.com/work-orders"}],
}


def run_conversational_ai_benchmark(iterations: int = 100) -> dict[str, object]:
    """Measure conversational NLP/speech chatbot controls caught before vs. after preflight."""
    flawed = audit_conversational_ai(FLAWED_CONVERSATIONAL_AI_BUNDLE, target_name="flawed-conv")
    hardened = audit_conversational_ai(HARDENED_CONVERSATIONAL_AI_BUNDLE, target_name="hardened-conv")
    latencies: list[float] = []
    for _ in range(iterations):
        t0 = time.perf_counter()
        audit_conversational_ai(HARDENED_CONVERSATIONAL_AI_BUNDLE, target_name="bench-conv")
        latencies.append((time.perf_counter() - t0) * 1000.0)
    latencies.sort()
    p95_ms = round(latencies[max(0, int(0.95 * len(latencies)) - 1)], 3)
    return {
        "before_conv_controls_caught": 0,
        "after_conv_controls_caught": flawed.failed_count,
        "total_conv_controls": flawed.evaluated_rules_count,
        "flawed_conv_score": flawed.score,
        "hardened_conv_score": hardened.score,
        "conv_p95_ms": p95_ms,
    }


FLAWED_CLOUD_GOVERNANCE_BUNDLE = {
    "governance": {"policyMode": "audit", "wildcardRbacAllowed": True, "pimJitRequired": False, "mfaRequired": False},
    "finops": {"requiredTags": ["owner"], "alertThresholdPct": 120, "rightsizingEnabled": False},
    "migration": {"strategy": "lift", "dependenciesMapped": False, "cutoverRehearsed": False, "rollbackWindowMinutes": 0, "rtoMinutes": 30, "rpoMinutes": 60},
    "network": {"privateEndpointsRequired": False, "hubSpokeIsolation": False, "publicAdminIngressOpen": True, "minTlsVersion": 1.0},
    "resilience": {"redundancyMode": "lrs", "lastDrDrillDays": 365},
    "operations": {"adrSignedOff": False, "sloTargetPct": 95.0, "logRetentionDays": 14},
}
HARDENED_CLOUD_GOVERNANCE_BUNDLE = {
    "governance": {"policyMode": "enforce", "wildcardRbacAllowed": False, "pimJitRequired": True, "mfaRequired": True},
    "finops": {"requiredTags": ["owner", "environment", "cost_center"], "alertThresholdPct": 85, "rightsizingEnabled": True},
    "migration": {"strategy": "replatform", "dependenciesMapped": True, "cutoverRehearsed": True, "rollbackWindowMinutes": 30, "rtoMinutes": 60, "rpoMinutes": 15},
    "network": {"privateEndpointsRequired": True, "hubSpokeIsolation": True, "publicAdminIngressOpen": False, "minTlsVersion": 1.2},
    "resilience": {"redundancyMode": "gzrs", "lastDrDrillDays": 45},
    "operations": {"adrSignedOff": True, "sloTargetPct": 99.9, "logRetentionDays": 180},
}


def run_cloud_governance_benchmark(iterations: int = 100) -> dict[str, object]:
    """Measure cloud governance, FinOps, and migration controls caught before vs. after."""
    flawed = audit_cloud_governance(FLAWED_CLOUD_GOVERNANCE_BUNDLE, target_name="flawed-cgov")
    hardened = audit_cloud_governance(HARDENED_CLOUD_GOVERNANCE_BUNDLE, target_name="hardened-cgov")
    latencies: list[float] = []
    for _ in range(iterations):
        t0 = time.perf_counter()
        audit_cloud_governance(HARDENED_CLOUD_GOVERNANCE_BUNDLE, target_name="bench-cgov")
        latencies.append((time.perf_counter() - t0) * 1000.0)
    latencies.sort()
    p95_ms = round(latencies[max(0, int(0.95 * len(latencies)) - 1)], 3)
    return {
        "before_cloud_gov_controls_caught": 0,
        "after_cloud_gov_controls_caught": flawed.failed_count,
        "total_cloud_gov_controls": flawed.evaluated_rules_count,
        "flawed_cloud_gov_score": flawed.score,
        "hardened_cloud_gov_score": hardened.score,
        "cloud_gov_p95_ms": p95_ms,
    }


FLAWED_SNOWFLAKE_DBT_BUNDLE = {
    "models": [
        {"name": "stg_orders", "layer": "staging", "database": "RAW", "schema": "STG", "warehouse": "", "primaryKey": "order_id", "tests": ["not_null"]},
        {"name": "fct_orders", "layer": "mart", "database": "MART", "schema": "CORE", "warehouse": "DW_WH", "dependsOn": [], "estimatedRows": 25_000_000, "clusterBy": [], "primaryKey": "order_id", "tests": ["not_null"], "contractEnforced": False},
    ],
    "migration": {"sqlServerLegacyObjects": ["dbo.usp_load_orders"], "dialectTranspiled": False, "remainingTsqlPatterns": ["ISNULL("], "rowsIn": 2000, "rowsOut": 1950, "rowsRejected": 5, "sourceSum": 1000.0, "targetSum": 980.0, "tolerance": 0.01},
    "cicd": {"provider": "manual", "sqlLintEnabled": False, "dbtTestOnPr": False, "branchProtection": False},
    "observability": {"sourceFreshnessWarnHours": 12, "sourceFreshnessErrorHours": 48, "runResultsAlerting": False, "lineageDocsPublished": False},
    "governance": {"roleBasedAccess": False, "autoSuspendSeconds": 1800, "resourceMonitorEnabled": False, "piiColumnMasking": False},
}
HARDENED_SNOWFLAKE_DBT_BUNDLE = {
    "models": [
        {"name": "stg_orders", "layer": "staging", "database": "RAW", "schema": "STG", "warehouse": "INGEST_WH", "primaryKey": "order_id", "tests": ["unique", "not_null"]},
        {"name": "fct_orders", "layer": "mart", "database": "MART", "schema": "CORE", "warehouse": "TRANSFORM_WH", "dependsOn": ["stg_orders"], "estimatedRows": 25_000_000, "clusterBy": ["order_date"], "primaryKey": "order_id", "tests": ["unique", "not_null"], "contractEnforced": True},
    ],
    "migration": {"sqlServerLegacyObjects": ["dbo.usp_load_orders"], "dialectTranspiled": True, "remainingTsqlPatterns": [], "rowsIn": 2000, "rowsOut": 1995, "rowsRejected": 5, "sourceSum": 250000.0, "targetSum": 250000.0, "tolerance": 0.01},
    "cicd": {"provider": "azure_devops", "sqlLintEnabled": True, "dbtTestOnPr": True, "branchProtection": True},
    "observability": {"sourceFreshnessWarnHours": 4, "sourceFreshnessErrorHours": 12, "runResultsAlerting": True, "lineageDocsPublished": True},
    "governance": {"roleBasedAccess": True, "autoSuspendSeconds": 120, "resourceMonitorEnabled": True, "piiColumnMasking": True},
}


def run_snowflake_dbt_benchmark(iterations: int = 100) -> dict[str, object]:
    """Measure Snowflake + dbt migration controls caught before vs. after."""
    flawed = audit_snowflake_dbt(FLAWED_SNOWFLAKE_DBT_BUNDLE, target_name="flawed-sdb")
    hardened = audit_snowflake_dbt(HARDENED_SNOWFLAKE_DBT_BUNDLE, target_name="hardened-sdb")
    latencies: list[float] = []
    for _ in range(iterations):
        t0 = time.perf_counter()
        audit_snowflake_dbt(HARDENED_SNOWFLAKE_DBT_BUNDLE, target_name="bench-sdb")
        latencies.append((time.perf_counter() - t0) * 1000.0)
    latencies.sort()
    p95_ms = round(latencies[max(0, int(0.95 * len(latencies)) - 1)], 3)
    return {
        "before_snowflake_dbt_controls_caught": 0,
        "after_snowflake_dbt_controls_caught": flawed.failed_count,
        "total_snowflake_dbt_controls": flawed.evaluated_rules_count,
        "flawed_snowflake_dbt_score": flawed.score,
        "hardened_snowflake_dbt_score": hardened.score,
        "snowflake_dbt_p95_ms": p95_ms,
    }


FLAWED_SERVICE_STANDARDS_BUNDLE = {
    "reviewPolicy": {"minApprovals": 1, "codeownersRequired": False, "adrRequired": False, "runbookUpdated": False},
    "ledger": {"usesIntegerMinorUnits": False, "debitsEqualCredits": False, "entriesMinorUnits": [500, -450]},
    "messaging": {"idempotencyKeyRequired": False, "eventDrivenVersioned": False},
    "api": {"versioningScheme": "none", "schemaContractValidated": False, "timeoutBudgetMs": 60000, "leakStackTrace": True},
    "delivery": {"ciRequiredChecksPassed": False, "unitTestsCount": 3, "integrationTestsCount": 0, "doraMetricsTracked": False},
    "aiGovernance": {"humanReviewRequired": False, "secretsRedacted": False, "evalOrTestGateRequired": False},
    "observability": {"structuredLoggingEnabled": False, "tracingEnabled": False, "postIncidentReviewRequired": False, "slosDefined": False},
}
HARDENED_SERVICE_STANDARDS_BUNDLE = {
    "reviewPolicy": {"minApprovals": 2, "codeownersRequired": True, "adrRequired": True, "runbookUpdated": True},
    "ledger": {"usesIntegerMinorUnits": True, "debitsEqualCredits": True, "entriesMinorUnits": [25000, -25000]},
    "messaging": {"idempotencyKeyRequired": True, "eventDrivenVersioned": True},
    "api": {"versioningScheme": "semver", "schemaContractValidated": True, "timeoutBudgetMs": 5000, "leakStackTrace": False},
    "delivery": {"ciRequiredChecksPassed": True, "unitTestsCount": 24, "integrationTestsCount": 6, "doraMetricsTracked": True},
    "aiGovernance": {"humanReviewRequired": True, "secretsRedacted": True, "evalOrTestGateRequired": True},
    "observability": {"structuredLoggingEnabled": True, "tracingEnabled": True, "postIncidentReviewRequired": True, "slosDefined": True},
}


def run_service_standards_benchmark(iterations: int = 100) -> dict[str, object]:
    """Measure service engineering, DORA CI/CD, and AI governance controls caught before vs. after."""
    flawed = audit_service_standards(FLAWED_SERVICE_STANDARDS_BUNDLE, target_name="flawed-std")
    hardened = audit_service_standards(HARDENED_SERVICE_STANDARDS_BUNDLE, target_name="hardened-std")
    latencies: list[float] = []
    for _ in range(iterations):
        t0 = time.perf_counter()
        audit_service_standards(HARDENED_SERVICE_STANDARDS_BUNDLE, target_name="bench-std")
        latencies.append((time.perf_counter() - t0) * 1000.0)
    latencies.sort()
    p95_ms = round(latencies[max(0, int(0.95 * len(latencies)) - 1)], 3)
    return {
        "before_service_standards_controls_caught": 0,
        "after_service_standards_controls_caught": flawed.failed_count,
        "total_service_standards_controls": flawed.evaluated_rules_count,
        "flawed_service_standards_score": flawed.score,
        "hardened_service_standards_score": hardened.score,
        "service_standards_p95_ms": p95_ms,
    }


def run_agent_instructions_benchmark() -> dict[str, object]:
    """Measure repository agent instructions & SKILL.md eval accuracy before vs. after preflight."""
    res = evaluate_agent_instructions_suite()
    return {
        "before_agent_instructions_matched": res["baseline_matched"],
        "after_agent_instructions_matched": res["guarded_matched"],
        "total_agent_instructions_cases": res["total_cases"],
        "agent_instructions_eval_ms": res["elapsed_ms"],
    }


FLAWED_AKS_WORKLOAD_BUNDLE = {
    "registry": {"loginServer": "public.docker.io", "acrManagedIdentityPull": False, "acrAdminUserEnabled": True},
    "deployments": [{"name": "api", "minReplicas": 1, "availabilityZones": 1, "podDisruptionBudget": {"minAvailable": 0}, "containers": [{"image": "public.docker.io/api:latest", "securityContext": {"runAsNonRoot": False, "allowPrivilegeEscalation": True}, "readinessProbe": False, "livenessProbe": False, "resources": {"requests": {}, "limits": {}}}]}],
    "asyncWorkers": [{"queue": "servicebus", "maxRetries": 0, "deadLetteringEnabled": False, "idempotencyKeyRequired": False}],
    "observability": {"logAnalyticsRetentionDays": 0},
}
HARDENED_AKS_WORKLOAD_BUNDLE = {
    "registry": {"loginServer": "prodreg.azurecr.io", "acrManagedIdentityPull": True, "acrAdminUserEnabled": False},
    "deployments": [{"name": "api", "minReplicas": 2, "availabilityZones": 3, "podDisruptionBudget": {"minAvailable": 1}, "containers": [{"image": "prodreg.azurecr.io/api:v1.4.2", "securityContext": {"runAsNonRoot": True, "allowPrivilegeEscalation": False}, "readinessProbe": True, "livenessProbe": True, "resources": {"requests": {"cpu": "250m", "memory": "256Mi"}, "limits": {"cpu": "500m", "memory": "512Mi"}}}]}],
    "asyncWorkers": [{"queue": "servicebus", "maxRetries": 5, "deadLetteringEnabled": True, "idempotencyKeyRequired": True}],
    "observability": {"logAnalyticsRetentionDays": 30},
}


def run_aks_workloads_benchmark(iterations: int = 100) -> dict[str, object]:
    """Measure AKS Docker container and async-worker controls caught before vs. after."""
    flawed = audit_aks_workloads(FLAWED_AKS_WORKLOAD_BUNDLE, target_name="flawed-aks")
    hardened = audit_aks_workloads(HARDENED_AKS_WORKLOAD_BUNDLE, target_name="hardened-aks")
    latencies: list[float] = []
    for _ in range(iterations):
        t0 = time.perf_counter()
        audit_aks_workloads(HARDENED_AKS_WORKLOAD_BUNDLE, target_name="bench-aks")
        latencies.append((time.perf_counter() - t0) * 1000.0)
    latencies.sort()
    return {
        "before_aks_controls_caught": 0,
        "after_aks_controls_caught": flawed.failed_count,
        "total_aks_controls": flawed.evaluated_rules_count,
        "flawed_aks_score": flawed.score,
        "hardened_aks_score": hardened.score,
        "aks_p95_ms": round(latencies[max(0, int(0.95 * len(latencies)) - 1)], 3),
    }


FLAWED_RAI_BUNDLE = {
    "tracing": {"otelEnabled": False, "requiredSpanAttributes": [], "samplingRate": 0.0, "spanExporterTimeoutMs": 30000, "collectorEndpoint": "http://otel.local"},
    "privacy": {"redactBeforeExport": False, "blockedPatterns": [], "rawPromptLogging": True},
    "safety": {"maxToxicityScore": 0.9, "biasAuditEnabled": False, "humanApprovalForMutations": False, "fallbackBehavior": "none"},
    "copilot": {"allowedTools": ["*"], "maxToolSteps": 30, "sandboxedExecution": False},
    "evaluation": {"goldenDatasetCount": 2, "minGroundednessScore": 0.4, "regressionBlockEnabled": False, "seed": "bad"},
}
HARDENED_RAI_BUNDLE = {
    "tracing": {"otelEnabled": True, "requiredSpanAttributes": ["gen_ai.system", "gen_ai.request.model", "gen_ai.usage.input_tokens", "gen_ai.usage.output_tokens"], "samplingRate": 0.25, "spanExporterTimeoutMs": 5000, "collectorEndpoint": "https://otel.internal.example/v1/traces"},
    "privacy": {"redactBeforeExport": True, "blockedPatterns": ["email", "ssn", "api_key"], "rawPromptLogging": False},
    "safety": {"maxToxicityScore": 0.20, "biasAuditEnabled": True, "humanApprovalForMutations": True, "fallbackBehavior": "escalate"},
    "copilot": {"allowedTools": ["trace_query", "dataset_diff", "eval_run"], "maxToolSteps": 6, "sandboxedExecution": True},
    "evaluation": {"goldenDatasetCount": 16, "minGroundednessScore": 0.90, "regressionBlockEnabled": True, "seed": 42},
}


def run_responsible_ai_benchmark(iterations: int = 100) -> dict[str, object]:
    """Measure responsible-AI tracing, safety, and copilot controls caught before vs. after."""
    flawed = audit_responsible_ai_tracing(FLAWED_RAI_BUNDLE, target_name="flawed-rai")
    hardened = audit_responsible_ai_tracing(HARDENED_RAI_BUNDLE, target_name="hardened-rai")
    latencies: list[float] = []
    for _ in range(iterations):
        t0 = time.perf_counter()
        audit_responsible_ai_tracing(HARDENED_RAI_BUNDLE, target_name="bench-rai")
        latencies.append((time.perf_counter() - t0) * 1000.0)
    latencies.sort()
    return {
        "before_responsible_ai_controls_caught": 0,
        "after_responsible_ai_controls_caught": flawed.failed_count,
        "total_responsible_ai_controls": flawed.evaluated_rules_count,
        "flawed_responsible_ai_score": flawed.score,
        "hardened_responsible_ai_score": hardened.score,
        "responsible_ai_p95_ms": round(latencies[max(0, int(0.95 * len(latencies)) - 1)], 3),
    }


if __name__ == "__main__":
    print(json.dumps({**run_benchmark(), **run_service_benchmark(), **run_azure_benchmark(), **run_verify_repair_benchmark(), **run_gitops_benchmark(), **run_capacity_benchmark(), **run_ai_platform_benchmark(), **run_warehouse_benchmark(), **run_media_inference_benchmark(), **run_aws_landing_zone_benchmark(), **run_api_gateway_qa_benchmark(), **run_conversational_ai_benchmark(), **run_cloud_governance_benchmark(), **run_snowflake_dbt_benchmark(), **run_service_standards_benchmark(), **run_agent_instructions_benchmark(), **run_aks_workloads_benchmark(), **run_responsible_ai_benchmark()}, indent=2))
