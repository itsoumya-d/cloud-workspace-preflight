"""Reproducible benchmark measuring multi-cloud misconfiguration detection before vs. after preflight."""

from __future__ import annotations

import json
import time

from .azure_deploy import audit_azure_deployment
from .preflight import audit_workspace
from .service_preflight import audit_dockerfile_service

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


if __name__ == "__main__":
    print(json.dumps({**run_benchmark(), **run_service_benchmark(), **run_azure_benchmark()}, indent=2))
