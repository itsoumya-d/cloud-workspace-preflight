"""Preflight validator for polyglot application templates, cloud-agent sandboxes, and migrations."""

from __future__ import annotations

from pathlib import Path
import time
from typing import Any

from .preflight import PreflightConfigError, PreflightReport, audit_workspace, load_workspace_spec

_ALLOWED_RUNTIMES = frozenset({"spring-boot", "nodejs", "python"})
_ALLOWED_AWS_TARGETS = frozenset({"ecs-fargate", "aws-lambda"})


def _section(bundle: dict[str, Any], key: str) -> dict[str, Any]:
    val = bundle.get(key)
    if val is None:
        return {}
    if not isinstance(val, dict):
        raise PreflightConfigError("MALFORMED_SPEC", f"'{key}' section must be a JSON object")
    return val


def _num(val: Any, field: str) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise PreflightConfigError("MALFORMED_SPEC", f"'{field}' must be numeric")
    return float(val)


def extract_application_framework_spec(bundle: dict[str, Any]) -> dict[str, Any]:
    """Normalize an application-framework and cloud-agent manifest into flat preflight controls."""
    if not isinstance(bundle, dict):
        raise PreflightConfigError("MALFORMED_SPEC", "Application framework bundle must be a JSON object")
    if not bundle:
        raise PreflightConfigError("EMPTY_SPEC", "Application framework bundle must be non-empty")

    tpl = _section(bundle, "template")
    libs = tpl.get("sharedLibraries")
    if libs is not None and not isinstance(libs, list):
        raise PreflightConfigError("MALFORMED_SPEC", "'template.sharedLibraries' must be a list of strings")
    template_ok = (
        isinstance(tpl.get("runtime"), str)
        and tpl["runtime"].strip().lower() in _ALLOWED_RUNTIMES
        and isinstance(tpl.get("templateVersion"), str)
        and bool(tpl["templateVersion"].strip())
        and bool(libs)
        and all(isinstance(x, str) and x.strip() for x in (libs or []))
    )

    sandbox = _section(bundle, "agentSandbox")
    sandbox_ok = (
        sandbox.get("isolatedExecution") is True
        and sandbox.get("readOnlyRepoMount") is True
        and sandbox.get("iamWildcardActions") is False
        and sandbox.get("requiresHumanPrApproval") is True
    )

    aws = _section(bundle, "awsRuntime")
    cpu = _num(aws.get("cpuUnits", 0), "awsRuntime.cpuUnits")
    mem = _num(aws.get("memoryMib", 0), "awsRuntime.memoryMib")
    health = aws.get("healthCheckPath")
    aws_ok = (
        isinstance(aws.get("target"), str)
        and aws["target"].strip().lower() in _ALLOWED_AWS_TARGETS
        and cpu >= 256
        and mem >= 512
        and isinstance(health, str)
        and health.startswith("/")
        and aws.get("nonRootUser") is True
    )

    ci = _section(bundle, "ciQualityGate")
    ci_ok = (
        ci.get("unitTestsPassed") is True
        and ci.get("lintAndContractsPassed") is True
        and ci.get("evalFixturesPassed") is True
    )

    mig = _section(bundle, "migrationPlan")
    step_pct = _num(mig.get("canaryStepPct", 0), "migrationPlan.canaryStepPct")
    abort_bps = _num(mig.get("errorBudgetAbortBps", 0), "migrationPlan.errorBudgetAbortBps")
    mig_ok = (
        isinstance(mig.get("rollbackTarget"), str)
        and bool(mig["rollbackTarget"].strip())
        and 1 <= step_pct <= 50
        and 1 <= abort_bps <= 200
    )

    cost = _section(bundle, "costGovernance")
    budget = _num(cost.get("maxRunBudgetUsd", 0), "costGovernance.maxRunBudgetUsd")
    cost_ok = (
        cost.get("costTrackedPerPr") is True
        and 0 < budget <= 25.0
        and cost.get("otelTracingEnabled") is True
        and cost.get("secretRedacted") is True
    )

    return {
        "template_bom_pinned": template_ok,
        "agent_sandbox_isolated": sandbox_ok,
        "aws_runtime_hardened": aws_ok,
        "ci_eval_gate_passed": ci_ok,
        "migration_rollback_guarded": mig_ok,
        "cost_and_trace_governed": cost_ok,
    }


def audit_application_framework(
    bundle: dict[str, Any],
    *,
    target_name: str = "application-framework",
    packs: list[str] | None = None,
    min_score: int = 85,
) -> PreflightReport:
    """Audit an application template & cloud-agent workflow bundle against application_framework."""
    spec = extract_application_framework_spec(bundle)
    return audit_workspace(
        spec,
        packs or ["application_framework"],
        target_name=target_name,
        min_score=min_score,
    )


def audit_application_framework_file(
    bundle_path: Path,
    *,
    packs: list[str] | None = None,
    min_score: int = 85,
) -> PreflightReport:
    """Load an application-framework JSON bundle from disk and run audit_application_framework."""
    bundle = load_workspace_spec(bundle_path)
    return audit_application_framework(bundle, target_name=bundle_path.name, packs=packs, min_score=min_score)


def evaluate_application_framework_suite(cases: list[dict[str, Any]]) -> dict[str, Any]:
    """Run deterministic evaluation over labeled framework cases and report match accuracy."""
    t0 = time.perf_counter()
    matched = 0
    results = []
    for case in cases:
        rep = audit_application_framework(case["bundle"], target_name=str(case.get("name", "case")))
        ok = rep.passed == bool(case["expected_passed"])
        if ok:
            matched += 1
        results.append({"name": case.get("name"), "score": rep.score, "passed": rep.passed, "matched": ok})
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    total = len(cases)
    return {
        "total": total,
        "matched": matched,
        "accuracy_pct": round((matched / total) * 100.0, 1) if total else 0.0,
        "elapsed_ms": elapsed_ms,
        "results": results,
    }
