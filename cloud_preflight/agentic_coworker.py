"""Preflight checks for multi-agent coworker orchestration (LangGraph/MCP/A2A), FastAPI/React, and Kubernetes readiness."""

from __future__ import annotations

import copy
import json
import math
from pathlib import Path
from typing import Any

from .preflight import PreflightConfigError, PreflightReport, audit_workspace, load_workspace_spec

_ALLOWED_ORCHESTRATORS = frozenset({"langgraph", "google-adk", "custom-dag"})
_ALLOWED_BACKENDS = frozenset({"fastapi", "flask"})
_ALLOWED_FRONTENDS = frozenset({"react", "nextjs", "vue"})


def _section(bundle: dict[str, Any], key: str) -> dict[str, Any]:
    val = bundle.get(key)
    if val is None:
        return {}
    if not isinstance(val, dict):
        raise PreflightConfigError("MALFORMED_SPEC", f"'{key}' section must be a JSON object")
    return val


def _num(val: Any, field: str) -> float:
    if val is None:
        return 0.0
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise PreflightConfigError("MALFORMED_SPEC", f"'{field}' must be numeric")
    fval = float(val)
    if math.isnan(fval) or math.isinf(fval):
        raise PreflightConfigError("MALFORMED_SPEC", f"'{field}' must be finite")
    return fval


def extract_agentic_coworker_spec(bundle: dict[str, Any]) -> dict[str, Any]:
    """Normalize an enterprise coworker agent bundle into deterministic preflight flags."""
    if not isinstance(bundle, dict):
        raise PreflightConfigError("MALFORMED_SPEC", "Agentic coworker bundle must be a JSON object")
    if not bundle:
        raise PreflightConfigError("EMPTY_SPEC", "Agentic coworker bundle must be non-empty")

    orch = _section(bundle, "orchestrator")
    rec_limit = _num(orch.get("maxRecursionLimit"), "orchestrator.maxRecursionLimit")
    orch_ok = (
        isinstance(orch.get("framework"), str)
        and orch["framework"].strip().lower() in _ALLOWED_ORCHESTRATORS
        and orch.get("checkpointingEnabled") is True
        and orch.get("idempotentResumeKey") is True
        and isinstance(orch.get("deadLetterFallback"), str)
        and bool(orch["deadLetterFallback"].strip())
        and 1 <= rec_limit <= 25
    )

    proto = _section(bundle, "protocols")
    servers = proto.get("mcpServers")
    if not isinstance(servers, list):
        raise PreflightConfigError("MALFORMED_SPEC", "'protocols.mcpServers' must be a list")
    if len(servers) == 0:
        raise PreflightConfigError("EMPTY_SPEC", "'protocols.mcpServers' must contain at least one server")

    endpoints: list[str] = []
    srv_ok = True
    for srv in servers:
        if not isinstance(srv, dict) or not str(srv.get("name", "")).strip():
            raise PreflightConfigError("MALFORMED_SPEC", "Each MCP server must define a non-empty 'name'")
        ver = str(srv.get("version", "")).strip().lower()
        tools = srv.get("allowedTools")
        tools_valid = isinstance(tools, list) and len(tools) > 0 and all(isinstance(t, str) and bool(t.strip()) for t in tools)
        if not ver or ver == "latest" or not tools_valid:
            srv_ok = False
        ep = str(srv.get("endpoint", "")).strip()
        if ep:
            endpoints.append(ep)

    proto_ok = srv_ok and proto.get("a2aSignedTokens") is True and proto.get("allowUnboundedTools") is False

    guards = _section(bundle, "guardrails")
    guards_ok = (
        guards.get("humanApprovalRequired") is True
        and guards.get("tenantIsolationEnabled") is True
        and guards.get("secretRedactionEnabled") is True
    )

    rt = _section(bundle, "runtime")
    cpu = _num(rt.get("cpuMillicores"), "runtime.cpuMillicores")
    mem = _num(rt.get("memoryMib"), "runtime.memoryMib")
    health = rt.get("healthEndpoint")
    rt_ok = (
        isinstance(rt.get("frontend"), str)
        and rt["frontend"].strip().lower() in _ALLOWED_FRONTENDS
        and isinstance(rt.get("backend"), str)
        and rt["backend"].strip().lower() in _ALLOWED_BACKENDS
        and isinstance(health, str)
        and health.startswith("/")
        and rt.get("k8sRunAsNonRoot") is True
        and rt.get("probesConfigured") is True
        and cpu >= 250
        and mem >= 512
    )

    obs = _section(bundle, "observability")
    pass_rate = _num(obs.get("offlineEvalPassRatePct"), "observability.offlineEvalPassRatePct")
    eval_cases = _num(obs.get("evalCaseCount"), "observability.evalCaseCount")
    obs_ok = (
        obs.get("otelTracingEnabled") is True
        and 90.0 <= pass_rate <= 100.0
        and eval_cases >= 10
        and obs.get("liveLlmInUnitTests") is False
    )

    raw_eps = bundle.get("endpoints")
    if raw_eps is not None:
        if not isinstance(raw_eps, list):
            raise PreflightConfigError("MALFORMED_SPEC", "'endpoints' must be a list of URLs")
        endpoints.extend(str(ep).strip() for ep in raw_eps if str(ep).strip())

    return {
        "orchestrator_loop_bounded": orch_ok,
        "protocols_mcp_a2a_scoped": proto_ok,
        "guardrails_isolation_enforced": guards_ok,
        "fullstack_k8s_ready": rt_ok,
        "observability_eval_gated": obs_ok,
        "endpoint_urls": endpoints,
    }


def audit_agentic_coworker(
    bundle: dict[str, Any],
    *,
    target_name: str = "agentic-coworker-bundle",
    packs: list[str] | None = None,
    packs_dir: Path | None = None,
    min_score: int = 100,
) -> PreflightReport:
    """Audit an enterprise AI coworker bundle against declarative agentic_coworker rules."""
    spec = extract_agentic_coworker_spec(bundle)
    return audit_workspace(
        spec,
        list(packs) if packs is not None else ["agentic_coworker"],
        target_name=target_name,
        packs_dir=packs_dir,
        min_score=min_score,
    )


def audit_agentic_coworker_file(
    bundle_path: Path | str,
    *,
    packs: list[str] | None = None,
    packs_dir: Path | None = None,
    min_score: int = 100,
) -> PreflightReport:
    """Load and audit a JSON coworker manifest file."""
    path = Path(bundle_path)
    return audit_agentic_coworker(load_workspace_spec(path), target_name=path.name, packs=packs, packs_dir=packs_dir, min_score=min_score)


def evaluate_agentic_coworker_suite() -> dict[str, int]:
    """Compare baseline shallow JSON check vs full 6-control audit across 12 fixed cases."""
    base: dict[str, Any] = {
        "orchestrator": {"framework": "langgraph", "checkpointingEnabled": True, "maxRecursionLimit": 12, "idempotentResumeKey": True, "deadLetterFallback": "dlq"},
        "protocols": {"mcpServers": [{"name": "kb", "version": "1.2.0", "allowedTools": ["search"], "endpoint": "https://mcp.example"}], "a2aSignedTokens": True, "allowUnboundedTools": False},
        "guardrails": {"humanApprovalRequired": True, "tenantIsolationEnabled": True, "secretRedactionEnabled": True},
        "runtime": {"frontend": "react", "backend": "fastapi", "healthEndpoint": "/healthz", "k8sRunAsNonRoot": True, "cpuMillicores": 500, "memoryMib": 1024, "probesConfigured": True},
        "observability": {"otelTracingEnabled": True, "offlineEvalPassRatePct": 95.0, "evalCaseCount": 12, "liveLlmInUnitTests": False},
        "endpoints": ["https://api.example"],
    }
    cases: list[tuple[dict[str, Any], bool]] = [(copy.deepcopy(base), True) for _ in range(3)]
    mutations: list[tuple[str, str, Any]] = [
        ("orchestrator", "checkpointingEnabled", False),
        ("orchestrator", "maxRecursionLimit", 50),
        ("protocols", "a2aSignedTokens", False),
        ("protocols", "allowUnboundedTools", True),
        ("guardrails", "humanApprovalRequired", False),
        ("guardrails", "tenantIsolationEnabled", False),
        ("runtime", "k8sRunAsNonRoot", False),
        ("observability", "offlineEvalPassRatePct", 75.0),
        ("observability", "liveLlmInUnitTests", True),
    ]
    for sec, key, val in mutations:
        item = copy.deepcopy(base)
        item[sec][key] = val
        cases.append((item, False))

    baseline = sum(1 for item, expected in cases if (bool(item.get("orchestrator")) and bool(item.get("runtime"))) == expected)
    after = sum(1 for item, expected in cases if audit_agentic_coworker(item).passed == expected)
    return {"total_cases": len(cases), "baseline_score": baseline, "after_score": after}


if __name__ == "__main__":
    print(json.dumps(evaluate_agentic_coworker_suite(), sort_keys=True))
