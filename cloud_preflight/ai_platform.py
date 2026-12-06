"""Shared AI gateway, model routing fallback, cost attribution, and MCP server preflight validator."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .preflight import PreflightConfigError, PreflightReport, audit_workspace


def _is_positive_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and value > 0


def extract_ai_platform_spec(bundle: dict[str, Any]) -> dict[str, Any]:
    """Normalize an AI gateway, model routing, and MCP runtime bundle into a preflight manifest."""
    if not isinstance(bundle, dict):
        raise PreflightConfigError("MALFORMED_SPEC", "AI platform bundle must be a JSON object dictionary")
    if len(bundle) == 0:
        raise PreflightConfigError("EMPTY_SPEC", "AI platform bundle must be non-empty")

    gateway = bundle.get("gateway")
    if not isinstance(gateway, dict):
        raise PreflightConfigError("MALFORMED_SPEC", "AI platform bundle must define a 'gateway' object")

    routes = gateway.get("routes")
    if not isinstance(routes, list):
        raise PreflightConfigError("MALFORMED_SPEC", "'gateway.routes' must be a list")
    if len(routes) == 0:
        raise PreflightConfigError("EMPTY_SPEC", "'gateway.routes' list must be non-empty")

    rate_limit = gateway.get("rateLimitPerMin")
    auth_ok = gateway.get("authEnabled") is True and _is_positive_number(rate_limit)

    fallback_ok: list[bool] = []
    cost_ok: list[bool] = []
    endpoints: list[str] = []

    for route in routes:
        if not isinstance(route, dict):
            raise PreflightConfigError("MALFORMED_SPEC", "Each gateway route must be a JSON object")
        provider = str(route.get("provider", "")).strip()
        model = str(route.get("model", "")).strip()
        if not provider or not model:
            raise PreflightConfigError("MALFORMED_SPEC", "Each gateway route requires non-empty 'provider' and 'model'")

        fallbacks = route.get("fallbacks")
        has_fallback = isinstance(fallbacks, list) and len(fallbacks) > 0 and all(isinstance(f, str) and bool(f.strip()) for f in fallbacks)
        fallback_ok.append(has_fallback and _is_positive_number(route.get("timeoutMs")))

        cost_center = str(route.get("costCenter", "")).strip()
        cost_ok.append(bool(cost_center) and _is_positive_number(route.get("spendBudgetUsd")))

        ep = str(route.get("endpoint", "")).strip()
        if ep:
            endpoints.append(ep)

    mcp_servers = bundle.get("mcp_servers")
    if mcp_servers is not None and not isinstance(mcp_servers, list):
        raise PreflightConfigError("MALFORMED_SPEC", "'mcp_servers' must be a list when provided")
    mcp_list = mcp_servers or []
    mcp_checks: list[bool] = []
    for srv in mcp_list:
        if not isinstance(srv, dict) or not str(srv.get("name", "")).strip():
            raise PreflightConfigError("MALFORMED_SPEC", "Each MCP server entry must be an object with a non-empty 'name'")
        ver = str(srv.get("version", "")).strip().lower()
        tools = srv.get("allowedTools")
        tools_ok = isinstance(tools, list) and len(tools) > 0 and all(isinstance(t, str) and bool(t.strip()) for t in tools)
        mcp_checks.append(bool(ver) and ver != "latest" and tools_ok and srv.get("unrestrictedShell") is False)
        ep = str(srv.get("endpoint", "")).strip()
        if ep:
            endpoints.append(ep)

    obs = bundle.get("observability")
    ev = bundle.get("evaluation")
    if obs is not None and not isinstance(obs, dict):
        raise PreflightConfigError("MALFORMED_SPEC", "'observability' must be a JSON object when provided")
    if ev is not None and not isinstance(ev, dict):
        raise PreflightConfigError("MALFORMED_SPEC", "'evaluation' must be a JSON object when provided")
    obs_obj = obs or {}
    ev_obj = ev or {}
    eval_obs_ok = (
        obs_obj.get("otelEnabled") is True
        and ev_obj.get("evalGateEnabled") is True
        and _is_positive_number(ev_obj.get("evalCaseCount"))
    )

    return {
        "gateway_auth_enforced": auth_ok,
        "fallback_routing_configured": all(fallback_ok),
        "cost_attribution_enabled": all(cost_ok),
        "mcp_tools_scoped": len(mcp_list) > 0 and all(mcp_checks),
        "eval_and_telemetry_enabled": eval_obs_ok,
        "endpoint_urls": endpoints,
    }


def audit_ai_platform(
    bundle: dict[str, Any],
    *,
    target_name: str = "ai-platform",
    packs: list[str] | None = None,
    min_score: int = 80,
    packs_dir: Path | None = None,
) -> PreflightReport:
    """Evaluate a shared AI gateway, model routing, and MCP runtime bundle against the ai_platform pack."""
    spec = extract_ai_platform_spec(bundle)
    chosen_packs = packs if packs is not None else ["ai_platform"]
    return audit_workspace(
        spec,
        chosen_packs,
        target_name=target_name,
        min_score=min_score,
        packs_dir=packs_dir,
    )
