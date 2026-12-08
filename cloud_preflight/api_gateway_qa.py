"""AWS API Gateway QA, throttling/timeout bounds, error contract, and X-Ray preflight validator."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .preflight import PreflightConfigError, PreflightReport, audit_workspace

VALID_AUTH_TYPES = {"jwt", "iam", "cognito", "mtls"}


def _pos_num(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and value > 0


def _num_in_range(value: Any, lo: float, hi: float) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and lo <= value <= hi


def extract_api_gateway_qa_spec(bundle: dict[str, Any]) -> dict[str, Any]:
    """Normalize an AWS API Gateway QA, X-Ray, and error-contract bundle into preflight flags."""
    if not isinstance(bundle, dict):
        raise PreflightConfigError("MALFORMED_SPEC", "API Gateway QA bundle must be a JSON object")
    if len(bundle) == 0:
        raise PreflightConfigError("EMPTY_SPEC", "API Gateway QA bundle must be non-empty")

    routes = bundle.get("routes")
    if not isinstance(routes, list):
        raise PreflightConfigError("MALFORMED_SPEC", "'routes' must be a list")
    if len(routes) == 0:
        raise PreflightConfigError("EMPTY_SPEC", "'routes' list must be non-empty")

    err_cfg = bundle.get("errorHandling")
    if err_cfg is not None and not isinstance(err_cfg, dict):
        raise PreflightConfigError("MALFORMED_SPEC", "'errorHandling' must be a JSON object when provided")
    suite = bundle.get("testSuite")
    if suite is not None and not isinstance(suite, dict):
        raise PreflightConfigError("MALFORMED_SPEC", "'testSuite' must be a JSON object when provided")

    auth_flags: list[bool] = []
    throttle_flags: list[bool] = []
    endpoints: list[str] = []

    for route in routes:
        if not isinstance(route, dict) or not str(route.get("path", "")).strip():
            raise PreflightConfigError("MALFORMED_SPEC", "Each route must define a non-empty 'path'")
        timeout = route.get("timeoutMs")
        if timeout is not None and (isinstance(timeout, bool) or not isinstance(timeout, (int, float))):
            raise PreflightConfigError("MALFORMED_SPEC", "'timeoutMs' must be numeric")
        rps = route.get("rateLimitRps")
        burst = route.get("burstLimit")
        if rps is not None and (isinstance(rps, bool) or not isinstance(rps, (int, float))):
            raise PreflightConfigError("MALFORMED_SPEC", "'rateLimitRps' must be numeric")
        if burst is not None and (isinstance(burst, bool) or not isinstance(burst, (int, float))):
            raise PreflightConfigError("MALFORMED_SPEC", "'burstLimit' must be numeric")

        auth = str(route.get("authType", "")).strip().lower()
        auth_flags.append(auth in VALID_AUTH_TYPES)
        throttle_flags.append(_pos_num(rps) and _pos_num(burst) and burst >= rps and _num_in_range(timeout, 1, 29000))
        ep = str(route.get("endpoint", "")).strip()
        if ep:
            endpoints.append(ep)

    err_obj = err_cfg or {}
    raw_codes = err_obj.get("expectedCodes")
    codes = {c for c in raw_codes if isinstance(c, int) and not isinstance(c, bool)} if isinstance(raw_codes, list) else set()
    err_ok = 400 in codes and (401 in codes or 403 in codes) and 429 in codes and 500 in codes and err_obj.get("leakStackTrace") is False

    sr = bundle.get("sampleRate")
    xray_ok = bool(bundle.get("xrayTracingEnabled")) and bool(bundle.get("cloudwatchAlarmsEnabled")) and _num_in_range(sr, 0.0001, 1.0)

    suite_obj = suite or {}
    cov_ok = (
        isinstance(suite_obj.get("functionalCases"), int)
        and suite_obj["functionalCases"] >= 5
        and isinstance(suite_obj.get("edgeCases"), int)
        and suite_obj["edgeCases"] >= 3
        and isinstance(suite_obj.get("securityCases"), int)
        and suite_obj["securityCases"] >= 3
        and suite_obj.get("ciGateEnabled") is True
    )

    return {
        "auth_and_waf_enforced": bool(bundle.get("wafEnabled")) and all(auth_flags),
        "error_contract_verified": err_ok,
        "throttling_and_timeout_bounded": all(throttle_flags),
        "xray_tracing_and_alarms_enabled": xray_ok,
        "regression_cases_covered": cov_ok,
        "endpoint_urls": endpoints if endpoints else ["https://unset.invalid"],
    }


def audit_api_gateway_qa(
    bundle: dict[str, Any],
    *,
    target_name: str = "api-gateway-qa",
    packs: list[str] | None = None,
    packs_dir: Path | None = None,
    min_score: int = 80,
) -> PreflightReport:
    """Audit an AWS API Gateway QA & X-Ray bundle against declarative rule packs."""
    spec = extract_api_gateway_qa_spec(bundle)
    return audit_workspace(
        spec,
        packs or ["api_gateway_qa"],
        target_name=target_name,
        packs_dir=packs_dir,
        min_score=min_score,
    )
