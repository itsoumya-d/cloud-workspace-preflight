"""HTTP adapter combining Azure ARM preflight checks with factory-monitor public endpoints."""

from __future__ import annotations

import json
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from cloud_preflight.azure_deploy import audit_azure_deployment

_ALLOWED_HEALTH = {"ok", "healthy"}
_BLOCKED_LIFECYCLE_STATES = {"error", "faulted", "halted", "degraded", "failed"}


class FactoryMonitorAdapterError(RuntimeError):
    """Raised when factory-monitor is unreachable or returns malformed payloads."""


def _require_non_neg_int(payload: dict[str, Any], key: str) -> int:
    if key not in payload:
        raise FactoryMonitorAdapterError(f"ops_snapshot missing required field '{key}'")
    value = payload[key]
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise FactoryMonitorAdapterError(
            f"ops_snapshot field '{key}' must be a non-negative integer, got {value!r}"
        )
    return value


def _http_get_json(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    timeout_s: float = 5.0,
    allow_status: tuple[int, ...] = (200,),
) -> tuple[int, dict[str, Any]]:
    req = urllib.request.Request(url, headers=headers or {}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            status = int(resp.getcode())
            raw = resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        if exc.code in allow_status:
            status = int(exc.code)
            raw = exc.read().decode("utf-8")
        else:
            raise FactoryMonitorAdapterError(
                f"GET {url} returned HTTP {exc.code}. Check service logs or X-Api-Key."
            ) from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise FactoryMonitorAdapterError(
            f"Could not reach factory-monitor at {url}: {exc}. "
            "Start the service or pass fixture data."
        ) from exc

    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise FactoryMonitorAdapterError(
            f"GET {url} returned non-JSON payload: {raw.strip()[:160]}"
        ) from exc

    if not isinstance(data, dict):
        raise FactoryMonitorAdapterError(f"GET {url} must return a JSON object")
    return status, data


def fetch_factory_snapshot(
    api_base_url: str,
    ops_base_url: str | None = None,
    *,
    api_key: str | None = None,
    timeout_s: float = 5.0,
) -> dict[str, Any]:
    """Fetch public health, lifecycle, and ops metrics from factory-monitor HTTP APIs."""
    api_root = api_base_url.rstrip("/")
    ops_root = (ops_base_url or api_base_url).rstrip("/")
    if not api_root.startswith(("http://", "https://")) or not ops_root.startswith(
        ("http://", "https://")
    ):
        raise FactoryMonitorAdapterError("api_base_url and ops_base_url must use http:// or https://")

    headers = {"Accept": "application/json"}
    if api_key:
        headers["X-Api-Key"] = api_key

    _, health = _http_get_json(f"{api_root}/healthz", headers=headers, timeout_s=timeout_s)
    ready_code, ready = _http_get_json(
        f"{api_root}/readyz",
        headers=headers,
        timeout_s=timeout_s,
        allow_status=(200, 503),
    )
    _, lifecycle = _http_get_json(
        f"{api_root}/api/v1/lifecycle", headers=headers, timeout_s=timeout_s
    )
    _, ops_metrics = _http_get_json(
        f"{ops_root}/api/v1/ops/metrics", headers=headers, timeout_s=timeout_s
    )

    return {
        "health_status": str(health.get("status", "")),
        "ready": bool(ready_code == 200 and ready.get("ready") is True),
        "lifecycle_state": str(lifecycle.get("state", "")),
        "sites": _pick_metric(ops_metrics, "sites", "Sites"),
        "outbox_pending": _pick_metric(ops_metrics, "outboxPending", "OutboxPending"),
        "outbox_dead_letter": _pick_metric(ops_metrics, "outboxDeadLetter", "OutboxDeadLetter"),
        "reconciliation_variances": _pick_metric(
            ops_metrics, "reconciliationVariances", "ReconciliationVariances"
        ),
    }


def _pick_metric(payload: dict[str, Any], camel: str, pascal: str) -> Any:
    if camel in payload:
        return payload[camel]
    if pascal in payload:
        return payload[pascal]
    raise FactoryMonitorAdapterError(
        f"ops metrics response missing '{camel}' (or '{pascal}')"
    )


def evaluate_factory_ops_snapshot(
    snapshot: dict[str, Any],
    *,
    max_dead_letter: int = 0,
    max_variances: int = 0,
    max_pending: int = 100,
) -> dict[str, Any]:
    """Validate factory-monitor health, lifecycle, outbox, and reconciliation bounds."""
    if not isinstance(snapshot, dict) or not snapshot:
        raise FactoryMonitorAdapterError("ops_snapshot must be a non-empty JSON object")

    health_status = str(snapshot.get("health_status", "")).strip().lower()
    ready = snapshot.get("ready")
    if not isinstance(ready, bool):
        raise FactoryMonitorAdapterError("ops_snapshot field 'ready' must be a boolean")
    lifecycle_state = str(snapshot.get("lifecycle_state", "")).strip().lower()

    sites = _require_non_neg_int(snapshot, "sites")
    outbox_pending = _require_non_neg_int(snapshot, "outbox_pending")
    outbox_dead_letter = _require_non_neg_int(snapshot, "outbox_dead_letter")
    reconciliation_variances = _require_non_neg_int(snapshot, "reconciliation_variances")

    findings: list[dict[str, str]] = []
    if health_status not in _ALLOWED_HEALTH:
        findings.append({"control_id": "fm_healthz", "detail": f"status={health_status!r}"})
    if not ready:
        findings.append({"control_id": "fm_readyz", "detail": "ready=false"})
    if not lifecycle_state or lifecycle_state in _BLOCKED_LIFECYCLE_STATES:
        findings.append(
            {"control_id": "fm_lifecycle", "detail": f"lifecycle_state={lifecycle_state!r}"}
        )
    if sites < 1:
        findings.append({"control_id": "fm_sites_registered", "detail": f"sites={sites}"})
    if outbox_pending > max_pending:
        findings.append(
            {
                "control_id": "fm_outbox_pending_bound",
                "detail": f"outbox_pending={outbox_pending} > max_pending={max_pending}",
            }
        )
    if outbox_dead_letter > max_dead_letter:
        findings.append(
            {
                "control_id": "fm_outbox_dead_letter",
                "detail": f"outbox_dead_letter={outbox_dead_letter} > max_dead_letter={max_dead_letter}",
            }
        )
    if reconciliation_variances > max_variances:
        findings.append(
            {
                "control_id": "fm_reconciliation_variance",
                "detail": (
                    f"reconciliation_variances={reconciliation_variances} "
                    f"> max_variances={max_variances}"
                ),
            }
        )

    ops_ready = not findings
    return {
        "ops_ready": ops_ready,
        "ops_checks_total": 7,
        "ops_checks_passed": 7 - len(findings),
        "ops_findings": findings,
        "ops_metrics": {
            "sites": sites,
            "outbox_pending": outbox_pending,
            "outbox_dead_letter": outbox_dead_letter,
            "reconciliation_variances": reconciliation_variances,
            "lifecycle_state": lifecycle_state,
        },
    }


def evaluate_combined_deployment(
    case: dict[str, Any],
    *,
    api_base_url: str | None = None,
    ops_base_url: str | None = None,
    api_key: str | None = None,
    timeout_s: float = 5.0,
    max_dead_letter: int = 0,
    max_variances: int = 0,
    max_pending: int = 100,
) -> dict[str, Any]:
    """Gate a deployment on both Azure ARM preflight rules and factory-monitor live state."""
    if not isinstance(case, dict) or not case:
        raise FactoryMonitorAdapterError("deployment case must be a non-empty JSON object")

    arm_template = case.get("arm_template")
    target_name = str(case.get("target_name") or case.get("case_id") or "factory-monitor-azure")
    azure_report = audit_azure_deployment(arm_template, target_name=target_name)

    if api_base_url is not None:
        snapshot = fetch_factory_snapshot(
            api_base_url,
            ops_base_url,
            api_key=api_key,
            timeout_s=timeout_s,
        )
        source_mode = "live-http"
    else:
        snapshot = case.get("ops_snapshot")
        source_mode = "fixture"

    ops_result = evaluate_factory_ops_snapshot(
        snapshot,
        max_dead_letter=max_dead_letter,
        max_variances=max_variances,
        max_pending=max_pending,
    )

    azure_passed = azure_report.passed
    combined_passed = bool(azure_passed and ops_result["ops_ready"])
    return {
        "case_id": str(case.get("case_id") or target_name),
        "mode": source_mode,
        "azure_passed": azure_passed,
        "azure_score": azure_report.score,
        "azure_failed_rules": [f.rule_id for f in azure_report.findings if not f.passed],
        **ops_result,
        "combined_passed": combined_passed,
        "exit_code": 0 if combined_passed else 2,
    }
