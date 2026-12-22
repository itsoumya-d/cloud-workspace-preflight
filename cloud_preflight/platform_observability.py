"""Observability readiness validator across services, infrastructure, data pipelines, and AI agents."""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple


class ObservabilityValidationError(ValueError):
    """Raised when an observability manifest cannot be read or is structurally malformed."""


@dataclass(frozen=True)
class ObservabilityReport:
    service_id: str
    passed: bool
    score: int
    checked_controls: int
    passed_controls: int
    missing_pillars: Tuple[str, ...]
    findings: Tuple[str, ...]


_REQUIRED_PILLARS = ("metrics", "logs", "traces", "dashboards")


def _require_bool(mapping: Mapping[str, Any], key: str, section: str) -> bool:
    if key not in mapping or not isinstance(mapping[key], bool):
        raise ObservabilityValidationError(f"{section}.{key} must be a boolean.")
    return mapping[key]


def _require_positive_int(mapping: Mapping[str, Any], key: str, section: str) -> int:
    val = mapping.get(key)
    if not isinstance(val, int) or isinstance(val, bool) or val <= 0:
        raise ObservabilityValidationError(f"{section}.{key} must be a positive integer.")
    return val


def evaluate_observability(spec: Mapping[str, Any]) -> ObservabilityReport:
    """Validate observability posture across metrics, logs, traces, dashboards, SLOs, and agent audit."""
    if not isinstance(spec, Mapping) or not spec:
        raise ObservabilityValidationError("Observability manifest must be a non-empty JSON object.")

    service_id = spec.get("service_id")
    if not isinstance(service_id, str) or not service_id.strip():
        raise ObservabilityValidationError("service_id must be a non-empty string.")
    service_id = service_id.strip()

    pillars = spec.get("pillars")
    if not isinstance(pillars, Mapping):
        raise ObservabilityValidationError("pillars must be a JSON object.")

    findings: List[str] = []
    missing_pillars: List[str] = []
    checked = 0
    passed_count = 0

    for pillar in _REQUIRED_PILLARS:
        checked += 1
        enabled = _require_bool(pillars, pillar, "pillars")
        if enabled:
            passed_count += 1
        else:
            missing_pillars.append(pillar)
            findings.append(f"Missing observability pillar: {pillar}.")

    # Retention check (logs/metrics retention must be >= 30 days)
    checked += 1
    retention_days = _require_positive_int(spec, "retention_days", "manifest")
    if retention_days >= 30:
        passed_count += 1
    else:
        findings.append(f"retention_days={retention_days} is below minimum 30 days.")

    # Error-rate alert threshold must be > 0 and <= 5.0%
    checked += 1
    error_budget = spec.get("error_rate_alert_pct")
    if not isinstance(error_budget, (int, float)) or isinstance(error_budget, bool):
        raise ObservabilityValidationError("manifest.error_rate_alert_pct must be a number.")
    if 0.0 < float(error_budget) <= 5.0:
        passed_count += 1
    else:
        findings.append(f"error_rate_alert_pct={error_budget} must be within (0, 5.0].")

    # Correlation ID propagation & agent action tracing for AI workflows
    checked += 1
    correlation_enabled = _require_bool(spec, "trace_correlation_enabled", "manifest")
    if correlation_enabled:
        passed_count += 1
    else:
        findings.append("trace_correlation_enabled must be true for end-to-end debugging.")

    checked += 1
    agent_audit = _require_bool(spec, "agent_action_audit_enabled", "manifest")
    if agent_audit:
        passed_count += 1
    else:
        findings.append("agent_action_audit_enabled must be true to observe AI agent actions.")

    score = round((passed_count / checked) * 100)
    return ObservabilityReport(
        service_id=service_id,
        passed=passed_count == checked,
        score=score,
        checked_controls=checked,
        passed_controls=passed_count,
        missing_pillars=tuple(missing_pillars),
        findings=tuple(findings),
    )


def evaluate_observability_file(
    path: str | Path,
    *,
    reader: Optional[Callable[[Path], str]] = None,
) -> ObservabilityReport:
    """Load a JSON observability manifest from disk and validate it."""
    target = Path(path)
    read_fn = reader or (lambda p: p.read_text(encoding="utf-8"))
    try:
        raw = read_fn(target)
    except OSError as exc:
        raise ObservabilityValidationError(f"Failed to read observability manifest '{target}': {exc}") from exc

    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ObservabilityValidationError(f"Malformed JSON in '{target}': {exc}") from exc

    return evaluate_observability(payload)
