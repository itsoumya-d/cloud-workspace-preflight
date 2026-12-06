"""Elastic capacity specification normalization and preflight auditing."""

from __future__ import annotations

import math
from pathlib import Path
from typing import Any

from .preflight import PreflightConfigError, PreflightReport, audit_workspace


def _number_field(spec: dict[str, Any], field: str) -> float:
    raw = spec.get(field, 0)
    if isinstance(raw, bool) or not isinstance(raw, (int, float)) or not math.isfinite(raw) or raw < 0:
        raise PreflightConfigError(
            "MALFORMED_SPEC", f"{field} must be a non-negative number (got {raw!r})"
        )
    return float(raw)


def _int_field(spec: dict[str, Any], field: str) -> int:
    value = _number_field(spec, field)
    if value != int(value):
        raise PreflightConfigError(
            "MALFORMED_SPEC", f"{field} must be a whole number (got {value!r})"
        )
    return int(value)


def extract_capacity_spec(spec: dict[str, Any]) -> dict[str, Any]:
    """Normalize a capacity manifest, deriving the headroom/stabilization booleans the pack checks."""
    if not isinstance(spec, dict):
        raise PreflightConfigError("MALFORMED_SPEC", "capacity spec must be a JSON object dictionary")
    if len(spec) == 0:
        raise PreflightConfigError("EMPTY_SPEC", "capacity spec must be a non-empty dictionary")

    min_replicas = _int_field(spec, "min_replicas")
    max_replicas = _int_field(spec, "max_replicas")
    target = _number_field(spec, "target_cpu_utilization_percent")
    if target > 100:
        raise PreflightConfigError(
            "MALFORMED_SPEC",
            f"target_cpu_utilization_percent must be between 0 and 100 (got {target!r})",
        )
    cooldown = _int_field(spec, "downscale_stabilization_seconds")

    return {
        **spec,
        "hpa_enabled": spec.get("hpa_enabled") is True,
        "min_replicas": min_replicas,
        "max_replicas": max_replicas,
        "target_cpu_utilization_percent": int(target) if target.is_integer() else target,
        "downscale_stabilization_seconds": cooldown,
        "readiness_probe_configured": spec.get("readiness_probe_configured") is True,
        "max_headroom_configured": min_replicas >= 1 and max_replicas >= 2 * min_replicas,
        "downscale_stabilization_configured": cooldown >= 60,
    }


def audit_capacity(
    spec: dict[str, Any],
    *,
    target_name: str = "capacity-service",
    packs: list[str] | None = None,
    min_score: int = 80,
    packs_dir: Path | None = None,
) -> PreflightReport:
    """Evaluate a capacity manifest against the capacity (autoscaling) rule pack."""
    chosen_packs = packs if packs is not None else ["capacity"]
    return audit_workspace(
        extract_capacity_spec(spec),
        chosen_packs,
        target_name=target_name,
        min_score=min_score,
        packs_dir=packs_dir,
    )
