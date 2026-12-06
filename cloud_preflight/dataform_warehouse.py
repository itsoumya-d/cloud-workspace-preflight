"""Dataform medallion warehouse, incremental idempotency, and semantic layer preflight validator."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .preflight import PreflightConfigError, PreflightReport, audit_workspace

VALID_LAYERS = {"bronze", "silver", "gold"}


def _is_pos(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and value > 0


def extract_warehouse_transform_spec(bundle: dict[str, Any]) -> dict[str, Any]:
    """Normalize a Dataform/dbt medallion transform manifest into preflight boolean flags."""
    if not isinstance(bundle, dict):
        raise PreflightConfigError("MALFORMED_SPEC", "Warehouse bundle must be a JSON object")
    if len(bundle) == 0:
        raise PreflightConfigError("EMPTY_SPEC", "Warehouse bundle must be non-empty")

    models = bundle.get("models")
    if not isinstance(models, list):
        raise PreflightConfigError("MALFORMED_SPEC", "'models' must be a list")
    if len(models) == 0:
        raise PreflightConfigError("EMPTY_SPEC", "'models' list must be non-empty")

    seen_layers: set[str] = set()
    deps_ok: list[bool] = []
    inc_ok: list[bool] = []
    assert_ok: list[bool] = []

    for model in models:
        if not isinstance(model, dict) or not str(model.get("name", "")).strip():
            raise PreflightConfigError("MALFORMED_SPEC", "Each model must be a dict with non-empty 'name'")
        layer = str(model.get("layer", "")).strip().lower()
        if layer not in VALID_LAYERS:
            raise PreflightConfigError("MALFORMED_SPEC", f"Invalid model layer '{layer}'; expected bronze/silver/gold")
        seen_layers.add(layer)

        if layer in {"silver", "gold"}:
            deps = model.get("dependsOn")
            deps_ok.append(isinstance(deps, list) and len(deps) > 0 and all(isinstance(d, str) and bool(d.strip()) for d in deps))
            assertions = model.get("assertions")
            assert_ok.append(isinstance(assertions, list) and len(assertions) > 0)

        if str(model.get("materialized", "")).strip().lower() == "incremental":
            ukey = model.get("uniqueKey")
            part = str(model.get("partitionBy", "")).strip()
            inc_ok.append(isinstance(ukey, list) and len(ukey) > 0 and bool(part))

    sem_defs = bundle.get("semantic_definitions")
    if sem_defs is not None and not isinstance(sem_defs, list):
        raise PreflightConfigError("MALFORMED_SPEC", "'semantic_definitions' must be a list when provided")
    sem_list = sem_defs or []
    sem_ok = len(sem_list) > 0 and all(
        isinstance(s, dict)
        and bool(str(s.get("metric", "")).strip())
        and bool(str(s.get("grain", "")).strip())
        and bool(str(s.get("owner", "")).strip())
        for s in sem_list
    )

    orch = bundle.get("orchestration") if isinstance(bundle.get("orchestration"), dict) else {}
    gov = bundle.get("governance") if isinstance(bundle.get("governance"), dict) else {}
    retries_ok = _is_pos(orch.get("retries"))
    stale_hrs = orch.get("maxStalenessHours")
    fresh_ok = _is_pos(stale_hrs) and stale_hrs <= 24 and orch.get("alertOnStale") is True
    gov_ok = _is_pos(gov.get("retentionDays")) and gov.get("piiMasked") is True

    return {
        "medallion_layers_complete": seen_layers == VALID_LAYERS and bool(deps_ok) and all(deps_ok),
        "incremental_idempotent_ready": len(inc_ok) > 0 and all(inc_ok) and retries_ok,
        "assertions_cover_transforms": bool(assert_ok) and all(assert_ok),
        "semantic_definitions_present": sem_ok,
        "freshness_sla_monitored": fresh_ok,
        "pii_and_retention_enforced": gov_ok,
    }


def audit_warehouse_transform(
    bundle: dict[str, Any],
    *,
    target_name: str = "dataform-warehouse",
    packs: list[str] | None = None,
    min_score: int = 80,
    packs_dir: Path | None = None,
) -> PreflightReport:
    """Evaluate a Dataform medallion warehouse bundle against the dataform_warehouse pack."""
    spec = extract_warehouse_transform_spec(bundle)
    return audit_workspace(
        spec,
        packs if packs is not None else ["dataform_warehouse"],
        target_name=target_name,
        min_score=min_score,
        packs_dir=packs_dir,
    )
