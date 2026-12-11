"""Snowflake & dbt warehouse migration, contract testing, and Azure DevOps CI/CD preflight."""
from __future__ import annotations
from pathlib import Path
from typing import Any
from .preflight import PreflightConfigError, PreflightReport, audit_workspace

VALID_LAYERS = {"staging", "intermediate", "mart"}
VALID_CI_PROVIDERS = {"azure_devops", "github_actions"}


def _is_non_neg(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and value >= 0


def _is_non_neg_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _check_models(models: list[Any]) -> tuple[bool, bool]:
    seen_layers: set[str] = set()
    contracts_ok: list[bool] = []
    tests_ok: list[bool] = []
    for model in models:
        if not isinstance(model, dict) or not str(model.get("name", "")).strip():
            raise PreflightConfigError("MALFORMED_SPEC", "Each model must be a dict with non-empty 'name'")
        layer = str(model.get("layer", "")).strip().lower()
        if layer not in VALID_LAYERS:
            raise PreflightConfigError("MALFORMED_SPEC", f"Invalid dbt model layer '{layer}'; expected staging/intermediate/mart")
        seen_layers.add(layer)
        target_ok = all(bool(str(model.get(k, "")).strip()) for k in ("database", "schema", "warehouse"))
        deps = model.get("dependsOn")
        deps_ok = True if layer == "staging" else (isinstance(deps, list) and len(deps) > 0 and all(isinstance(d, str) and bool(d.strip()) for d in deps))
        est_rows = model.get("estimatedRows", 0)
        if not _is_non_neg_int(est_rows):
            raise PreflightConfigError("MALFORMED_SPEC", "'estimatedRows' must be a non-negative integer when provided")
        cluster_by = model.get("clusterBy")
        cluster_ok = True if est_rows < 10_000_000 else (isinstance(cluster_by, list) and len(cluster_by) > 0 and all(isinstance(c, str) and bool(c.strip()) for c in cluster_by))
        contracts_ok.append(target_ok and deps_ok and cluster_ok)
        pk, tests = str(model.get("primaryKey", "")).strip(), model.get("tests")
        if not isinstance(tests, list):
            raise PreflightConfigError("MALFORMED_SPEC", "Model 'tests' must be a list")
        test_set = {str(t).strip().lower() for t in tests}
        mart_contract = True if layer != "mart" else model.get("contractEnforced") is True
        tests_ok.append(bool(pk) and {"unique", "not_null"} <= test_set and mart_contract)
    return {"staging", "mart"} <= seen_layers and all(contracts_ok), bool(tests_ok) and all(tests_ok)


def extract_snowflake_dbt_spec(bundle: dict[str, Any]) -> dict[str, Any]:
    """Normalize a Snowflake + dbt migration manifest into preflight boolean flags."""
    if not isinstance(bundle, dict):
        raise PreflightConfigError("MALFORMED_SPEC", "Snowflake/dbt bundle must be a JSON object")
    if len(bundle) == 0:
        raise PreflightConfigError("EMPTY_SPEC", "Snowflake/dbt bundle must be non-empty")
    models = bundle.get("models")
    if not isinstance(models, list):
        raise PreflightConfigError("MALFORMED_SPEC", "'models' must be a list")
    if len(models) == 0:
        raise PreflightConfigError("EMPTY_SPEC", "'models' list must be non-empty")
    models_ok, tests_ok = _check_models(models)

    mig = bundle.get("migration") if isinstance(bundle.get("migration"), dict) else {}
    legacy_objs, rem_tsql = mig.get("sqlServerLegacyObjects"), mig.get("remainingTsqlPatterns", [])
    rows_in, rows_out, rows_rej = mig.get("rowsIn"), mig.get("rowsOut"), mig.get("rowsRejected")
    src_sum, tgt_sum, tol = mig.get("sourceSum"), mig.get("targetSum"), mig.get("tolerance", 0.01)
    parity_ok = (
        _is_non_neg_int(rows_in) and rows_in > 0 and _is_non_neg_int(rows_out) and _is_non_neg_int(rows_rej)
        and rows_in == rows_out + rows_rej
        and isinstance(src_sum, (int, float)) and not isinstance(src_sum, bool)
        and isinstance(tgt_sum, (int, float)) and not isinstance(tgt_sum, bool)
        and _is_non_neg(tol) and round(abs(float(src_sum) - float(tgt_sum)), 6) <= float(tol)
    )
    mig_ok = (
        isinstance(legacy_objs, list) and len(legacy_objs) > 0 and all(isinstance(o, str) and bool(o.strip()) for o in legacy_objs)
        and mig.get("dialectTranspiled") is True and isinstance(rem_tsql, list) and len(rem_tsql) == 0 and parity_ok
    )

    ci = bundle.get("cicd") if isinstance(bundle.get("cicd"), dict) else {}
    ci_ok = str(ci.get("provider", "")).strip().lower() in VALID_CI_PROVIDERS and ci.get("sqlLintEnabled") is True and ci.get("dbtTestOnPr") is True and ci.get("branchProtection") is True

    obs = bundle.get("observability") if isinstance(bundle.get("observability"), dict) else {}
    warn_h, err_h = obs.get("sourceFreshnessWarnHours"), obs.get("sourceFreshnessErrorHours")
    obs_ok = (
        isinstance(warn_h, (int, float)) and not isinstance(warn_h, bool) and warn_h > 0
        and isinstance(err_h, (int, float)) and not isinstance(err_h, bool) and warn_h <= err_h <= 24
        and obs.get("runResultsAlerting") is True and obs.get("lineageDocsPublished") is True
    )

    gov = bundle.get("governance") if isinstance(bundle.get("governance"), dict) else {}
    susp = gov.get("autoSuspendSeconds")
    gov_ok = gov.get("roleBasedAccess") is True and _is_non_neg_int(susp) and 60 <= susp <= 600 and gov.get("resourceMonitorEnabled") is True and gov.get("piiColumnMasking") is True

    return {
        "snowflake_model_contracts_valid": models_ok,
        "dbt_tests_and_contracts_enforced": tests_ok,
        "legacy_sql_migration_verified": mig_ok,
        "azure_devops_cicd_gated": ci_ok,
        "reusable_pipeline_observability_ready": obs_ok,
        "warehouse_cost_and_rbac_guarded": gov_ok,
    }


def audit_snowflake_dbt(
    bundle: dict[str, Any],
    *,
    target_name: str = "snowflake-dbt",
    packs: list[str] | None = None,
    min_score: int = 80,
    packs_dir: Path | None = None,
) -> PreflightReport:
    """Evaluate a Snowflake + dbt migration bundle against the snowflake_dbt pack."""
    return audit_workspace(extract_snowflake_dbt_spec(bundle), packs if packs is not None else ["snowflake_dbt"], target_name=target_name, min_score=min_score, packs_dir=packs_dir)
