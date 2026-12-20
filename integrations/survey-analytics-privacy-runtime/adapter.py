"""Adapter calling survey-analytics-privacy-runtime public pack and watch JSON files."""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from cloud_preflight.preflight import PreflightConfigError, audit_workspace

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"
DEFAULT_FIXTURE_RUNTIME = FIXTURES_DIR / "privacy_runtime_checkout"
DEFAULT_EVAL_CASES = FIXTURES_DIR / "eval_cases.json"


class PrivacyRuntimeAdapterError(RuntimeError):
    """Raised when runtime artifacts or workspace privacy cases are missing or malformed."""


def resolve_runtime_dir(runtime_dir: Path | str | None = None, *, country: str = "in") -> Path:
    """Locate survey-analytics-privacy-runtime checkout or bundled fixture directory."""
    code = (country or "").strip().lower()
    if not code:
        raise PrivacyRuntimeAdapterError("country must be non-empty")

    if runtime_dir is not None:
        cand = Path(runtime_dir)
        if (cand / "data" / "packs" / code / "rules.json").is_file():
            return cand.resolve()
        raise PrivacyRuntimeAdapterError(
            f"Could not find data/packs/{code}/rules.json under {cand}"
        )

    candidates: list[Path] = []
    if env_dir := os.environ.get("SURVEY_PRIVACY_RUNTIME_DIR"):
        candidates.append(Path(env_dir))
    candidates.extend(
        [
            REPO_ROOT.parent / "survey-analytics-privacy-runtime",
            REPO_ROOT.parent.parent / "survey-analytics-privacy-runtime",
            DEFAULT_FIXTURE_RUNTIME,
        ]
    )
    for cand in candidates:
        if (cand / "data" / "packs" / code / "rules.json").is_file():
            return cand.resolve()
    raise PrivacyRuntimeAdapterError(
        f"Could not find data/packs/{code}/rules.json in any search root"
    )


def load_privacy_pack_and_watch(
    country: str = "in",
    runtime_dir: Path | str | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Read survey-analytics-privacy-runtime's public rules.json and optional watch/latest.json."""
    code = (country or "").strip().lower()
    root = resolve_runtime_dir(runtime_dir, country=code)
    pack_path = root / "data" / "packs" / code / "rules.json"
    try:
        pack = json.loads(pack_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PrivacyRuntimeAdapterError(f"malformed privacy pack at {pack_path}: {exc}") from exc
    if not isinstance(pack, dict) or not isinstance(pack.get("rules"), list) or not pack["rules"]:
        raise PrivacyRuntimeAdapterError(f"malformed privacy pack schema at {pack_path}")

    watch_path = root / "watch" / "latest.json"
    watch: dict[str, Any] = {}
    if watch_path.is_file():
        try:
            watch = json.loads(watch_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise PrivacyRuntimeAdapterError(f"malformed watch index at {watch_path}: {exc}") from exc
    return pack, watch


def _check_privacy_rules(
    pack: dict[str, Any],
    watch: dict[str, Any],
    pipeline: dict[str, Any],
) -> tuple[list[dict[str, str]], list[str]]:
    violations: list[dict[str, str]] = []
    warnings: list[str] = []
    sources = watch.get("sources", {}) if isinstance(watch, dict) else {}

    for rule in pack["rules"]:
        rid = str(rule.get("id", ""))
        metric = str(rule.get("metric", ""))
        threshold = rule.get("threshold")
        src = str(rule.get("source_url", ""))
        checked_on = str(rule.get("checked_on", ""))

        if isinstance(sources, dict) and src in sources:
            entry = sources[src]
            last_changed = str(entry.get("last_changed", ""))
            if last_changed and checked_on and last_changed > checked_on:
                warnings.append(f"stale:{rid} (checked={checked_on}, changed={last_changed})")

        if not isinstance(threshold, (int, float)):
            continue
        if metric == "k_anonymity":
            cohort_k = pipeline.get("cohort_k")
            if isinstance(cohort_k, bool) or not isinstance(cohort_k, (int, float)) or cohort_k < threshold:
                violations.append(
                    {
                        "rule_id": rid,
                        "why": f"cohort_k={cohort_k} below threshold {int(threshold)}",
                        "source_url": src,
                    }
                )
        elif metric == "log_retention_days":
            days = pipeline.get("log_retention_days")
            if isinstance(days, bool) or not isinstance(days, (int, float)) or days < threshold:
                violations.append(
                    {
                        "rule_id": rid,
                        "why": f"log_retention_days={days} below threshold {int(threshold)}",
                        "source_url": src,
                    }
                )
        elif metric == "minor_age_years":
            if pipeline.get("has_minors") is True and pipeline.get("parental_consent_enabled") is not True:
                violations.append(
                    {
                        "rule_id": rid,
                        "why": f"minors (<{int(threshold)}y) processed without verifiable parental consent",
                        "source_url": src,
                    }
                )
    return violations, warnings


def audit_workspace_with_privacy(
    case: dict[str, Any],
    runtime_dir: Path | str | None = None,
) -> dict[str, Any]:
    """Audit a single workspace manifest against infra preflight and privacy pack rules."""
    if not isinstance(case, dict):
        raise PrivacyRuntimeAdapterError("case must be a JSON object")
    cid = str(case.get("case_id", "")).strip()
    country = str(case.get("country", "in")).strip().lower()
    manifest = case.get("manifest")
    pipeline = case.get("pipeline")
    if not cid or not isinstance(manifest, dict) or not isinstance(pipeline, dict):
        raise PrivacyRuntimeAdapterError("case requires non-empty case_id, manifest, and pipeline")

    try:
        infra_report = audit_workspace(manifest, ["aws", "k8s"])
    except PreflightConfigError as exc:
        raise PrivacyRuntimeAdapterError(f"invalid workspace manifest for {cid}: {exc}") from exc

    pack, watch = load_privacy_pack_and_watch(country=country, runtime_dir=runtime_dir)
    privacy_violations, warnings = _check_privacy_rules(pack, watch, pipeline)

    infra_passed = bool(infra_report.passed)
    passed = infra_passed and len(privacy_violations) == 0
    return {
        "case_id": cid,
        "country": country,
        "decision": "pass" if passed else "block",
        "infra_passed": infra_passed,
        "infra_failures": [str(getattr(f, "rule_id", f)) for f in getattr(infra_report, "failures", [])],
        "privacy_violations": privacy_violations,
        "warnings": warnings,
        "source_urls": [str(r.get("source_url", "")) for r in pack["rules"] if r.get("source_url")],
    }


def evaluate_privacy_batch(
    cases: list[dict[str, Any]],
    runtime_dir: Path | str | None = None,
) -> dict[str, Any]:
    """Evaluate a batch of cases deterministically, reporting row conservation and accuracy."""
    if not isinstance(cases, list) or len(cases) == 0:
        raise PrivacyRuntimeAdapterError("cases must be a non-empty list")

    t0 = time.perf_counter()
    results: list[dict[str, Any]] = []
    rows_out = 0
    rows_rejected = 0
    infra_matched = 0
    combined_matched = 0

    for case in cases:
        outcome = audit_workspace_with_privacy(case, runtime_dir=runtime_dir)
        expected = case.get("expected_decision")
        if outcome["decision"] == "pass":
            rows_out += 1
        else:
            rows_rejected += 1
        if expected == ("pass" if outcome["infra_passed"] else "block"):
            infra_matched += 1
        if expected == outcome["decision"]:
            combined_matched += 1
        results.append(outcome)

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    return {
        "rows_in": len(cases),
        "rows_out": rows_out,
        "rows_rejected": rows_rejected,
        "elapsed_ms": elapsed_ms,
        "infra_only_matched": infra_matched,
        "combined_matched": combined_matched,
        "results": results,
    }
