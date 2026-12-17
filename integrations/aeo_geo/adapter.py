"""Adapter joining cloud-workspace-preflight infra audits with aeo_geo rule packs."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from cloud_preflight.preflight import PreflightConfigError, audit_workspace

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"
DEFAULT_AEO_FIXTURE_DIR = FIXTURES_DIR / "aeo_geo_checkout"
DEFAULT_EVAL_CASES = FIXTURES_DIR / "eval_cases.json"


class AeoGeoAdapterError(RuntimeError):
    """Raised when aeo_geo artifacts or governed workspace inputs are missing or malformed."""


def resolve_aeo_geo_dir(aeo_dir: Path | str | None = None, *, country: str = "sg") -> Path:
    """Resolve an aeo_geo directory (explicit path, AEO_GEO_DIR env, sibling checkout, or fixture)."""
    code = (country or "").strip().lower()
    if not code:
        raise AeoGeoAdapterError("country must be non-empty")

    if aeo_dir is not None:
        cand = Path(aeo_dir)
        if (cand / "packs" / code / "rules.json").is_file():
            return cand.resolve()
        raise AeoGeoAdapterError(f"Could not find aeo_geo packs/{code}/rules.json under {cand}")

    candidates: list[Path] = []
    if env_dir := os.environ.get("AEO_GEO_DIR"):
        candidates.append(Path(env_dir))
    candidates.extend([REPO_ROOT.parent / "aeo_geo", REPO_ROOT.parent.parent / "aeo_geo", DEFAULT_AEO_FIXTURE_DIR])
    for cand in candidates:
        if (cand / "packs" / code / "rules.json").is_file():
            return cand.resolve()
    raise AeoGeoAdapterError(f"Could not find aeo_geo packs/{code}/rules.json in any search root")


def load_aeo_pack_and_watch(country: str = "sg", aeo_dir: Path | str | None = None) -> tuple[dict[str, Any], dict[str, Any]]:
    """Read aeo_geo's public packs/<country>/rules.json and optional watch/latest.json."""
    code = (country or "").strip().lower()
    root = resolve_aeo_geo_dir(aeo_dir, country=code)
    pack_path = root / "packs" / code / "rules.json"
    try:
        pack = json.loads(pack_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise AeoGeoAdapterError(f"malformed aeo_geo pack at {pack_path}: {exc}") from exc
    if not isinstance(pack, dict) or not isinstance(pack.get("rules"), list) or not pack["rules"]:
        raise AeoGeoAdapterError(f"malformed aeo_geo pack schema at {pack_path}")

    watch_path = root / "watch" / "latest.json"
    watch: dict[str, Any] = {}
    if watch_path.is_file():
        try:
            watch = json.loads(watch_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise AeoGeoAdapterError(f"malformed aeo_geo watch index at {watch_path}: {exc}") from exc
    return pack, watch


def _eval_aeo_rules(pack: dict[str, Any], watch: dict[str, Any], compliance: dict[str, Any]) -> tuple[list[dict[str, str]], list[str]]:
    rules_as_of = str(pack.get("rules_as_of", ""))
    failures: list[dict[str, str]] = []
    for rule in pack["rules"]:
        rid = str(rule.get("id", ""))
        vals = rule.get("values") or {}
        src = str(rule.get("source_url", ""))
        if rid == "SG-PDPA-ACCOUNTABILITY-DPO":
            checks = [
                (vals.get("require_designated_dpo"), compliance.get("has_dpo") is True, "missing designated DPO"),
                (vals.get("require_privacy_policy_link"), compliance.get("has_privacy_policy") is True, "missing public privacy policy link"),
                (vals.get("require_notice_at_collection"), compliance.get("has_collection_notice") is True, "missing notice at collection"),
            ]
            for req, ok, msg in checks:
                if req and not ok:
                    failures.append({"rule_id": rid, "why": msg, "source_url": src})
        elif rid == "SG-IRAS-GST-PRICE-DISPLAY":
            if vals.get("applies_when_selling_online") and compliance.get("sells_online") is True:
                if vals.get("require_gst_inclusive_display") and compliance.get("gst_inclusive_prices") is not True:
                    failures.append({"rule_id": rid, "why": "online storefront pricing omits GST-inclusive display", "source_url": src})
        elif rid == "SG-PDPA-26D-BREACH-72H":
            max_h = int(vals.get("max_notification_hours", 72))
            thresh = int(vals.get("significant_scale_threshold_individuals", 500))
            affected = int(compliance.get("affected_individuals", 0))
            notifiable = affected >= thresh or compliance.get("significant_harm") is True
            sla_h = int(compliance.get("breach_sla_hours", max_h + 1))
            if notifiable and (sla_h < 0 or sla_h > max_h):
                failures.append({"rule_id": rid, "why": f"breach notify SLA {sla_h}h exceeds {max_h}h limit", "source_url": src})

    stale_warnings: list[str] = []
    sources = watch.get("sources") if isinstance(watch, dict) else {}
    if isinstance(sources, dict) and rules_as_of:
        for url, meta in sources.items():
            if isinstance(meta, dict) and meta.get("country") == pack.get("country"):
                changed_on = str(meta.get("last_changed_on", ""))
                if changed_on > rules_as_of:
                    stale_warnings.append(f"{url} changed on {changed_on} (> rules_as_of {rules_as_of})")
    return failures, stale_warnings


def evaluate_governed_workspace(
    manifest: dict[str, Any],
    compliance: dict[str, Any],
    *,
    country: str = "sg",
    packs: list[str] | None = None,
    aeo_dir: Path | str | None = None,
) -> dict[str, Any]:
    """Run cloud_preflight infra audit joined with aeo_geo regulatory pack and watch freshness."""
    if not isinstance(manifest, dict) or not manifest:
        raise AeoGeoAdapterError("manifest must be a non-empty dictionary")
    if not isinstance(compliance, dict) or not compliance:
        raise AeoGeoAdapterError("compliance must be a non-empty dictionary")
    try:
        infra_report = audit_workspace(manifest, packs or ["aws", "k8s"])
    except PreflightConfigError as exc:
        raise AeoGeoAdapterError(f"cloud preflight rejected input: {exc}") from exc

    pack, watch = load_aeo_pack_and_watch(country, aeo_dir=aeo_dir)
    failures, stale = _eval_aeo_rules(pack, watch, compliance)
    return {
        "country": pack.get("country", country),
        "infra_passed": infra_report.passed,
        "infra_score": infra_report.score,
        "compliance_passed": len(failures) == 0,
        "passed": bool(infra_report.passed and len(failures) == 0),
        "compliance_failures": failures,
        "stale_warnings": stale,
    }


def evaluate_aeo_geo_suite(cases_path: Path | str = DEFAULT_EVAL_CASES, *, aeo_dir: Path | str | None = None) -> dict[str, Any]:
    """Compare infra-only audit_workspace baseline against combined aeo_geo governed decisions."""
    path = Path(cases_path)
    try:
        cases = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise AeoGeoAdapterError(f"unreadable eval cases {path}: {exc}") from exc
    baseline_matched = 0
    combined_matched = 0
    for tc in cases:
        infra_only = audit_workspace(tc["manifest"], ["aws", "k8s"])
        if infra_only.passed == tc["expected_passed"]:
            baseline_matched += 1
        combined = evaluate_governed_workspace(tc["manifest"], tc["compliance"], aeo_dir=aeo_dir)
        if combined["passed"] == tc["expected_passed"]:
            combined_matched += 1
    return {"total": len(cases), "baseline_matched": baseline_matched, "combined_matched": combined_matched}
