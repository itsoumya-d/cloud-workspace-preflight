"""Risk-based test planner and coverage-gap detector for feature releases."""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple


class RiskTestPlanError(ValueError):
    """Raised when a risk-based test plan manifest is missing, unreadable, or malformed."""


@dataclass(frozen=True)
class FeatureTestPlan:
    name: str
    impact: int
    likelihood: int
    risk_score: int
    tier: str
    phase: str
    required_methods: Tuple[str, ...]
    existing_methods: Tuple[str, ...]
    missing_methods: Tuple[str, ...]
    manual_repeats: int
    automate_recommended: bool


@dataclass(frozen=True)
class RiskTestPlanReport:
    release_id: str
    passed: bool
    readiness_score: int
    total_required_checks: int
    covered_checks: int
    features: Tuple[FeatureTestPlan, ...]
    coverage_gaps: Tuple[str, ...]
    automation_candidates: Tuple[str, ...]


_VALID_PHASES = ("discovery", "development", "staging", "release")
_VALID_METHODS = ("unit", "integration", "scenario", "exploratory", "manual", "automated", "regression")
_TIER_REQUIRED: Dict[str, Tuple[str, ...]] = {
    "critical": ("unit", "integration", "scenario", "exploratory", "automated", "regression"),
    "high": ("unit", "integration", "scenario", "automated", "regression"),
    "medium": ("unit", "integration", "scenario"),
    "low": ("unit",),
}
_PHASE_EXTRA: Dict[str, Tuple[str, ...]] = {
    "discovery": ("exploratory",),
    "development": ("unit",),
    "staging": (),
    "release": ("regression",),
}


def _require_bounded_int(mapping: Mapping[str, Any], key: str, low: int, high: int, ctx: str) -> int:
    val = mapping.get(key)
    if not isinstance(val, int) or isinstance(val, bool) or not (low <= val <= high):
        raise RiskTestPlanError(f"{ctx}.{key} must be an integer in {low}..{high}.")
    return val


def _risk_tier(score: int) -> str:
    if score >= 16:
        return "critical"
    if score >= 10:
        return "high"
    if score >= 5:
        return "medium"
    return "low"


def _required_methods(tier: str, phase: str) -> Tuple[str, ...]:
    if phase == "discovery" and tier == "low":
        return ("exploratory",)
    merged: List[str] = list(_TIER_REQUIRED[tier])
    for m in _PHASE_EXTRA[phase]:
        if m not in merged:
            merged.append(m)
    return tuple(merged)


def plan_risk_tests(spec: Mapping[str, Any]) -> RiskTestPlanReport:
    """Compute risk tiers, required testing methods, coverage gaps, and automation candidates."""
    if not isinstance(spec, Mapping) or not spec:
        raise RiskTestPlanError("Test plan spec must be a non-empty JSON object.")

    release_id = spec.get("release_id")
    if not isinstance(release_id, str) or not release_id.strip():
        raise RiskTestPlanError("release_id must be a non-empty string.")
    release_id = release_id.strip()

    raw_features = spec.get("features")
    if not isinstance(raw_features, list) or not raw_features:
        raise RiskTestPlanError("features must be a non-empty list.")

    plans: List[FeatureTestPlan] = []
    gaps: List[str] = []
    auto_candidates: List[str] = []
    total_req = 0
    total_cov = 0

    for idx, item in enumerate(raw_features):
        ctx = f"features[{idx}]"
        if not isinstance(item, Mapping):
            raise RiskTestPlanError(f"{ctx} must be an object.")
        name = item.get("name")
        if not isinstance(name, str) or not name.strip():
            raise RiskTestPlanError(f"{ctx}.name must be a non-empty string.")
        name = name.strip()

        impact = _require_bounded_int(item, "impact", 1, 5, ctx)
        likelihood = _require_bounded_int(item, "likelihood", 1, 5, ctx)
        phase = item.get("phase")
        if not isinstance(phase, str) or phase not in _VALID_PHASES:
            raise RiskTestPlanError(f"{ctx}.phase must be one of {_VALID_PHASES}.")

        methods_raw = item.get("existing_methods")
        if not isinstance(methods_raw, list) or any(not isinstance(m, str) for m in methods_raw):
            raise RiskTestPlanError(f"{ctx}.existing_methods must be a list of strings.")
        existing_set = set()
        for m in methods_raw:
            norm = m.strip().lower()
            if norm not in _VALID_METHODS:
                raise RiskTestPlanError(f"{ctx}.existing_methods contains unknown method '{m}'.")
            existing_set.add(norm)

        manual_repeats = item.get("manual_repeats", 0)
        if not isinstance(manual_repeats, int) or isinstance(manual_repeats, bool) or manual_repeats < 0:
            raise RiskTestPlanError(f"{ctx}.manual_repeats must be a non-negative integer.")

        score = impact * likelihood
        tier = _risk_tier(score)
        required = _required_methods(tier, phase)
        missing = tuple(m for m in required if m not in existing_set)
        automate = manual_repeats >= 3
        if automate:
            auto_candidates.append(name)
        for m in missing:
            gaps.append(f"{name} ({tier}/{phase}): missing {m} test coverage")

        total_req += len(required)
        total_cov += len(required) - len(missing)
        plans.append(
            FeatureTestPlan(
                name=name,
                impact=impact,
                likelihood=likelihood,
                risk_score=score,
                tier=tier,
                phase=phase,
                required_methods=required,
                existing_methods=tuple(sorted(existing_set)),
                missing_methods=missing,
                manual_repeats=manual_repeats,
                automate_recommended=automate,
            )
        )

    readiness = round((total_cov / total_req) * 100) if total_req else 100
    return RiskTestPlanReport(
        release_id=release_id,
        passed=(len(gaps) == 0),
        readiness_score=readiness,
        total_required_checks=total_req,
        covered_checks=total_cov,
        features=tuple(plans),
        coverage_gaps=tuple(gaps),
        automation_candidates=tuple(auto_candidates),
    )


def plan_risk_tests_file(
    path: str | Path,
    *,
    reader: Optional[Callable[[Path], str]] = None,
) -> RiskTestPlanReport:
    """Load a JSON release feature spec from disk and build its risk-based test plan."""
    target = Path(path)
    read_fn = reader or (lambda p: p.read_text(encoding="utf-8"))
    try:
        raw = read_fn(target)
    except OSError as exc:
        raise RiskTestPlanError(f"Failed to read test plan manifest '{target}': {exc}") from exc
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RiskTestPlanError(f"Malformed JSON in '{target}': {exc}") from exc
    return plan_risk_tests(payload)


def _raises(spec: Mapping[str, Any]) -> bool:
    try:
        plan_risk_tests(spec)
        return False
    except RiskTestPlanError:
        return True


def run_risk_plan_eval_suite() -> Dict[str, Any]:
    """Run a fixed 12-case evaluation comparing naive unit-only checks vs risk-based planning."""
    crit_full = {
        "release_id": "e1",
        "features": [{"name": "f1", "impact": 5, "likelihood": 4, "phase": "release",
                      "existing_methods": ["unit", "integration", "scenario", "exploratory", "automated", "regression"],
                      "manual_repeats": 0}],
    }
    crit_unit = {"release_id": "e2", "features": [{"name": "f2", "impact": 5, "likelihood": 4, "phase": "release", "existing_methods": ["unit"], "manual_repeats": 4}]}
    med_gap = {"release_id": "e3", "features": [{"name": "f3", "impact": 3, "likelihood": 2, "phase": "staging", "existing_methods": ["unit"]}]}
    disc_low = {"release_id": "e4", "features": [{"name": "f4", "impact": 1, "likelihood": 1, "phase": "discovery", "existing_methods": ["exploratory"]}]}
    checks: Sequence[Tuple[str, bool, bool]] = (
        ("crit_full_passes", True, plan_risk_tests(crit_full).passed is True),
        ("crit_full_score_100", True, plan_risk_tests(crit_full).readiness_score == 100),
        ("low_disc_passes", True, plan_risk_tests(disc_low).passed is True),
        ("crit_unit_blocked", False, plan_risk_tests(crit_unit).passed is False),
        ("crit_missing_regression", False, "regression" in plan_risk_tests(crit_unit).features[0].missing_methods),
        ("crit_missing_automated", False, "automated" in plan_risk_tests(crit_unit).features[0].missing_methods),
        ("manual_repeat_flagged", False, plan_risk_tests(crit_unit).automation_candidates == ("f2",)),
        ("med_gap_detected", False, "scenario" in plan_risk_tests(med_gap).features[0].missing_methods),
        ("empty_spec_rejected", False, _raises({})),
        ("empty_features_rejected", False, _raises({"release_id": "x", "features": []})),
        ("bad_phase_rejected", False, _raises({"release_id": "x", "features": [{"name": "a", "impact": 2, "likelihood": 2, "phase": "prod", "existing_methods": []}]})),
        ("oob_impact_rejected", False, _raises({"release_id": "x", "features": [{"name": "a", "impact": 6, "likelihood": 1, "phase": "staging", "existing_methods": []}]})),
    )
    passed = sum(1 for _, _, ok in checks if ok)
    return {
        "total": len(checks),
        "baseline_passed": sum(1 for _, b, _ in checks if b),
        "passed": passed,
        "failed": len(checks) - passed,
        "cases": [{"id": cid, "baseline": b, "passed": ok} for cid, b, ok in checks],
    }


if __name__ == "__main__":
    print(json.dumps(run_risk_plan_eval_suite(), indent=2))
