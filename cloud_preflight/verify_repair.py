"""Declarative rubric verifier, bounded mechanical repair loop, and JSONL ledger."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

from .preflight import PreflightConfigError

DEFAULT_RUBRIC_PATH = Path(__file__).resolve().parent.parent / "rubric.json"


def load_rubric(rubric_path: Path | None = None) -> dict[str, Any]:
    """Load and validate rubric.json checks, weights, threshold, and max_rounds."""
    path = rubric_path or DEFAULT_RUBRIC_PATH
    if not path.is_file():
        raise PreflightConfigError("RUBRIC_NOT_FOUND", f"Rubric file not found: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise PreflightConfigError("MALFORMED_RUBRIC", f"Invalid JSON in rubric {path}: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("checks"), list) or not data["checks"]:
        raise PreflightConfigError("MALFORMED_RUBRIC", "Rubric must contain a non-empty 'checks' list")
    total_weight = sum(int(c.get("weight", 0)) for c in data["checks"] if isinstance(c, dict))
    if total_weight != 100:
        raise PreflightConfigError("MALFORMED_RUBRIC", f"Rubric check weights must sum to 100 (got {total_weight})")
    return data


def _validate_report_input(report_payload: Any) -> list[dict[str, Any]]:
    if not isinstance(report_payload, dict):
        raise PreflightConfigError("MALFORMED_SPEC", "Report payload must be a JSON object dictionary")
    if len(report_payload) == 0:
        raise PreflightConfigError("EMPTY_SPEC", "Report payload must be non-empty")
    findings = report_payload.get("findings")
    if not isinstance(findings, list):
        raise PreflightConfigError("MALFORMED_SPEC", "Report payload must contain a 'findings' list")
    for item in findings:
        if not isinstance(item, dict):
            raise PreflightConfigError("MALFORMED_SPEC", "Each finding entry must be an object dictionary")
    return findings


def _evaluate_check(name: str, report: dict[str, Any], findings: list[dict[str, Any]]) -> bool:
    if name == "target_name_present":
        t = report.get("target_name")
        return isinstance(t, str) and bool(t.strip()) and t == t.strip()
    if name == "score_in_range":
        score = report.get("score")
        max_score = report.get("max_score")
        return (
            isinstance(score, int)
            and not isinstance(score, bool)
            and 0 <= score <= 100
            and max_score == 100
        )
    if name == "counts_consistent":
        total = len(findings)
        passed = sum(1 for f in findings if f.get("passed") is True)
        failed = total - passed
        crit = sum(1 for f in findings if f.get("passed") is not True and str(f.get("severity", "")).lower() == "critical")
        return (
            report.get("evaluated_rules_count") == total
            and report.get("passed_count") == passed
            and report.get("failed_count") == failed
            and report.get("critical_failures") == crit
        )
    if name == "finding_metadata_valid":
        for f in findings:
            sev = f.get("severity")
            src = f.get("source_url")
            if not isinstance(sev, str) or sev != sev.strip().lower() or not sev:
                return False
            if not isinstance(src, str) or src != src.strip() or not src.startswith("https://"):
                return False
        return True
    if name == "policy_critical_zero":
        return not any(
            f.get("passed") is not True and str(f.get("severity", "")).strip().lower() == "critical"
            for f in findings
        )
    return False


def _human_issues(report: dict[str, Any], findings: list[dict[str, Any]]) -> list[dict[str, str]]:
    issues: list[dict[str, str]] = []
    for f in findings:
        src = str(f.get("source_url", "")).strip()
        if not src.startswith("https://"):
            issues.append(
                {
                    "rule_id": str(f.get("rule_id", "unknown")),
                    "reason": "missing_or_invalid_source_url",
                    "action": "Human must supply a valid https:// reference URL.",
                }
            )
        if f.get("passed") is not True and str(f.get("severity", "")).strip().lower() == "critical":
            issues.append(
                {
                    "rule_id": str(f.get("rule_id", "unknown")),
                    "reason": "critical_policy_failure",
                    "action": str(f.get("remediation") or f.get("message") or "Manual remediation required."),
                }
            )
    return issues


def verify_report(
    report_payload: dict[str, Any],
    *,
    rubric: dict[str, Any] | None = None,
    rubric_path: Path | None = None,
) -> dict[str, Any]:
    """Score a preflight report (0-100) against the declarative rubric."""
    findings = _validate_report_input(report_payload)
    rub = rubric or load_rubric(rubric_path)
    threshold = int(rub.get("passing_score", 80))

    results: list[dict[str, Any]] = []
    score = 0
    mechanical_failures: list[str] = []
    for check in rub["checks"]:
        ok = _evaluate_check(check["name"], report_payload, findings)
        if ok:
            score += int(check["weight"])
        elif check.get("mechanical", False):
            mechanical_failures.append(check["name"])
        results.append(
            {
                "id": check["id"],
                "name": check["name"],
                "weight": int(check["weight"]),
                "mechanical": bool(check.get("mechanical", False)),
                "passed": ok,
            }
        )

    human_issues = _human_issues(report_payload, findings)
    passed = score >= threshold and len(human_issues) == 0 and len(mechanical_failures) == 0
    return {
        "score": score,
        "threshold": threshold,
        "passed": passed,
        "checks": results,
        "mechanical_failures": mechanical_failures,
        "human_review_required": human_issues,
    }


def _apply_mechanical_repairs(report: dict[str, Any]) -> list[str]:
    """Repair only deterministic format, missing-field, and out-of-range issues."""
    repairs: list[str] = []
    tname = report.get("target_name")
    if not isinstance(tname, str) or not tname.strip():
        report["target_name"] = "default-workspace"
        repairs.append("set default target_name='default-workspace'")
    elif tname != tname.strip():
        report["target_name"] = tname.strip()
        repairs.append("trimmed target_name whitespace")

    if report.get("max_score") != 100:
        report["max_score"] = 100
        repairs.append("normalized max_score=100")

    findings = report["findings"]
    for idx, f in enumerate(findings):
        sev = f.get("severity")
        if isinstance(sev, str) and sev != sev.strip().lower():
            f["severity"] = sev.strip().lower()
            repairs.append(f"normalized findings[{idx}].severity")
        src = f.get("source_url")
        if isinstance(src, str) and src != src.strip():
            f["source_url"] = src.strip()
            repairs.append(f"trimmed findings[{idx}].source_url")

    total = len(findings)
    passed = sum(1 for f in findings if f.get("passed") is True)
    failed = total - passed
    crit = sum(1 for f in findings if f.get("passed") is not True and str(f.get("severity", "")).lower() == "critical")
    if (
        report.get("evaluated_rules_count") != total
        or report.get("passed_count") != passed
        or report.get("failed_count") != failed
        or report.get("critical_failures") != crit
    ):
        report["evaluated_rules_count"] = total
        report["passed_count"] = passed
        report["failed_count"] = failed
        report["critical_failures"] = crit
        repairs.append("recomputed finding counts from findings[]")

    score = report.get("score")
    computed = round((passed / total) * 100) if total > 0 else 0
    if isinstance(score, bool) or not isinstance(score, int) or score < 0 or score > 100:
        report["score"] = computed
        repairs.append(f"clamped/recomputed out-of-range score -> {computed}")
    elif failed == 0 and score != 100:
        report["score"] = 100
        repairs.append("aligned score=100 for zero-failure findings")

    return repairs


def repair_and_verify(
    report_payload: dict[str, Any],
    *,
    rubric_path: Path | None = None,
    ledger_path: Path | None = None,
    max_rounds: int | None = None,
) -> dict[str, Any]:
    """Run verify -> mechanical repair -> re-verify up to 3 rounds, logging JSONL rounds."""
    _validate_report_input(report_payload)
    rub = load_rubric(rubric_path)
    limit = min(int(max_rounds) if max_rounds is not None else int(rub.get("max_rounds", 3)), 3)
    if limit < 1:
        raise PreflightConfigError("INVALID_INPUT", "max_rounds must be >= 1")

    working = copy.deepcopy(report_payload)
    initial = verify_report(working, rubric=rub)
    before_score = initial["score"]
    all_repairs: list[str] = []
    ledger_entries: list[dict[str, Any]] = []
    current = initial

    for rnd in range(1, limit + 1):
        round_repairs = _apply_mechanical_repairs(working) if not current["passed"] else []
        all_repairs.extend(round_repairs)
        current = verify_report(working, rubric=rub)
        entry = {
            "round": rnd,
            "score": current["score"],
            "threshold": current["threshold"],
            "passed": current["passed"],
            "repairs_applied": round_repairs,
            "human_review_required": current["human_review_required"],
        }
        ledger_entries.append(entry)
        if current["passed"] or not round_repairs:
            break

    if ledger_path is not None:
        ledger_path.parent.mkdir(parents=True, exist_ok=True)
        with ledger_path.open("a", encoding="utf-8") as fh:
            for entry in ledger_entries:
                fh.write(json.dumps(entry) + "\n")

    return {
        "before_score": before_score,
        "after_score": current["score"],
        "threshold": current["threshold"],
        "passed": current["passed"],
        "rounds_executed": len(ledger_entries),
        "repairs_applied": all_repairs,
        "human_review_required": current["human_review_required"],
        "report": working,
    }
