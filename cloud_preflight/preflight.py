"""Core rule-pack loader, manifest parser, and deterministic workspace preflight evaluator."""

from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

DEFAULT_PACKS_DIR = Path(__file__).resolve().parent.parent / "packs"
SUPPORTED_KINDS = {"require_true", "require_positive_number", "forbid_substring"}


class PreflightConfigError(Exception):
    """Raised on missing packs, unreadable files, or malformed specifications."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class RuleDefinition:
    id: str
    severity: str
    weight: int
    kind: str
    field: str
    message: str
    remediation: str
    source_url: str
    forbidden: str | None = None


@dataclass(frozen=True)
class RulePack:
    pack: str
    version: str
    rules: list[RuleDefinition]


@dataclass(frozen=True)
class PreflightFinding:
    rule_id: str
    pack: str
    severity: str
    passed: bool
    field: str
    message: str
    remediation: str
    source_url: str


@dataclass(frozen=True)
class PreflightReport:
    target_name: str
    packs_evaluated: list[str]
    score: int
    max_score: int
    passed: bool
    evaluated_rules_count: int
    passed_count: int
    failed_count: int
    critical_failures: int
    findings: list[PreflightFinding]
    elapsed_ms: float

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["findings"] = [asdict(f) for f in self.findings]
        return data


def load_rule_pack(pack_name: str, packs_dir: Path | None = None) -> RulePack:
    """Load and validate one provider rule pack from packs/<pack_name>/rules.json."""
    name = (pack_name or "").strip().lower()
    if not name or "/" in name or "\\" in name or ".." in name:
        raise PreflightConfigError("INVALID_PACK_NAME", f"Invalid pack name: {pack_name!r}")
    root = packs_dir or DEFAULT_PACKS_DIR
    rules_path = root / name / "rules.json"
    if not rules_path.is_file():
        raise PreflightConfigError("PACK_NOT_FOUND", f"Rule pack '{name}' not found at {rules_path}")
    try:
        raw = json.loads(rules_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise PreflightConfigError("MALFORMED_PACK", f"Malformed JSON in {rules_path}: {exc}") from exc
    if not isinstance(raw, dict) or not isinstance(raw.get("rules"), list) or len(raw["rules"]) == 0:
        raise PreflightConfigError("MALFORMED_PACK", f"Pack '{name}' must contain a non-empty 'rules' list")

    parsed: list[RuleDefinition] = []
    for item in raw["rules"]:
        if not isinstance(item, dict):
            raise PreflightConfigError("MALFORMED_PACK", f"Pack '{name}' has non-object rule entry")
        kind = str(item.get("kind", "")).strip()
        if kind not in SUPPORTED_KINDS:
            raise PreflightConfigError("MALFORMED_PACK", f"Unsupported rule kind '{kind}' in pack '{name}'")
        rid = str(item.get("id", "")).strip()
        field = str(item.get("field", "")).strip()
        src = str(item.get("source_url", "")).strip()
        weight = item.get("weight", 0)
        if not rid or not field or not src.startswith("https://") or not isinstance(weight, int) or weight <= 0:
            raise PreflightConfigError("MALFORMED_PACK", f"Invalid rule metadata for {rid or '<missing>'} in '{name}'")
        if kind == "forbid_substring" and not str(item.get("forbidden", "")).strip():
            raise PreflightConfigError("MALFORMED_PACK", f"Rule '{rid}' requires non-empty 'forbidden' value")
        parsed.append(
            RuleDefinition(
                id=rid,
                severity=str(item.get("severity", "medium")).strip().lower(),
                weight=weight,
                kind=kind,
                field=field,
                message=str(item.get("message", "")).strip(),
                remediation=str(item.get("remediation", "")).strip(),
                source_url=src,
                forbidden=item.get("forbidden"),
            )
        )
    return RulePack(pack=str(raw.get("pack", name)), version=str(raw.get("version", "1.0.0")), rules=parsed)


def load_workspace_spec(path: Path) -> dict[str, Any]:
    """Load a workspace specification JSON file and validate non-empty dictionary structure."""
    if not path.is_file():
        raise PreflightConfigError("SPEC_NOT_FOUND", f"Workspace manifest not found: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise PreflightConfigError("MALFORMED_SPEC", f"Invalid JSON in {path}: {exc}") from exc
    if not isinstance(data, dict) or len(data) == 0:
        raise PreflightConfigError("EMPTY_SPEC", f"Workspace manifest {path} must be a non-empty JSON object")
    return data


def _eval_rule(rule: RuleDefinition, spec: dict[str, Any]) -> bool:
    val = spec.get(rule.field)
    if rule.kind == "require_true":
        return val is True
    if rule.kind == "require_positive_number":
        return isinstance(val, (int, float)) and not isinstance(val, bool) and val > 0
    if rule.kind == "forbid_substring":
        if val is None:
            return False
        needle = str(rule.forbidden or "")
        if isinstance(val, list):
            if len(val) == 0:
                return False
            return all(needle not in str(entry) for entry in val)
        text = str(val).strip()
        return bool(text) and needle not in text
    raise PreflightConfigError("MALFORMED_PACK", f"Unsupported rule kind: {rule.kind}")


def audit_workspace(
    spec: dict[str, Any],
    pack_names: list[str],
    *,
    target_name: str = "workspace",
    min_score: int = 80,
    packs_dir: Path | None = None,
) -> PreflightReport:
    """Evaluate a workspace configuration dictionary against one or more cloud rule packs."""
    if not isinstance(spec, dict) or len(spec) == 0:
        raise PreflightConfigError("EMPTY_SPEC", "Workspace specification must be a non-empty dictionary")
    if not pack_names or not isinstance(pack_names, list):
        raise PreflightConfigError("INVALID_INPUT", "At least one rule pack name must be specified")
    if not isinstance(min_score, int) or min_score < 0 or min_score > 100:
        raise PreflightConfigError("INVALID_INPUT", "min_score must be an integer between 0 and 100")

    t0 = time.perf_counter()
    loaded_packs = [load_rule_pack(p, packs_dir=packs_dir) for p in dict.fromkeys(pack_names)]
    findings: list[PreflightFinding] = []
    earned_weight = 0
    total_weight = 0
    critical_failures = 0

    for rp in loaded_packs:
        for rule in rp.rules:
            ok = _eval_rule(rule, spec)
            total_weight += rule.weight
            if ok:
                earned_weight += rule.weight
            elif rule.severity == "critical":
                critical_failures += 1
            findings.append(
                PreflightFinding(
                    rule_id=rule.id,
                    pack=rp.pack,
                    severity=rule.severity,
                    passed=ok,
                    field=rule.field,
                    message=rule.message,
                    remediation=rule.remediation,
                    source_url=rule.source_url,
                )
            )

    score = round((earned_weight / total_weight) * 100) if total_weight > 0 else 0
    passed_count = sum(1 for f in findings if f.passed)
    failed_count = len(findings) - passed_count
    passed = score >= min_score and critical_failures == 0
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    return PreflightReport(
        target_name=target_name,
        packs_evaluated=[rp.pack for rp in loaded_packs],
        score=score,
        max_score=100,
        passed=passed,
        evaluated_rules_count=len(findings),
        passed_count=passed_count,
        failed_count=failed_count,
        critical_failures=critical_failures,
        findings=findings,
        elapsed_ms=elapsed_ms,
    )
