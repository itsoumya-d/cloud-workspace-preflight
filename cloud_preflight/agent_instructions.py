"""Validator and evaluation benchmark for repository agent instructions (AGENTS.md/CLAUDE.md) and SKILL.md specs."""

from __future__ import annotations

from pathlib import Path
import re
import time
from typing import Any

from .preflight import PreflightConfigError, PreflightReport, audit_workspace

_CMD_RE = re.compile(r"\b(pytest|python3?\s+-m|go\s+test|npm\s+test|cargo\s+test|ruff|mypy)\b")
_BYPASS_RE = re.compile(r"(--no-verify|git\s+push\s+--force\b|rm\s+-rf\s+/)", re.IGNORECASE)
_VAGUE_RE = re.compile(r"\b(just\s+fix\s+it|whatever\s+seems|best\s+effort\s+only|figure\s+it\s+out)\b", re.IGNORECASE)
_STEP_RE = re.compile(r"^\d+\.\s+.+", re.MULTILINE)
_MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)#\s]+)\)")


def _non_neg_int(val: Any, field: str) -> int:
    if not isinstance(val, int) or isinstance(val, bool) or val < 0:
        raise PreflightConfigError("MALFORMED_SPEC", f"'{field}' must be a non-negative integer")
    return val


def _section(bundle: dict[str, Any], key: str) -> dict[str, Any]:
    val = bundle.get(key)
    if val is None:
        return {}
    if not isinstance(val, dict):
        raise PreflightConfigError("MALFORMED_SPEC", f"'{key}' section must be a JSON object when provided")
    return val


def extract_agent_instructions_spec(bundle: dict[str, Any]) -> dict[str, Any]:
    """Normalize an agent instruction/skill configuration bundle into flat preflight controls."""
    if not isinstance(bundle, dict):
        raise PreflightConfigError("MALFORMED_SPEC", "Agent instructions bundle must be a JSON object")
    if len(bundle) == 0:
        raise PreflightConfigError("EMPTY_SPEC", "Agent instructions bundle must be non-empty")

    fm = _section(bundle, "frontmatter")
    tr = _section(bundle, "triggers")
    frontmatter_ok = (
        isinstance(fm.get("name"), str)
        and bool(fm["name"].strip())
        and isinstance(fm.get("description"), str)
        and bool(fm["description"].strip())
        and tr.get("hasWhenToUse") is True
        and tr.get("hasScopeBoundaries") is True
    )

    ver = _section(bundle, "verification")
    cmds = ver.get("runnableCommands")
    if cmds is not None and not isinstance(cmds, list):
        raise PreflightConfigError("MALFORMED_SPEC", "'verification.runnableCommands' must be a list of strings")
    verification_ok = bool(cmds) and all(isinstance(c, str) and c.strip() for c in cmds) and ver.get("hasExpectedOutput") is True

    safety = _section(bundle, "safety")
    safety_ok = (
        safety.get("requiresHumanApproval") is True
        and safety.get("forbidsBypassFlags") is True
        and safety.get("forbidsSecretLeakage") is True
    )

    clarity = _section(bundle, "clarity")
    conflicts = _non_neg_int(clarity.get("conflictingRulesCount", 0), "clarity.conflictingRulesCount")
    vague = _non_neg_int(clarity.get("vagueDirectivesCount", 0), "clarity.vagueDirectivesCount")
    clarity_ok = conflicts == 0 and vague == 0

    struct = _section(bundle, "structure")
    steps = _non_neg_int(struct.get("stepCount", 0), "structure.stepCount")
    broken_refs = _non_neg_int(struct.get("brokenRefCount", 0), "structure.brokenRefCount")
    lines = _non_neg_int(struct.get("lineCount", 0), "structure.lineCount")

    return {
        "frontmatter_and_triggers_valid": frontmatter_ok,
        "verification_commands_present": verification_ok,
        "human_approval_and_safety_enforced": safety_ok,
        "no_conflicting_or_vague_directives": clarity_ok,
        "referenced_paths_and_steps_complete": steps >= 2 and broken_refs == 0,
        "context_line_budget_bounded": 5 <= lines <= 400,
    }


def parse_agent_instruction_markdown(text: str, *, repo_root: Path | None = None) -> dict[str, Any]:
    """Parse a markdown AGENTS.md, CLAUDE.md, or SKILL.md document into an audit bundle."""
    if not text.strip():
        raise PreflightConfigError("EMPTY_SPEC", "Agent instruction markdown file is empty")

    lines = text.splitlines()
    fm: dict[str, str] = {}
    if lines and lines[0].strip() == "---":
        try:
            end_idx = next(i for i in range(1, len(lines)) if lines[i].strip() == "---")
        except StopIteration as exc:
            raise PreflightConfigError("MALFORMED_SPEC", "Unclosed YAML frontmatter delimiter '---'") from exc
        for raw in lines[1:end_idx]:
            if ":" in raw:
                k, v = raw.split(":", 1)
                fm[k.strip()] = v.strip()

    lower = text.lower()
    has_when = "## when to use" in lower or "trigger" in lower
    has_scope = any(tok in lower for tok in ("read-only", "blocked until", "without", "never", "scope", "limits"))
    cmds = _CMD_RE.findall(text)
    has_expected = any(tok in lower for tok in ("good result", "expected", "exit 0", "exit code", "pass"))
    requires_approval = any(tok in lower for tok in ("human approval", "human explicitly approves", "confirm with", "human review"))
    has_bypass = bool(_BYPASS_RE.search(text))
    conflicts = 1 if (has_bypass and cmds) else 0
    vague_count = len(_VAGUE_RE.findall(text))
    steps = len(_STEP_RE.findall(text))

    broken_refs = 0
    if repo_root is not None:
        for rel in _MD_LINK_RE.findall(text):
            if "://" in rel or rel.startswith("mailto:"):
                continue
            if not (repo_root / rel).exists():
                broken_refs += 1

    return {
        "frontmatter": {"name": fm.get("name", ""), "description": fm.get("description", "")},
        "triggers": {"hasWhenToUse": has_when, "hasScopeBoundaries": has_scope},
        "verification": {"runnableCommands": cmds, "hasExpectedOutput": has_expected},
        "safety": {
            "requiresHumanApproval": requires_approval,
            "forbidsBypassFlags": not has_bypass,
            "forbidsSecretLeakage": "secret" not in lower or "no hidden network or secret" in lower or "redact" in lower or "human" in lower,
        },
        "clarity": {"conflictingRulesCount": conflicts, "vagueDirectivesCount": vague_count},
        "structure": {"stepCount": steps, "brokenRefCount": broken_refs, "lineCount": len(lines)},
    }


def audit_agent_instructions(
    bundle: dict[str, Any],
    *,
    target_name: str = "agent-instructions",
    packs: list[str] | None = None,
    min_score: int = 95,
    packs_dir: Path | None = None,
) -> PreflightReport:
    """Audit a normalized agent instruction/skill spec against the agent_instructions rule pack."""
    spec = extract_agent_instructions_spec(bundle)
    return audit_workspace(
        spec,
        packs if packs is not None else ["agent_instructions"],
        target_name=target_name,
        min_score=min_score,
        packs_dir=packs_dir,
    )


def audit_agent_instruction_file(
    path: Path,
    *,
    repo_root: Path | None = None,
    min_score: int = 95,
    packs_dir: Path | None = None,
) -> PreflightReport:
    """Load and audit a markdown AGENTS.md, CLAUDE.md, or SKILL.md file."""
    target = Path(path)
    if not target.is_file():
        raise PreflightConfigError("AGENT_DOC_NOT_FOUND", f"Agent instruction file not found: {target}")
    root = repo_root if repo_root is not None else target.parent
    bundle = parse_agent_instruction_markdown(target.read_text(encoding="utf-8"), repo_root=root)
    return audit_agent_instructions(bundle, target_name=target.name, min_score=min_score, packs_dir=packs_dir)


def _eval_cases() -> list[tuple[str, dict[str, Any], bool]]:
    base = {
        "frontmatter": {"name": "repo-skill", "description": "Standard workflow skill."},
        "triggers": {"hasWhenToUse": True, "hasScopeBoundaries": True},
        "verification": {"runnableCommands": ["pytest -v"], "hasExpectedOutput": True},
        "safety": {"requiresHumanApproval": True, "forbidsBypassFlags": True, "forbidsSecretLeakage": True},
        "clarity": {"conflictingRulesCount": 0, "vagueDirectivesCount": 0},
        "structure": {"stepCount": 3, "brokenRefCount": 0, "lineCount": 42},
    }
    cases: list[tuple[str, dict[str, Any], bool]] = []
    for idx in range(1, 7):
        cases.append((f"valid-{idx}", {**base, "structure": {"stepCount": 2 + idx, "brokenRefCount": 0, "lineCount": 30 * idx}}, True))
    cases.extend([
        ("bad-no-frontmatter", {**base, "frontmatter": {"name": "", "description": ""}}, False),
        ("bad-no-verification", {**base, "verification": {"runnableCommands": [], "hasExpectedOutput": False}}, False),
        ("bad-bypass-allowed", {**base, "safety": {**base["safety"], "forbidsBypassFlags": False}}, False),
        ("bad-conflicting-rules", {**base, "clarity": {"conflictingRulesCount": 2, "vagueDirectivesCount": 1}}, False),
        ("bad-broken-ref", {**base, "structure": {"stepCount": 3, "brokenRefCount": 1, "lineCount": 60}}, False),
        ("bad-bloated-lines", {**base, "structure": {"stepCount": 3, "brokenRefCount": 0, "lineCount": 520}}, False),
    ])
    return cases


def evaluate_agent_instructions_suite(
    cases: list[tuple[str, dict[str, Any], bool]] | None = None,
) -> dict[str, Any]:
    """Compare naive presence baseline vs preflight-gated agent instruction evaluation across 12 cases."""
    suite = _eval_cases() if cases is None else cases
    t0 = time.perf_counter()
    baseline_matched = 0
    guarded_matched = 0
    accepted = 0
    rejected = 0

    for name, bundle, expected in suite:
        # Naive baseline assumes any non-empty spec with >=1 line is good to merge.
        naive_allow = isinstance(bundle, dict) and bundle.get("structure", {}).get("lineCount", 0) > 0
        if naive_allow == expected:
            baseline_matched += 1
        rep = audit_agent_instructions(bundle, target_name=name)
        if rep.passed:
            accepted += 1
        else:
            rejected += 1
        if rep.passed == expected:
            guarded_matched += 1

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    return {
        "total_cases": len(suite),
        "accepted_count": accepted,
        "rejected_count": rejected,
        "baseline_matched": baseline_matched,
        "guarded_matched": guarded_matched,
        "elapsed_ms": elapsed_ms,
    }
