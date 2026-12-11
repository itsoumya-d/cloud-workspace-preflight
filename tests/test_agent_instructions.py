"""Tests for repository agent instructions (AGENTS.md/CLAUDE.md) and SKILL.md quality preflight."""

from __future__ import annotations

import json
from pathlib import Path
import pytest

from cloud_preflight import (
    PreflightConfigError,
    audit_agent_instruction_file,
    audit_agent_instructions,
    evaluate_agent_instructions_suite,
    extract_agent_instructions_spec,
)
from cloud_preflight.cli import main

REPO_ROOT = Path(__file__).resolve().parent.parent
REAL_SKILL_MD = REPO_ROOT / "skills" / "cloud-workspace-preflight" / "SKILL.md"

HARDENED_AGENT_INSTRUCTIONS_BUNDLE = {
    "frontmatter": {"name": "service-verification", "description": "Verify API contracts before merge."},
    "triggers": {"hasWhenToUse": True, "hasScopeBoundaries": True},
    "verification": {
        "runnableCommands": ["pytest -v", "python3 -m cloud_preflight.bench"],
        "hasExpectedOutput": True,
    },
    "safety": {
        "requiresHumanApproval": True,
        "forbidsBypassFlags": True,
        "forbidsSecretLeakage": True,
    },
    "clarity": {"conflictingRulesCount": 0, "vagueDirectivesCount": 0},
    "structure": {"stepCount": 4, "brokenRefCount": 0, "lineCount": 48},
}


def test_normal_hardened_bundle_and_real_repo_skill_pass() -> None:
    report = audit_agent_instructions(HARDENED_AGENT_INSTRUCTIONS_BUNDLE, target_name="hardened-agent-doc")
    assert report.passed is True
    assert report.score == 100
    assert report.evaluated_rules_count == 6
    assert report.failed_count == 0

    real_report = audit_agent_instruction_file(REAL_SKILL_MD, repo_root=REPO_ROOT)
    assert real_report.passed is True
    assert real_report.score == 100


def test_empty_agent_instructions_input_rejected(tmp_path: Path) -> None:
    with pytest.raises(PreflightConfigError) as exc_empty:
        extract_agent_instructions_spec({})
    assert exc_empty.value.code == "EMPTY_SPEC"

    empty_md = tmp_path / "EMPTY_SKILL.md"
    empty_md.write_text("   \n\n", encoding="utf-8")
    with pytest.raises(PreflightConfigError) as exc_md:
        audit_agent_instruction_file(empty_md, repo_root=tmp_path)
    assert exc_md.value.code == "EMPTY_SPEC"


def test_malformed_agent_instructions_input_rejected() -> None:
    with pytest.raises(PreflightConfigError) as exc_root:
        extract_agent_instructions_spec(["not-an-object"])  # type: ignore[arg-type]
    assert exc_root.value.code == "MALFORMED_SPEC"

    bad_steps = {
        **HARDENED_AGENT_INSTRUCTIONS_BUNDLE,
        "structure": {**HARDENED_AGENT_INSTRUCTIONS_BUNDLE["structure"], "stepCount": "four"},
    }
    with pytest.raises(PreflightConfigError) as exc_steps:
        audit_agent_instructions(bad_steps)
    assert exc_steps.value.code == "MALFORMED_SPEC"

    bad_neg = {
        **HARDENED_AGENT_INSTRUCTIONS_BUNDLE,
        "structure": {**HARDENED_AGENT_INSTRUCTIONS_BUNDLE["structure"], "lineCount": -1},
    }
    with pytest.raises(PreflightConfigError) as exc_neg:
        audit_agent_instructions(bad_neg)
    assert exc_neg.value.code == "MALFORMED_SPEC"


def test_boundary_line_budget_and_step_count_thresholds() -> None:
    at_limit = {
        **HARDENED_AGENT_INSTRUCTIONS_BUNDLE,
        "structure": {"stepCount": 2, "brokenRefCount": 0, "lineCount": 400},
    }
    assert audit_agent_instructions(at_limit).passed is True
    assert audit_agent_instructions(at_limit).score == 100

    over_budget = {
        **HARDENED_AGENT_INSTRUCTIONS_BUNDLE,
        "structure": {"stepCount": 2, "brokenRefCount": 0, "lineCount": 401},
    }
    over_rep = audit_agent_instructions(over_budget)
    assert over_rep.failed_count == 1
    assert [f.rule_id for f in over_rep.findings if not f.passed] == ["AINST-006"]

    single_step = {
        **HARDENED_AGENT_INSTRUCTIONS_BUNDLE,
        "structure": {"stepCount": 1, "brokenRefCount": 0, "lineCount": 48},
    }
    assert audit_agent_instructions(single_step).failed_count == 1


def test_dependency_failure_missing_file_or_pack_raises_clear_error(tmp_path: Path) -> None:
    missing_md = tmp_path / "does-not-exist" / "SKILL.md"
    with pytest.raises(PreflightConfigError) as exc_missing:
        audit_agent_instruction_file(missing_md, repo_root=tmp_path)
    assert exc_missing.value.code == "AGENT_DOC_NOT_FOUND"

    with pytest.raises(PreflightConfigError) as exc_pack:
        audit_agent_instructions(HARDENED_AGENT_INSTRUCTIONS_BUNDLE, packs_dir=tmp_path / "no-packs")
    assert exc_pack.value.code == "PACK_NOT_FOUND"


def test_invariant_eval_conserves_cases_and_cli_reports_status(tmp_path: Path, capsys) -> None:
    eval_res = evaluate_agent_instructions_suite()
    assert eval_res["total_cases"] == 12
    assert eval_res["total_cases"] == eval_res["accepted_count"] + eval_res["rejected_count"]
    assert eval_res["guarded_matched"] == 12
    assert eval_res["baseline_matched"] < eval_res["guarded_matched"]

    # Deterministic repeat check
    assert evaluate_agent_instructions_suite()["guarded_matched"] == 12

    # CLI works directly on markdown skill file and exits non-zero when flawed
    rc_ok = main(["audit-agent-instructions", str(REAL_SKILL_MD), "--repo-root", str(REPO_ROOT)])
    assert rc_ok == 0
    out_ok = json.loads(capsys.readouterr().out)
    assert out_ok["score"] == 100

    flawed_md = tmp_path / "BAD_AGENTS.md"
    flawed_md.write_text("# Agents\nJust fix whatever seems broken quickly using git push --force.\n", encoding="utf-8")
    rc_bad = main(["audit-agent-instructions", str(flawed_md), "--repo-root", str(tmp_path)])
    assert rc_bad == 2
    capsys.readouterr()
