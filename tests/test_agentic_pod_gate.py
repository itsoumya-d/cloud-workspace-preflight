"""Tests for cloud_preflight.agentic_pod_gate."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from cloud_preflight.agentic_pod_gate import (
    AgenticPodError,
    run_pod_eval_suite,
    validate_pod_workflow,
    validate_pod_workflow_file,
)


def _task(task_id: str = "t1", **overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "task_id": task_id,
        "owner": "eng-1",
        "spec_id": "SPEC-101",
        "parallel_group": "sprint-a",
        "context_tokens": 24_000,
        "write_paths": [f"services/{task_id}.py"],
        "acceptance_criteria": ["tests pass"],
        "verification_checks": ["pytest"],
        "exit_code": 0,
    }
    base.update(overrides)
    return base


def test_normal_parallel_disjoint_pod_approves() -> None:
    report = validate_pod_workflow(
        {
            "pod_id": "pod-alpha",
            "pod_size": 4,
            "tasks": [_task("t1"), _task("t2", owner="eng-2")],
        }
    )
    assert report.passed is True
    assert report.approved_tasks == 2
    assert report.blocked_tasks == 0
    assert report.conservation_ok is True
    assert len(report.digest) == 64


def test_empty_tasks_and_missing_fields_raise() -> None:
    with pytest.raises(AgenticPodError, match="non-empty list"):
        validate_pod_workflow({"pod_id": "pod-empty", "pod_size": 3, "tasks": []})
    with pytest.raises(AgenticPodError, match="pod_id"):
        validate_pod_workflow({"pod_id": "   ", "pod_size": 3, "tasks": [_task()]})


def test_malformed_pod_size_duplicates_and_bad_types_raise() -> None:
    with pytest.raises(AgenticPodError, match="between 3 and 5"):
        validate_pod_workflow({"pod_id": "pod-small", "pod_size": 2, "tasks": [_task()]})
    with pytest.raises(AgenticPodError, match="between 3 and 5"):
        validate_pod_workflow({"pod_id": "pod-big", "pod_size": 6, "tasks": [_task()]})
    with pytest.raises(AgenticPodError, match="duplicate task_id"):
        validate_pod_workflow({"pod_id": "pod-dup", "pod_size": 3, "tasks": [_task("t1"), _task("t1")]})
    with pytest.raises(AgenticPodError, match="context_tokens"):
        validate_pod_workflow({"pod_id": "pod-neg", "pod_size": 3, "tasks": [_task("t1", context_tokens=-1)]})


def test_boundary_context_cap_and_parallel_write_conflict() -> None:
    at_cap = validate_pod_workflow(
        {
            "pod_id": "pod-cap",
            "pod_size": 3,
            "max_context_tokens": 20_000,
            "tasks": [_task("t1", context_tokens=20_000)],
        }
    )
    assert at_cap.passed is True

    over_cap = validate_pod_workflow(
        {
            "pod_id": "pod-over",
            "pod_size": 3,
            "max_context_tokens": 20_000,
            "tasks": [_task("t1", context_tokens=20_001)],
        }
    )
    assert over_cap.passed is False
    assert "context_budget_exceeded" in over_cap.tasks[0].reasons

    conflict = validate_pod_workflow(
        {
            "pod_id": "pod-conflict",
            "pod_size": 5,
            "tasks": [
                _task("t1", write_paths=["api/routes.py"]),
                _task("t2", write_paths=["api/routes.py"]),
            ],
        }
    )
    assert conflict.passed is False
    assert conflict.blocked_tasks == 2
    assert all("write_conflict:api/routes.py" in t.reasons for t in conflict.tasks)


def test_file_loader_missing_and_invalid_json_raise_clear_error(tmp_path: Path) -> None:
    with pytest.raises(AgenticPodError, match="cannot read manifest"):
        validate_pod_workflow_file(tmp_path / "missing.json")

    bad_file = tmp_path / "bad.json"
    bad_file.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(AgenticPodError, match="invalid JSON"):
        validate_pod_workflow_file(bad_file)

    ok_file = tmp_path / "ok.json"
    ok_file.write_text(json.dumps({"pod_id": "pod-file", "pod_size": 3, "tasks": [_task()]}), encoding="utf-8")
    assert validate_pod_workflow_file(ok_file).passed is True


def test_property_conservation_and_deterministic_digest() -> None:
    manifest = {
        "pod_id": "pod-prop",
        "pod_size": 4,
        "tasks": [
            _task("t1"),
            _task("t2", spec_id=""),
            _task("t3", exit_code=1),
            _task("t4", verification_checks=[]),
        ],
    }
    first = validate_pod_workflow(manifest)
    second = validate_pod_workflow(manifest)
    assert first.approved_tasks + first.blocked_tasks == first.total_tasks
    assert first.conservation_ok is True
    assert first.digest == second.digest
    assert first.approved_tasks == 1
    assert first.blocked_tasks == 3


def test_fixed_12_case_eval_suite() -> None:
    summary = run_pod_eval_suite()
    assert summary["total"] == 12
    assert summary["baseline_allow_all"] == 5
    assert summary["matched"] == 12
    assert summary["pass_rate"] == 1.0
