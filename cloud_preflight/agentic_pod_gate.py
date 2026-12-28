"""Spec-driven multi-agent pod verification gate for parallel engineering runs."""

from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import json
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Sequence, Tuple

MIN_POD_SIZE = 3
MAX_POD_SIZE = 5
DEFAULT_MAX_CONTEXT_TOKENS = 128_000


class AgenticPodError(ValueError):
    """Raised when a pod workflow manifest is missing, unreadable, or malformed."""


@dataclass(frozen=True)
class AgentTaskVerdict:
    task_id: str
    owner: str
    spec_id: str
    parallel_group: str
    context_tokens: int
    status: str
    reasons: Tuple[str, ...]


@dataclass(frozen=True)
class PodWorkflowReport:
    pod_id: str
    pod_size: int
    max_context_tokens: int
    total_tasks: int
    approved_tasks: int
    blocked_tasks: int
    passed: bool
    conservation_ok: bool
    digest: str
    tasks: Tuple[AgentTaskVerdict, ...]


def _require_str(obj: Mapping[str, Any], key: str, ctx: str) -> str:
    val = obj.get(key)
    if not isinstance(val, str) or not val.strip():
        raise AgenticPodError(f"{ctx}: '{key}' must be a non-empty string")
    return val.strip()


def _require_pos_int(val: Any, label: str, allow_zero: bool = False) -> int:
    if isinstance(val, bool) or not isinstance(val, int):
        raise AgenticPodError(f"{label} must be an integer")
    if allow_zero and val < 0:
        raise AgenticPodError(f"{label} must be >= 0")
    if not allow_zero and val <= 0:
        raise AgenticPodError(f"{label} must be > 0")
    return val


def _validate_str_list(raw: Any, label: str) -> Tuple[str, ...]:
    if not isinstance(raw, list):
        raise AgenticPodError(f"{label} must be a list of strings")
    items = [x.strip() for x in raw if isinstance(x, str) and x.strip()]
    if len(items) != len(raw):
        raise AgenticPodError(f"{label} must contain only non-empty strings")
    return tuple(items)


def _compute_digest(pod_id: str, pod_size: int, verdicts: Sequence[AgentTaskVerdict]) -> str:
    canonical = json.dumps(
        {
            "pod_id": pod_id,
            "pod_size": pod_size,
            "tasks": [asdict(v) for v in verdicts],
        },
        sort_keys=True,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def validate_pod_workflow(manifest: Mapping[str, Any]) -> PodWorkflowReport:
    """Validate parallel agent tasks against specs, file ownership, context, and verification gates."""
    if not isinstance(manifest, Mapping):
        raise AgenticPodError("manifest must be a JSON object")

    pod_id = _require_str(manifest, "pod_id", "manifest")
    pod_size = _require_pos_int(manifest.get("pod_size"), "pod_size")
    if pod_size < MIN_POD_SIZE or pod_size > MAX_POD_SIZE:
        raise AgenticPodError(f"pod_size must be between {MIN_POD_SIZE} and {MAX_POD_SIZE}")

    max_ctx = _require_pos_int(
        manifest.get("max_context_tokens", DEFAULT_MAX_CONTEXT_TOKENS),
        "max_context_tokens",
    )
    raw_tasks = manifest.get("tasks")
    if not isinstance(raw_tasks, list) or len(raw_tasks) == 0:
        raise AgenticPodError("tasks must be a non-empty list")

    seen_ids: set[str] = set()
    parsed: List[Dict[str, Any]] = []
    group_writers: Dict[Tuple[str, str], List[str]] = {}

    for idx, item in enumerate(raw_tasks):
        if not isinstance(item, Mapping):
            raise AgenticPodError(f"tasks[{idx}] must be an object")
        task_id = _require_str(item, "task_id", f"tasks[{idx}]")
        if task_id in seen_ids:
            raise AgenticPodError(f"duplicate task_id '{task_id}'")
        seen_ids.add(task_id)

        owner = _require_str(item, "owner", f"task {task_id}")
        spec_id = item.get("spec_id")
        spec_str = spec_id.strip() if isinstance(spec_id, str) else ""
        group = _require_str(item, "parallel_group", f"task {task_id}")
        ctx_tokens = _require_pos_int(item.get("context_tokens", 0), f"task {task_id} context_tokens", allow_zero=True)
        write_paths = _validate_str_list(item.get("write_paths", []), f"task {task_id} write_paths")
        criteria = _validate_str_list(item.get("acceptance_criteria", []), f"task {task_id} acceptance_criteria")
        checks = _validate_str_list(item.get("verification_checks", []), f"task {task_id} verification_checks")
        exit_code = _require_pos_int(item.get("exit_code", 0), f"task {task_id} exit_code", allow_zero=True)

        for path in write_paths:
            group_writers.setdefault((group, path), []).append(task_id)

        parsed.append(
            {
                "task_id": task_id,
                "owner": owner,
                "spec_id": spec_str,
                "parallel_group": group,
                "context_tokens": ctx_tokens,
                "write_paths": write_paths,
                "criteria": criteria,
                "checks": checks,
                "exit_code": exit_code,
            }
        )

    verdicts: List[AgentTaskVerdict] = []
    approved = 0
    blocked = 0
    for row in parsed:
        reasons: List[str] = []
        if not row["spec_id"] or not row["criteria"]:
            reasons.append("missing_spec_contract")
        if row["context_tokens"] > max_ctx:
            reasons.append("context_budget_exceeded")
        if not row["checks"]:
            reasons.append("missing_verification_checks")
        if row["exit_code"] != 0:
            reasons.append("verification_failed")
        for path in row["write_paths"]:
            if len(group_writers[(row["parallel_group"], path)]) > 1:
                reasons.append(f"write_conflict:{path}")
        status = "approved" if not reasons else "blocked"
        if status == "approved":
            approved += 1
        else:
            blocked += 1
        verdicts.append(
            AgentTaskVerdict(
                task_id=row["task_id"],
                owner=row["owner"],
                spec_id=row["spec_id"],
                parallel_group=row["parallel_group"],
                context_tokens=row["context_tokens"],
                status=status,
                reasons=tuple(reasons),
            )
        )

    total = len(verdicts)
    digest = _compute_digest(pod_id, pod_size, verdicts)
    return PodWorkflowReport(
        pod_id=pod_id,
        pod_size=pod_size,
        max_context_tokens=max_ctx,
        total_tasks=total,
        approved_tasks=approved,
        blocked_tasks=blocked,
        passed=(blocked == 0),
        conservation_ok=(approved + blocked == total),
        digest=digest,
        tasks=tuple(verdicts),
    )


def validate_pod_workflow_file(
    path: Path | str,
    loader: Callable[[Path], str] | None = None,
) -> PodWorkflowReport:
    """Load a pod workflow manifest JSON file and validate it."""
    target = Path(path)
    read_fn = loader or (lambda p: p.read_text(encoding="utf-8"))
    try:
        raw = read_fn(target)
    except OSError as exc:
        raise AgenticPodError(f"cannot read manifest '{target}': {exc}") from exc
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise AgenticPodError(f"invalid JSON in '{target}': {exc}") from exc
    return validate_pod_workflow(payload)


def _base_task(task_id: str = "t-1", **overrides: Any) -> Dict[str, Any]:
    task: Dict[str, Any] = {
        "task_id": task_id,
        "owner": "eng-1",
        "spec_id": "SPEC-1",
        "parallel_group": "g1",
        "context_tokens": 16_000,
        "write_paths": [f"src/{task_id}.py"],
        "acceptance_criteria": ["unit tests green"],
        "verification_checks": ["pytest"],
        "exit_code": 0,
    }
    task.update(overrides)
    return task


def run_pod_eval_suite() -> Dict[str, Any]:
    """Run the fixed 12-case deterministic evaluation suite for pod workflow gating."""
    cases: List[Tuple[str, Dict[str, Any], bool]] = [
        ("clean_single", {"pod_id": "p1", "pod_size": 3, "tasks": [_base_task("t1")]}, True),
        ("clean_parallel_disjoint", {"pod_id": "p2", "pod_size": 4, "tasks": [_base_task("t1"), _base_task("t2")]}, True),
        ("clean_pod_size_5", {"pod_id": "p3", "pod_size": 5, "tasks": [_base_task("t1")]}, True),
        ("clean_context_exact_cap", {"pod_id": "p4", "pod_size": 3, "max_context_tokens": 16_000, "tasks": [_base_task("t1", context_tokens=16_000)]}, True),
        ("clean_same_path_diff_group", {"pod_id": "p5", "pod_size": 3, "tasks": [_base_task("t1", parallel_group="g1", write_paths=["a.py"]), _base_task("t2", parallel_group="g2", write_paths=["a.py"])]}, True),
        ("block_missing_spec", {"pod_id": "p6", "pod_size": 3, "tasks": [_base_task("t1", spec_id="")]}, False),
        ("block_missing_criteria", {"pod_id": "p7", "pod_size": 3, "tasks": [_base_task("t1", acceptance_criteria=[])]}, False),
        ("block_context_over_cap", {"pod_id": "p8", "pod_size": 3, "max_context_tokens": 10_000, "tasks": [_base_task("t1", context_tokens=10_001)]}, False),
        ("block_missing_checks", {"pod_id": "p9", "pod_size": 3, "tasks": [_base_task("t1", verification_checks=[])]}, False),
        ("block_nonzero_exit", {"pod_id": "p10", "pod_size": 3, "tasks": [_base_task("t1", exit_code=1)]}, False),
        ("block_parallel_write_conflict", {"pod_id": "p11", "pod_size": 3, "tasks": [_base_task("t1", write_paths=["shared.py"]), _base_task("t2", write_paths=["shared.py"])]}, False),
        ("block_mixed_batch", {"pod_id": "p12", "pod_size": 4, "tasks": [_base_task("t1"), _base_task("t2", exit_code=2)]}, False),
    ]
    matched = sum(1 for _, manifest, want in cases if validate_pod_workflow(manifest).passed is want)
    baseline_matched = sum(1 for _, _, want in cases if want is True)
    return {
        "total": len(cases),
        "baseline_allow_all": baseline_matched,
        "matched": matched,
        "pass_rate": round(matched / len(cases), 4),
    }


if __name__ == "__main__":
    print(json.dumps(run_pod_eval_suite(), indent=2))
