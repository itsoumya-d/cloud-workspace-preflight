"""Subprocess bridge invoking entity-embed-eval alongside cloud workspace preflight."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from cloud_preflight.preflight import audit_workspace


class EntityEmbedAdapterError(RuntimeError):
    """Raised when entity-embed-eval is missing, malformed input is passed, or CLI fails."""


def resolve_entity_embed_eval_dir(embed_dir: Path | str | None = None) -> Path:
    """Resolve the entity-embed-eval repository root directory."""
    candidates: list[Path] = []
    if embed_dir is not None:
        candidates.append(Path(embed_dir))
    else:
        env_val = os.environ.get("ENTITY_EMBED_EVAL_DIR")
        if env_val:
            candidates.append(Path(env_val))
        candidates.extend([REPO_ROOT.parent / "entity-embed-eval", REPO_ROOT.parent / "ref" / "entity-embed-eval", REPO_ROOT.parent.parent / "entity-embed-eval"])

    for cand in candidates:
        if (cand / "entity_embed_eval" / "cli.py").is_file():
            return cand.resolve()

    raise EntityEmbedAdapterError(
        "Could not find entity-embed-eval (expected entity_embed_eval/cli.py). "
        "Clone it and pass --entity-embed-eval-dir <path> or set ENTITY_EMBED_EVAL_DIR=<path>."
    )


def _validate_pairs(pairs: Any) -> list[dict[str, Any]]:
    if not isinstance(pairs, list) or not pairs:
        raise EntityEmbedAdapterError("relevance_pairs must be a non-empty list")
    for idx, p in enumerate(pairs):
        if not isinstance(p, dict) or not isinstance(p.get("entity_a"), dict) or not isinstance(p.get("entity_b"), dict):
            raise EntityEmbedAdapterError(f"relevance_pairs[{idx}] must contain entity_a and entity_b objects")
        if not str(p["entity_a"].get("text", "")).strip() or not str(p["entity_b"].get("text", "")).strip():
            raise EntityEmbedAdapterError(f"relevance_pairs[{idx}] entities must include non-empty text")
    return pairs


def run_embed_benchmark_cli(pairs: list[dict[str, Any]], *, embed_dir: Path, threshold: float = 0.35) -> dict[str, Any]:
    """Run `python3 -m entity_embed_eval.cli benchmark --input <tmp>` via subprocess."""
    validated = _validate_pairs(pairs)
    with tempfile.NamedTemporaryFile("w", suffix=".json", encoding="utf-8", delete=True) as tmp:
        json.dump(validated, tmp)
        tmp.flush()

        env = os.environ.copy()
        existing_pp = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = f"{embed_dir}{os.pathsep}{existing_pp}" if existing_pp else str(embed_dir)

        proc = subprocess.run(
            [sys.executable, "-m", "entity_embed_eval.cli", "benchmark", "--input", tmp.name, "--threshold", str(threshold)],
            cwd=str(embed_dir),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    try:
        parsed = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise EntityEmbedAdapterError(
            f"entity_embed_eval.cli exited {proc.returncode} with non-JSON output: {(proc.stderr or proc.stdout).strip()[:200]}"
        ) from exc

    if proc.returncode != 0 or not isinstance(parsed, dict) or "f1" not in parsed or "recall" not in parsed:
        raise EntityEmbedAdapterError(f"entity_embed_eval.cli failed (rc={proc.returncode}): {proc.stderr.strip()}")
    return parsed


def evaluate_combined_preflight_search(case: dict[str, Any], *, embed_dir: Path | str | None = None) -> dict[str, Any]:
    """Gate one rollout on BOTH cloud workspace security posture AND semantic retrieval quality."""
    if not isinstance(case, dict) or not case:
        raise EntityEmbedAdapterError("Case payload must be a non-empty JSON object")
    if not isinstance(case.get("workspace_manifest"), dict) or not case.get("workspace_manifest"):
        raise EntityEmbedAdapterError("Case must include non-empty workspace_manifest")

    pairs = _validate_pairs(case.get("relevance_pairs"))
    resolved = resolve_entity_embed_eval_dir(embed_dir)
    target_name = str(case.get("target_name") or case.get("case_id") or "rag-platform")
    packs = list(case.get("packs") or ["aws", "docker", "privacy"])

    ws_report = audit_workspace(case["workspace_manifest"], packs, target_name=target_name)
    bench = run_embed_benchmark_cli(pairs, embed_dir=resolved, threshold=float(case.get("threshold", 0.35)))

    min_recall = float(case.get("min_recall", 0.70))
    min_f1 = float(case.get("min_f1", 0.70))
    recall = float(bench.get("recall", 0.0))
    f1 = float(bench.get("f1", 0.0))
    retrieval_passed = recall >= min_recall and f1 >= min_f1
    combined_passed = bool(ws_report.passed and retrieval_passed)

    return {
        "case_id": str(case.get("case_id") or target_name),
        "workspace_passed": bool(ws_report.passed),
        "workspace_score": int(ws_report.score),
        "retrieval_passed": retrieval_passed,
        "recall": recall,
        "f1": f1,
        "combined_passed": combined_passed,
        "exit_code": 0 if combined_passed else 2,
    }
