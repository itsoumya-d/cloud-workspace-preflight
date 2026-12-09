"""Subprocess bridge invoking database-operations-sentinel alongside GitOps/Kubernetes preflight."""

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

from cloud_preflight.gitops_k8s import audit_gitops_infra


class SentinelAdapterError(RuntimeError):
    """Raised when database-operations-sentinel is missing, unexecutable, or returns invalid output."""


def resolve_sentinel_dir(sentinel_dir: Path | str | None = None) -> Path:
    """Resolve the database-operations-sentinel repository root directory."""
    candidates: list[Path] = []
    if sentinel_dir is not None:
        candidates.append(Path(sentinel_dir))
    else:
        env_val = os.environ.get("SENTINEL_DIR")
        if env_val:
            candidates.append(Path(env_val))
        candidates.extend(
            [
                REPO_ROOT.parent / "database-operations-sentinel",
                REPO_ROOT.parent / "ref" / "database-operations-sentinel",
                REPO_ROOT.parent.parent / "database-operations-sentinel",
            ]
        )

    for cand in candidates:
        if (cand / "sentinel" / "promise_preflight.py").is_file():
            return cand.resolve()

    raise SentinelAdapterError(
        "Could not find database-operations-sentinel (expected sentinel/promise_preflight.py). "
        "Clone it and pass --sentinel-dir <path> or set SENTINEL_DIR=<path>."
    )


def run_promise_cli(manifest: dict[str, Any], *, sentinel_dir: Path) -> dict[str, Any]:
    """Run `python3 -m sentinel.promise_preflight --manifest <tmp>` via subprocess."""
    if not isinstance(manifest, dict) or not manifest:
        raise SentinelAdapterError("promise_manifest must be a non-empty JSON object")

    with tempfile.NamedTemporaryFile("w", suffix=".json", encoding="utf-8", delete=True) as tmp:
        json.dump(manifest, tmp)
        tmp.flush()

        env = os.environ.copy()
        existing_pp = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = f"{sentinel_dir}{os.pathsep}{existing_pp}" if existing_pp else str(sentinel_dir)

        proc = subprocess.run(
            [sys.executable, "-m", "sentinel.promise_preflight", "--manifest", tmp.name],
            cwd=str(sentinel_dir),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise SentinelAdapterError(
            f"sentinel.promise_preflight exited {proc.returncode} with non-JSON output: "
            f"{(proc.stderr or proc.stdout).strip()[:240]}"
        ) from exc

    if proc.returncode not in (0, 2) or not isinstance(payload, dict) or "ready" not in payload:
        raise SentinelAdapterError(
            f"sentinel.promise_preflight failed (rc={proc.returncode}): {payload.get('error', proc.stderr.strip())}"
        )

    return {
        "sentinel_ready": bool(payload.get("ready")),
        "sentinel_checks_passed": int(payload.get("checks_passed", 0)),
        "sentinel_checks_total": int(payload.get("checks_total", 0)),
        "sentinel_exit_code": int(proc.returncode),
        "sentinel_findings": list(payload.get("findings", [])),
    }


def evaluate_combined_release(
    case: dict[str, Any],
    *,
    sentinel_dir: Path | str | None = None,
) -> dict[str, Any]:
    """Gate a single release bundle across GitOps/K8s preflight and Sentinel database promise checks."""
    if not isinstance(case, dict) or not case:
        raise SentinelAdapterError("Release case must be a non-empty JSON object")
    if "infra_bundle" not in case or "promise_manifest" not in case:
        raise SentinelAdapterError("Release case must define both 'infra_bundle' and 'promise_manifest'")

    resolved_dir = resolve_sentinel_dir(sentinel_dir)
    target_name = str(case.get("target_name") or case.get("case_id") or "release-bundle")
    infra_report = audit_gitops_infra(case["infra_bundle"], target_name=target_name)
    sentinel_res = run_promise_cli(case["promise_manifest"], sentinel_dir=resolved_dir)

    combined_passed = bool(infra_report.passed and sentinel_res["sentinel_ready"])
    return {
        "case_id": str(case.get("case_id") or target_name),
        "infra_passed": bool(infra_report.passed),
        "infra_score": int(infra_report.score),
        "sentinel_ready": sentinel_res["sentinel_ready"],
        "sentinel_checks_passed": sentinel_res["sentinel_checks_passed"],
        "sentinel_checks_total": sentinel_res["sentinel_checks_total"],
        "sentinel_exit_code": sentinel_res["sentinel_exit_code"],
        "combined_passed": combined_passed,
        "exit_code": 0 if combined_passed else 2,
    }
