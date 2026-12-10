"""Subprocess bridge invoking surface-karya alongside multi-cloud workspace preflight."""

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


class SurfaceAdapterError(RuntimeError):
    """Raised when surface-karya is missing, unexecutable, or returns invalid output."""


def resolve_surface_karya_dir(surface_dir: Path | str | None = None) -> Path:
    """Resolve the surface-karya repository root directory."""
    candidates: list[Path] = []
    if surface_dir is not None:
        candidates.append(Path(surface_dir))
    else:
        env_val = os.environ.get("SURFACE_KARYA_DIR")
        if env_val:
            candidates.append(Path(env_val))
        candidates.extend(
            [
                REPO_ROOT.parent / "surface-karya",
                REPO_ROOT.parent / "ref" / "surface-karya",
                REPO_ROOT.parent.parent / "surface-karya",
            ]
        )

    for cand in candidates:
        if (cand / "surface_karya" / "cli.py").is_file():
            return cand.resolve()

    raise SurfaceAdapterError(
        "Could not find surface-karya (expected surface_karya/cli.py). "
        "Clone it and pass --surface-karya-dir <path> or set SURFACE_KARYA_DIR=<path>."
    )


def run_surface_verify_cli(payload: dict[str, Any], *, surface_dir: Path) -> dict[str, Any]:
    """Run `python3 -m surface_karya.cli verify <tmp>` via subprocess."""
    if not isinstance(payload, dict) or not payload:
        raise SurfaceAdapterError("surface_payload must be a non-empty JSON object")

    with tempfile.NamedTemporaryFile("w", suffix=".json", encoding="utf-8", delete=True) as tmp:
        json.dump(payload, tmp)
        tmp.flush()

        env = os.environ.copy()
        existing_pp = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = f"{surface_dir}{os.pathsep}{existing_pp}" if existing_pp else str(surface_dir)

        proc = subprocess.run(
            [sys.executable, "-m", "surface_karya.cli", "verify", tmp.name],
            cwd=str(surface_dir),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    try:
        parsed = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise SurfaceAdapterError(
            f"surface_karya.cli exited {proc.returncode} with non-JSON output: "
            f"{(proc.stderr or proc.stdout).strip()[:240]}"
        ) from exc

    if proc.returncode not in (0, 1) or not isinstance(parsed, dict) or "passed" not in parsed:
        raise SurfaceAdapterError(
            f"surface_karya.cli failed (rc={proc.returncode}): {proc.stderr.strip()}"
        )

    return {
        "surface_passed": bool(parsed.get("passed")),
        "surface_score": int(parsed.get("score", 0)),
        "surface_exit_code": int(proc.returncode),
        "surface_findings": list(parsed.get("findings", [])),
    }


def evaluate_combined_rollout(
    case: dict[str, Any],
    *,
    surface_dir: Path | str | None = None,
) -> dict[str, Any]:
    """Gate a single rollout bundle across workspace preflight and surface-karya UI checks."""
    if not isinstance(case, dict) or not case:
        raise SurfaceAdapterError("Rollout case must be a non-empty JSON object")
    if "workspace_manifest" not in case or "surface_payload" not in case:
        raise SurfaceAdapterError("Rollout case must define both 'workspace_manifest' and 'surface_payload'")

    resolved_dir = resolve_surface_karya_dir(surface_dir)
    target_name = str(case.get("target_name") or case.get("case_id") or "rollout-bundle")
    packs = list(case.get("packs") or ["aws", "docker", "privacy"])
    ws_report = audit_workspace(case["workspace_manifest"], packs, target_name=target_name)
    surface_res = run_surface_verify_cli(case["surface_payload"], surface_dir=resolved_dir)

    combined_passed = bool(ws_report.passed and surface_res["surface_passed"])
    return {
        "case_id": str(case.get("case_id") or target_name),
        "workspace_passed": bool(ws_report.passed),
        "workspace_score": int(ws_report.score),
        "surface_passed": surface_res["surface_passed"],
        "surface_score": surface_res["surface_score"],
        "surface_exit_code": surface_res["surface_exit_code"],
        "combined_passed": combined_passed,
        "exit_code": 0 if combined_passed else 2,
    }
