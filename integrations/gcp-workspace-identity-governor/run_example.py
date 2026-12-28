"""Runnable end-to-end example joining cloud-workspace-preflight and gcp-workspace-identity-governor."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any, Dict

INTEGRATION_DIR = Path(__file__).resolve().parent
REPO_ROOT = INTEGRATION_DIR.parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(INTEGRATION_DIR) not in sys.path:
    sys.path.insert(0, str(INTEGRATION_DIR))

from adapter import GovernorAdapterError, evaluate_governed_rollout_batch

DEFAULT_FIXTURE = INTEGRATION_DIR / "fixtures" / "rollout_cases.json"


def _fixture_runner(pipeline: Dict[str, Any]) -> Dict[str, Any]:
    findings = []
    if "@sha256:" not in str(pipeline.get("image_ref", "")):
        findings.append({"control_id": "ML-IMG-DIGEST", "detail": "image_ref must pin @sha256 digest"})
    if any(r in ("roles/owner", "roles/editor", "*") for r in pipeline.get("iam_roles", [])):
        findings.append({"control_id": "ML-IAM-LEAST-PRIV", "detail": "forbidden overprivileged role"})
    if float(pipeline.get("eval_score", 0.0)) < 0.85:
        findings.append({"control_id": "ML-EVAL-GATE", "detail": "eval_score below 0.85"})
    if any(str(s).startswith("AKIA") for s in pipeline.get("secret_refs", [])):
        findings.append({"control_id": "ML-SECRET-REF", "detail": "raw secret detected"})
    blocked = bool(findings)
    return {"decision": "BLOCK" if blocked else "APPROVE", "exit_code": 1 if blocked else 0, "findings": findings}


def main() -> int:
    parser = argparse.ArgumentParser(description="Evaluate governed ML rollout fixtures.")
    parser.add_argument("--cases", type=Path, default=DEFAULT_FIXTURE)
    parser.add_argument("--governor-dir", type=Path, default=None, help="Path to gcp-workspace-identity-governor checkout.")
    parser.add_argument("--use-fixture-runner", action="store_true", help="Use offline contract stub when checkout is absent.")
    args = parser.parse_args()

    try:
        cases = json.loads(args.cases.read_text(encoding="utf-8"))
        runner = _fixture_runner if args.use_fixture_runner else None
        baseline = evaluate_governed_rollout_batch(cases, enforce_governor=False)
        combined = evaluate_governed_rollout_batch(cases, enforce_governor=True, governor_dir=args.governor_dir, runner=runner)
    except (OSError, json.JSONDecodeError, GovernorAdapterError) as exc:
        print(json.dumps({"error": str(exc)}, indent=2), file=sys.stderr)
        return 2

    print(json.dumps({
        "total": combined["total"],
        "baseline_matched": baseline["matched_expected"],
        "combined_matched": combined["matched_expected"],
        "approved": combined["approved"],
        "rejected": combined["rejected"],
    }, indent=2))
    return 0 if combined["matched_expected"] == combined["total"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
