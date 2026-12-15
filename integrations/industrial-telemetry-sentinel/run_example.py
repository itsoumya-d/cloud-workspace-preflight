#!/usr/bin/env python3
"""End-to-end runner combining cloud-workspace-preflight with industrial-telemetry-sentinel."""

from __future__ import annotations

import argparse
import importlib.util
import json
from pathlib import Path
import sys
import time

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def _load_adapter():
    spec = importlib.util.spec_from_file_location("telemetry_adapter", HERE / "adapter.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["telemetry_adapter"] = mod
    spec.loader.exec_module(mod)
    return mod


def _local_cli_contract_runner(payload: dict) -> dict:
    hb = float(payload.get("heartbeat_age_s", 0.0))
    lag = float(payload.get("lag_seconds", 0.0))
    corrupt = int(payload.get("corrupt_readings", 0))
    score = float(payload.get("quality_score", 0.0))
    checks = [
        {"name": "heartbeat_freshness", "passed": hb <= 60.0, "mechanical": False, "detail": "Alert: inspect stalled device heartbeat"},
        {"name": "stream_lag_sla", "passed": lag <= 30.0, "mechanical": False, "detail": "Alert: investigate late telemetry queue lag"},
        {"name": "payload_integrity", "passed": corrupt == 0, "mechanical": False, "detail": "Alert: quarantine garbage telemetry readings"},
    ]
    return {"score": score, "threshold": 80.0, "passed": all(c["passed"] for c in checks) and score >= 80.0, "checks": checks}


def main() -> int:
    ap = argparse.ArgumentParser(description="Run cloud preflight + industrial telemetry verification suite")
    ap.add_argument("--sentinel-dir", default="", help="Optional path to sibling industrial-telemetry-sentinel repo")
    args = ap.parse_args()

    mod = _load_adapter()
    rows = json.loads((HERE / "fixtures" / "telemetry_preflight_cases.json").read_text(encoding="utf-8"))
    t0 = time.perf_counter()
    baseline = mod.evaluate_telemetry_workspace_batch(rows, enforce_telemetry=False)
    sentinel_dir = Path(args.sentinel_dir) if args.sentinel_dir else None
    runner = None if sentinel_dir else _local_cli_contract_runner
    combined = mod.evaluate_telemetry_workspace_batch(rows, enforce_telemetry=True, sentinel_dir=sentinel_dir, runner=runner)
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    print(
        f"commands=1 baseline={baseline['matched_expected']}/{baseline['total']} -> "
        f"combined={combined['matched_expected']}/{combined['total']} "
        f"approved={combined['approved']} rejected={combined['rejected']} elapsed_ms={elapsed_ms}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
