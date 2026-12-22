"""Run the combined cloud-workspace-preflight + factory-monitor deployment gate."""

from __future__ import annotations

import argparse
import importlib.util
import json
import math
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
DEFAULT_FIXTURE = HERE / "fixtures" / "deployment_cases.json"


def _load_adapter() -> Any:
    spec = importlib.util.spec_from_file_location("factory_monitor_adapter", HERE / "adapter.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _percentile_p95(samples_ms: list[float]) -> float:
    ordered = sorted(samples_ms)
    idx = max(0, math.ceil(len(ordered) * 0.95) - 1)
    return round(ordered[idx], 3)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Gate Azure deployments using cloud-workspace-preflight and factory-monitor APIs."
    )
    parser.add_argument("--fixtures", type=Path, default=DEFAULT_FIXTURE)
    parser.add_argument("--api-base-url", default=None, help="Live factory-monitor API URL")
    parser.add_argument("--ops-base-url", default=None, help="Live factory-monitor .NET Ops API URL")
    parser.add_argument("--api-key", default=None, help="Optional X-Api-Key header value")
    parser.add_argument("--measure-p95", type=int, default=1, help="Number of timed iterations")
    args = parser.parse_args()

    adapter = _load_adapter()
    payload = json.loads(args.fixtures.read_text(encoding="utf-8"))
    cases = payload["cases"]
    if args.api_base_url:
        cases = cases[:1]

    runs = max(1, int(args.measure_p95))
    samples_ms: list[float] = []
    results: list[dict[str, Any]] = []
    for i in range(runs):
        t0 = time.perf_counter()
        current = [
            adapter.evaluate_combined_deployment(
                case,
                api_base_url=args.api_base_url,
                ops_base_url=args.ops_base_url,
                api_key=args.api_key,
            )
            for case in cases
        ]
        samples_ms.append((time.perf_counter() - t0) * 1000.0)
        if i == runs - 1:
            results = current

    matched = sum(
        1
        for case, res in zip(cases, results)
        if res["combined_passed"] is bool(case.get("expected_combined_passed"))
    )
    summary = {
        "cases_evaluated": len(results),
        "matched_expected": matched,
        "iterations": runs,
        "p95_ms": _percentile_p95(samples_ms),
        "results": results,
    }
    print(json.dumps(summary, indent=2))
    return 0 if (args.api_base_url and results[0]["combined_passed"]) or matched == len(cases) else 2


if __name__ == "__main__":
    raise SystemExit(main())
