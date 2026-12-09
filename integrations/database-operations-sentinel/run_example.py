"""Single-command runner verifying GitOps/K8s bundles and Sentinel database readiness promises."""

from __future__ import annotations

import argparse
import importlib.util
import json
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_CASES = HERE / "fixtures" / "release_cases.json"


def _load_adapter():
    spec = importlib.util.spec_from_file_location("db_sentinel_adapter", HERE / "adapter.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run unified cloud-workspace-preflight + database-operations-sentinel release checks."
    )
    parser.add_argument("--cases", type=Path, default=DEFAULT_CASES, help="Path to release_cases.json fixture")
    parser.add_argument(
        "--sentinel-dir",
        type=Path,
        default=None,
        help="Path to database-operations-sentinel checkout",
    )
    args = parser.parse_args(argv)

    adapter = _load_adapter()
    if not args.cases.is_file():
        print(f"Error: fixture file not found: {args.cases}", file=sys.stderr)
        return 1

    try:
        raw = json.loads(args.cases.read_text(encoding="utf-8"))
        cases = raw.get("cases")
        if not isinstance(cases, list) or not cases:
            print("Error: fixture JSON must include a non-empty 'cases' array", file=sys.stderr)
            return 1

        t0 = time.perf_counter()
        results = []
        matched = 0
        for case in cases:
            verdict = adapter.evaluate_combined_release(case, sentinel_dir=args.sentinel_dir)
            expected = case.get("expected_exit")
            if expected is None or int(expected) == verdict["exit_code"]:
                matched += 1
            results.append(verdict)
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    except Exception as exc:
        print(f"Error running unified release gate: {exc}", file=sys.stderr)
        return 1

    payload = {
        "cases_evaluated": len(results),
        "matched_expected": matched,
        "elapsed_ms": elapsed_ms,
        "results": results,
    }
    print(json.dumps(payload, indent=2))
    return 0 if matched == len(results) else 2


if __name__ == "__main__":
    raise SystemExit(main())
