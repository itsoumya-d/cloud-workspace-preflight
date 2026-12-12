"""End-to-end runner combining cloud-workspace-preflight and entity-embed-eval."""
from __future__ import annotations

import argparse
import importlib.util
import json
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_CASES = HERE / "fixtures" / "search_preflight_cases.json"


def _load_adapter():
    spec = importlib.util.spec_from_file_location("entity_embed_adapter", HERE / "adapter.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run combined workspace preflight + semantic retrieval quality checks.")
    parser.add_argument("--cases", type=Path, default=DEFAULT_CASES)
    parser.add_argument("--entity-embed-eval-dir", type=Path, default=None)
    args = parser.parse_args(argv)

    if not args.cases.is_file():
        print(f"Error: fixture file not found: {args.cases}", file=sys.stderr)
        return 1

    adapter = _load_adapter()
    try:
        cases = json.loads(args.cases.read_text(encoding="utf-8")).get("cases")
        if not isinstance(cases, list) or not cases:
            print("Error: fixture JSON must include a non-empty 'cases' array", file=sys.stderr)
            return 1
        t0 = time.perf_counter()
        results = []
        matched = 0
        ws_only_matched = 0
        for c in cases:
            verdict = adapter.evaluate_combined_preflight_search(c, embed_dir=args.entity_embed_eval_dir)
            exp = int(c.get("expected_exit", 0))
            if verdict["exit_code"] == exp:
                matched += 1
            if (0 if verdict["workspace_passed"] else 2) == exp:
                ws_only_matched += 1
            results.append(verdict)
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print(json.dumps({"cases_evaluated": len(results), "matched_expected": matched, "workspace_only_matched": ws_only_matched, "elapsed_ms": elapsed_ms, "results": results}, indent=2))
    return 0 if matched == len(results) else 2


if __name__ == "__main__":
    raise SystemExit(main())
