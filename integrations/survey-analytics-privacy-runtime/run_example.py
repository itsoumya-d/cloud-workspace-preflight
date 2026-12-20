"""End-to-end example combining cloud-workspace-preflight with survey-analytics-privacy-runtime."""

from __future__ import annotations

import argparse
import json
import sys
from importlib import import_module
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

adapter = import_module("integrations.survey-analytics-privacy-runtime.adapter")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Audit cloud workspaces against infra preflight and privacy-runtime packs."
    )
    parser.add_argument("--eval", action="store_true", help="Run the 12-case eval fixture.")
    parser.add_argument("--runtime-dir", default=None, help="Path to survey-analytics-privacy-runtime checkout.")
    args = parser.parse_args()

    cases = json.loads(adapter.DEFAULT_EVAL_CASES.read_text(encoding="utf-8"))
    summary = adapter.evaluate_privacy_batch(cases, runtime_dir=args.runtime_dir)
    print(
        f"privacy_preflight_eval rows_in={summary['rows_in']} "
        f"rows_out={summary['rows_out']} rows_rejected={summary['rows_rejected']} "
        f"elapsed_ms={summary['elapsed_ms']} "
        f"before={summary['infra_only_matched']}/{summary['rows_in']} "
        f"after={summary['combined_matched']}/{summary['rows_in']}"
    )
    for row in summary["results"]:
        priv = ",".join(v["rule_id"] for v in row["privacy_violations"]) or "none"
        warn = ",".join(row["warnings"]) or "none"
        print(
            f"  {row['case_id']}: decision={row['decision']:5s} "
            f"infra_passed={str(row['infra_passed']):5s} privacy={priv} warnings={warn}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
