"""Runnable CLI combining cloud-workspace-preflight with aeo_geo rule packs."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from integrations.aeo_geo.adapter import DEFAULT_EVAL_CASES, evaluate_aeo_geo_suite, evaluate_governed_workspace


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate workspace infra alongside aeo_geo rules.")
    parser.add_argument("--eval", action="store_true", help="Run the 12-case before/after suite")
    parser.add_argument("--aeo-geo-dir", default=None, help="Path to aeo_geo repository")
    args = parser.parse_args(argv)

    if args.eval:
        print(json.dumps(evaluate_aeo_geo_suite(DEFAULT_EVAL_CASES, aeo_dir=args.aeo_geo_dir), indent=2))
        return 0

    cases = json.loads(DEFAULT_EVAL_CASES.read_text(encoding="utf-8"))
    sample = evaluate_governed_workspace(cases[0]["manifest"], cases[0]["compliance"], aeo_dir=args.aeo_geo_dir)
    print(json.dumps(sample, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
