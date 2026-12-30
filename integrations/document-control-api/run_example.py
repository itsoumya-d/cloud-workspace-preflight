#!/usr/bin/env python3
"""Runnable end-to-end example combining cloud-workspace-preflight with document-control-api."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Optional, Sequence

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Gate conversational-AI releases on workspace rules and document approvals.")
    parser.add_argument("--fixtures", default=str(HERE / "fixtures" / "approval_cases.json"), help="Path to cases JSON.")
    parser.add_argument("--api-base-url", default=None, help="Live document-control-api base URL.")
    parser.add_argument("--use-fixture-runner", action="store_true", help="Use fixture approval_response payloads offline.")
    args = parser.parse_args(argv)

    fixtures_path = Path(args.fixtures)
    raw = json.loads(fixtures_path.read_text(encoding="utf-8"))
    cases = raw.get("cases", [])

    # Import via importlib because directory name contains hyphens
    import importlib.util

    spec = importlib.util.spec_from_file_location("dca_adapter", HERE / "adapter.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    fetcher = None
    if args.use_fixture_runner or not args.api_base_url:
        by_doc = {str(c["document_id"]): c["approval_response"] for c in cases}
        fetcher = lambda doc_id: by_doc[doc_id]

    try:
        summary = mod.run_release_batch(cases, fetcher=fetcher, base_url=args.api_base_url)
    except mod.DocumentControlAdapterError as exc:
        print(f"error ({exc.code}): {exc}", file=sys.stderr)
        return 2

    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
