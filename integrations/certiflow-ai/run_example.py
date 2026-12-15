#!/usr/bin/env python3
"""End-to-end fixture runner calling certiflow-ai /api/health, /api/verify, and /api/export."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def _import_adapter():
    import importlib.util

    spec = importlib.util.spec_from_file_location("certiflow_adapter", HERE / "adapter.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Gov/Compliance + Cloud Preflight E2E check")
    parser.add_argument("--url", default=os.environ.get("CERTIFLOW_URL", ""), help="certiflow-ai HTTP base URL")
    args = parser.parse_args()

    base_url = (args.url or "").strip().rstrip("/")
    if not base_url:
        print("Error: set CERTIFLOW_URL or pass --url=http://127.0.0.1:<port>", file=sys.stderr)
        return 1

    adapter = _import_adapter()
    fx = json.loads((HERE / "fixtures" / "compliance_preflight_cases.json").read_text(encoding="utf-8"))
    client = adapter.CertiFlowHttpClient(base_url)
    health = client.check_health()
    report = adapter.evaluate_governed_workspace(
        fx["clean_workspace"],
        fx["packs"],
        fx["controls"],
        client=client,
        framework_id=fx["framework_id"],
        min_compliance_score=fx["min_compliance_score"],
    )
    print(
        json.dumps(
            {
                "health_status": health["status"],
                "workspace_score": report["workspace_score"],
                "framework_score": report["framework_score"],
                "allowed": report["allowed"],
                "exit_code": report["exit_code"],
            },
            indent=2,
        )
    )
    return int(report["exit_code"])


if __name__ == "__main__":
    raise SystemExit(main())
