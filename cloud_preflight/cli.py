"""CLI entrypoint for single-command cloud workspace preflight checks."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .preflight import PreflightConfigError, audit_workspace, load_workspace_spec


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cloud-workspace-preflight")
    sub = parser.add_subparsers(dest="command", required=True)
    audit_cmd = sub.add_parser("audit", help="Audit a workspace JSON manifest against rule packs")
    audit_cmd.add_argument("manifest", type=Path, help="Path to workspace manifest JSON")
    audit_cmd.add_argument("--pack", action="append", dest="packs", required=True, help="Rule pack name (aws, gcp, azure, k8s)")
    audit_cmd.add_argument("--min-score", type=int, default=80, help="Minimum passing compliance score (0-100)")
    audit_cmd.add_argument("--ledger", type=Path, default=None, help="Optional JSONL audit ledger path")

    args = parser.parse_args(argv)
    try:
        spec = load_workspace_spec(args.manifest)
        report = audit_workspace(
            spec,
            args.packs,
            target_name=args.manifest.name,
            min_score=args.min_score,
        )
    except PreflightConfigError as exc:
        print(json.dumps({"error": exc.code, "message": str(exc)}), file=sys.stderr)
        return 1

    payload = report.to_dict()
    print(json.dumps(payload, indent=2))
    if args.ledger is not None:
        args.ledger.parent.mkdir(parents=True, exist_ok=True)
        with args.ledger.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(payload) + "\n")
    return 0 if report.passed else 2


if __name__ == "__main__":
    raise SystemExit(main())
