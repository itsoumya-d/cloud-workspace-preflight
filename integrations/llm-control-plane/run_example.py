#!/usr/bin/env python3
"""Runnable end-to-end fixture combining cloud-workspace-preflight with llm-control-plane CLI."""

from __future__ import annotations

import argparse
import importlib.util
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

_ADAPTER_PATH = Path(__file__).resolve().parent / "adapter.py"
_SPEC = importlib.util.spec_from_file_location("llm_control_plane_adapter", _ADAPTER_PATH)
assert _SPEC is not None and _SPEC.loader is not None
_MOD = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = _MOD
_SPEC.loader.exec_module(_MOD)
LlmControlPlaneCliClient = _MOD.LlmControlPlaneCliClient
evaluate_combined_compliance_suite = _MOD.evaluate_combined_compliance_suite

_CONTRACT_STUB = """#!/usr/bin/env python3
import argparse, json, sys
from pathlib import Path

p = argparse.ArgumentParser()
sub = p.add_subparsers(dest="cmd", required=True)
sub.add_parser("health")
vp = sub.add_parser("verify")
vp.add_argument("--input", required=True)
args = p.parse_args()

if args.cmd == "health":
    print(json.dumps({"status": "healthy", "audit_chain_valid": True, "providers": ["openai"]}))
    sys.exit(0)

d = json.loads(Path(args.input).read_text(encoding="utf-8"))
req = {"text", "provider", "model", "usage", "cost_usd", "latency_ms", "trace_id", "audit_seq"}
score = 0
if req.issubset(d.keys()):
    score += 20
if isinstance(d.get("trace_id"), str) and d["trace_id"].strip() and d["trace_id"] == d["trace_id"].strip():
    score += 10
u = d.get("usage") if isinstance(d.get("usage"), dict) else {}
pt, ct, tt = u.get("prompt_tokens", -1), u.get("completion_tokens", -1), u.get("total_tokens", -1)
if min(pt, ct) >= 0 and tt == pt + ct:
    score += 20
if isinstance(d.get("cost_usd"), (int, float)) and d["cost_usd"] >= 0 and isinstance(d.get("latency_ms"), (int, float)) and d["latency_ms"] >= 0:
    score += 20
if isinstance(d.get("text"), str) and d["text"].strip() and isinstance(d.get("provider"), str) and d["provider"].strip():
    score += 30
passed = score >= 80
print(json.dumps({"score": score, "threshold": 80, "passed": passed}))
sys.exit(0 if passed else 2)
"""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run combined cloud-workspace-preflight + llm-control-plane compliance eval."
    )
    parser.add_argument(
        "--llm-control-plane-dir",
        default="",
        help="Optional local path to llm-control-plane repo; runs contract CLI stub if omitted.",
    )
    parser.add_argument(
        "--fixture",
        default=str(Path(__file__).resolve().parent / "fixtures" / "combined_eval.json"),
        help="Path to combined eval JSON fixture.",
    )
    parser.add_argument("--eval", action="store_true", help="Print JSON benchmark summary.")
    args = parser.parse_args(argv)

    fixture = json.loads(Path(args.fixture).read_text(encoding="utf-8"))
    if args.llm_control_plane_dir:
        client = LlmControlPlaneCliClient(
            (sys.executable, "-m", "llm_control_plane.cli"),
            cwd=args.llm_control_plane_dir,
        )
        summary = evaluate_combined_compliance_suite(fixture, client)
        print(json.dumps({k: v for k, v in summary.items() if k != "results"}, indent=2))
        return 0

    with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False, encoding="utf-8") as tmp:
        tmp.write(_CONTRACT_STUB)
        stub_path = tmp.name
    try:
        client = LlmControlPlaneCliClient((sys.executable, stub_path))
        summary = evaluate_combined_compliance_suite(fixture, client)
        print(json.dumps({k: v for k, v in summary.items() if k != "results"}, indent=2))
    finally:
        Path(stub_path).unlink(missing_ok=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
