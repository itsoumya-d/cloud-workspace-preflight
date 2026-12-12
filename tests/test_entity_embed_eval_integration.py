"""Integration tests combining cloud-workspace-preflight with entity-embed-eval."""
from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
INTEGRATION_DIR = ROOT / "integrations" / "entity-embed-eval"
FIXTURE_PATH = INTEGRATION_DIR / "fixtures" / "search_preflight_cases.json"
RUN_EXAMPLE_PATH = INTEGRATION_DIR / "run_example.py"

_STUB_CLI = """import argparse, json
from pathlib import Path
p = argparse.ArgumentParser()
sub = p.add_subparsers(dest="command", required=True)
pb = sub.add_parser("benchmark")
pb.add_argument("--input", required=True)
pb.add_argument("--threshold", type=float, default=0.35)
pb.add_argument("--dim", type=int, default=64)
args = p.parse_args()
raw = json.loads(Path(args.input).read_text(encoding="utf-8"))
tp = fp = fn = 0
for row in raw:
    a = set(row["entity_a"]["text"].lower().split())
    b = set(row["entity_b"]["text"].lower().split())
    sim = len(a & b) / float(max(len(a | b), 1))
    pred = sim >= args.threshold
    rel = bool(row["is_relevant"])
    if pred and rel: tp += 1
    elif pred and not rel: fp += 1
    elif not pred and rel: fn += 1
prec = tp / float(tp + fp) if (tp + fp) else 0.0
rec = tp / float(tp + fn) if (tp + fn) else 0.0
f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
print(json.dumps({"total_pairs": len(raw), "tp": tp, "fp": fp, "fn": fn, "precision": round(prec, 4), "recall": round(rec, 4), "f1": round(f1, 4)}))
"""


def _load_adapter():
    spec = importlib.util.spec_from_file_location("entity_embed_adapter", INTEGRATION_DIR / "adapter.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _ensure_embed_cli(tmp_path: Path) -> Path:
    env_dir = os.environ.get("ENTITY_EMBED_EVAL_DIR")
    for cand in (Path(env_dir) if env_dir else None, ROOT.parent / "entity-embed-eval", ROOT.parent / "ref" / "entity-embed-eval"):
        if cand is not None and (cand / "entity_embed_eval" / "cli.py").is_file():
            return cand
    pkg = tmp_path / "entity_embed_eval"
    pkg.mkdir(parents=True, exist_ok=True)
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "cli.py").write_text(_STUB_CLI, encoding="utf-8")
    return tmp_path


def test_1_normal_combined_cases_and_example_cli(tmp_path: Path) -> None:
    embed_dir = _ensure_embed_cli(tmp_path)
    mod = _load_adapter()
    cases = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))["cases"]
    r0 = mod.evaluate_combined_preflight_search(cases[0], embed_dir=embed_dir)
    assert r0["workspace_passed"] is True and r0["retrieval_passed"] is True and r0["exit_code"] == 0
    r1 = mod.evaluate_combined_preflight_search(cases[1], embed_dir=embed_dir)
    assert r1["workspace_passed"] is True and r1["retrieval_passed"] is False and r1["exit_code"] == 2
    r2 = mod.evaluate_combined_preflight_search(cases[2], embed_dir=embed_dir)
    assert r2["workspace_passed"] is False and r2["retrieval_passed"] is True and r2["exit_code"] == 2

    proc = subprocess.run([sys.executable, str(RUN_EXAMPLE_PATH), "--entity-embed-eval-dir", str(embed_dir)], cwd=str(ROOT), capture_output=True, text=True, check=False)
    assert proc.returncode == 0
    summary = json.loads(proc.stdout)
    assert summary["cases_evaluated"] == 3 and summary["matched_expected"] == 3 and summary["workspace_only_matched"] == 2


def test_2_empty_case_or_empty_pairs_rejected(tmp_path: Path) -> None:
    embed_dir = _ensure_embed_cli(tmp_path)
    mod = _load_adapter()
    with pytest.raises(mod.EntityEmbedAdapterError):
        mod.evaluate_combined_preflight_search({}, embed_dir=embed_dir)
    base = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))["cases"][0]
    with pytest.raises(mod.EntityEmbedAdapterError):
        mod.evaluate_combined_preflight_search({**base, "relevance_pairs": []}, embed_dir=embed_dir)


def test_3_malformed_pair_or_manifest_rejected(tmp_path: Path) -> None:
    embed_dir = _ensure_embed_cli(tmp_path)
    mod = _load_adapter()
    base = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))["cases"][0]
    with pytest.raises(mod.EntityEmbedAdapterError):
        mod.evaluate_combined_preflight_search({**base, "relevance_pairs": "not-a-list"}, embed_dir=embed_dir)
    with pytest.raises(mod.EntityEmbedAdapterError):
        mod.evaluate_combined_preflight_search({**base, "relevance_pairs": [{"bad": 1}]}, embed_dir=embed_dir)


def test_4_boundary_recall_threshold_pass_vs_block(tmp_path: Path) -> None:
    embed_dir = _ensure_embed_cli(tmp_path)
    mod = _load_adapter()
    base = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))["cases"][0]
    ok = mod.evaluate_combined_preflight_search({**base, "min_recall": 1.0, "min_f1": 1.0}, embed_dir=embed_dir)
    assert ok["exit_code"] == 0
    blocked = mod.evaluate_combined_preflight_search({**base, "min_recall": 1.01, "min_f1": 0.8}, embed_dir=embed_dir)
    assert blocked["exit_code"] == 2


def test_5_dependency_failure_missing_dir_or_bad_cli_output(tmp_path: Path) -> None:
    mod = _load_adapter()
    base = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))["cases"][0]
    with pytest.raises(mod.EntityEmbedAdapterError):
        mod.evaluate_combined_preflight_search(base, embed_dir=tmp_path / "missing")
    bad = tmp_path / "broken_repo"
    (bad / "entity_embed_eval").mkdir(parents=True)
    (bad / "entity_embed_eval" / "cli.py").write_text("import sys; print('not-json'); sys.exit(2)", encoding="utf-8")
    with pytest.raises(mod.EntityEmbedAdapterError):
        mod.evaluate_combined_preflight_search(base, embed_dir=bad)


def test_6_property_invariant_neither_tool_alone_overrides_failure(tmp_path: Path) -> None:
    embed_dir = _ensure_embed_cli(tmp_path)
    mod = _load_adapter()
    cases = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))["cases"]
    for case in cases:
        res = mod.evaluate_combined_preflight_search(case, embed_dir=embed_dir)
        assert res["combined_passed"] == (res["workspace_passed"] and res["retrieval_passed"])
        assert res["exit_code"] == (0 if res["combined_passed"] else 2)
