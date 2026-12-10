"""Integration tests combining cloud-workspace-preflight with surface-karya."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from cloud_preflight import PreflightConfigError

ROOT = Path(__file__).resolve().parent.parent
INTEGRATION_DIR = ROOT / "integrations" / "surface-karya"
FIXTURE_PATH = INTEGRATION_DIR / "fixtures" / "rollout_cases.json"
RUN_EXAMPLE_PATH = INTEGRATION_DIR / "run_example.py"

_STUB_CLI = """import argparse, json
from pathlib import Path
p = argparse.ArgumentParser()
sub = p.add_subparsers(dest="command", required=True)
pv = sub.add_parser("verify")
pv.add_argument("input_file")
args = p.parse_args()
raw = json.loads(Path(args.input_file).read_text(encoding="utf-8"))
findings = []
if not all(k in raw for k in ("surface_id", "component_type", "props", "status")):
    findings.append({"check": "required_envelope"})
title = raw.get("title", "")
if not isinstance(title, str) or not title.strip() or "\\x00" in title or "\\\\x00" in title:
    findings.append({"check": "title_formatting"})
if raw.get("component_type") not in ("button", "card", "form", "modal", "table", "input", "chart"):
    findings.append({"check": "component_type_valid"})
conf = raw.get("confidence_score")
if not isinstance(conf, (int, float)) or conf < 0.0 or conf > 1.0:
    findings.append({"check": "confidence_score_bounds"})
props = raw.get("props")
if not isinstance(props, dict) or any(k in props for k in ("__proto__", "constructor", "prototype")):
    findings.append({"check": "props_integrity"})
score = 100 - 20 * len(findings)
passed = score >= 80
print(json.dumps({"passed": passed, "score": score, "findings": findings}))
raise SystemExit(0 if passed else 1)
"""


def _load_adapter():
    spec = importlib.util.spec_from_file_location("surface_karya_adapter", INTEGRATION_DIR / "adapter.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _ensure_surface_karya_cli(tmp_path: Path) -> Path:
    env_dir = os.environ.get("SURFACE_KARYA_DIR")
    for cand in (Path(env_dir) if env_dir else None, ROOT.parent / "ref" / "surface-karya", ROOT.parent / "surface-karya"):
        if cand is not None and (cand / "surface_karya" / "cli.py").is_file():
            return cand
    pkg = tmp_path / "surface_karya"
    pkg.mkdir(parents=True, exist_ok=True)
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "cli.py").write_text(_STUB_CLI, encoding="utf-8")
    return tmp_path


def test_normal_hardened_and_blocked_rollout_fixtures(tmp_path: Path) -> None:
    surface_dir = _ensure_surface_karya_cli(tmp_path)
    mod = _load_adapter()
    cases = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))["cases"]
    res_ok = mod.evaluate_combined_rollout(cases[0], surface_dir=surface_dir)
    assert res_ok["workspace_passed"] is True and res_ok["workspace_score"] == 100
    assert res_ok["surface_passed"] is True and res_ok["surface_score"] == 100
    assert res_ok["combined_passed"] is True and res_ok["exit_code"] == 0
    res_bad = mod.evaluate_combined_rollout(cases[1], surface_dir=surface_dir)
    assert res_bad["workspace_passed"] is False and res_bad["surface_passed"] is False
    assert res_bad["combined_passed"] is False and res_bad["exit_code"] == 2
    proc = subprocess.run([sys.executable, str(RUN_EXAMPLE_PATH), "--surface-karya-dir", str(surface_dir)], cwd=str(ROOT), capture_output=True, text=True, check=False)
    assert proc.returncode == 0
    summary = json.loads(proc.stdout)
    assert summary["cases_evaluated"] == 2 and summary["matched_expected"] == 2


def test_empty_case_and_empty_surface_payload_rejected(tmp_path: Path) -> None:
    surface_dir = _ensure_surface_karya_cli(tmp_path)
    mod = _load_adapter()
    with pytest.raises(mod.SurfaceAdapterError):
        mod.evaluate_combined_rollout({}, surface_dir=surface_dir)
    with pytest.raises(mod.SurfaceAdapterError):
        mod.run_surface_verify_cli({}, surface_dir=surface_dir)


def test_malformed_workspace_manifest_rejected(tmp_path: Path) -> None:
    surface_dir = _ensure_surface_karya_cli(tmp_path)
    mod = _load_adapter()
    with pytest.raises(mod.SurfaceAdapterError):
        mod.evaluate_combined_rollout({"case_id": "missing-surface"}, surface_dir=surface_dir)
    with pytest.raises(PreflightConfigError):
        mod.evaluate_combined_rollout({"case_id": "bad-ws", "workspace_manifest": {}, "surface_payload": {"surface_id": "x"}}, surface_dir=surface_dir)


def test_boundary_surface_violation_blocks_clean_workspace(tmp_path: Path) -> None:
    surface_dir = _ensure_surface_karya_cli(tmp_path)
    mod = _load_adapter()
    base = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))["cases"][0]
    bad_surface_case: dict[str, Any] = {
        **base,
        "case_id": "clean-ws-bad-surface",
        "surface_payload": {
            "surface_id": "checkout-summary",
            "component_type": "unknown-widget",
            "title": "   ",
            "confidence_score": 1.05,
            "status": "ready",
            "props": {"__proto__": {"admin": True}},
        },
    }
    res = mod.evaluate_combined_rollout(bad_surface_case, surface_dir=surface_dir)
    assert res["workspace_passed"] is True and res["surface_passed"] is False
    assert res["surface_exit_code"] == 1 and res["combined_passed"] is False and res["exit_code"] == 2


def test_missing_surface_dir_and_broken_cli_fail_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _load_adapter()
    monkeypatch.delenv("SURFACE_KARYA_DIR", raising=False)
    missing = tmp_path / "does-not-exist"
    with pytest.raises(mod.SurfaceAdapterError) as exc_info:
        mod.resolve_surface_karya_dir(missing)
    assert "--surface-karya-dir" in str(exc_info.value)
    proc = subprocess.run([sys.executable, str(RUN_EXAMPLE_PATH), "--surface-karya-dir", str(missing)], cwd=str(ROOT), capture_output=True, text=True, check=False)
    assert proc.returncode == 1 and "--surface-karya-dir" in proc.stderr
    broken = tmp_path / "broken_surface"
    pkg = broken / "surface_karya"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "cli.py").write_text("print('not-json'); raise SystemExit(2)\n", encoding="utf-8")
    with pytest.raises(mod.SurfaceAdapterError):
        mod.run_surface_verify_cli({"surface_id": "s1"}, surface_dir=broken)


def test_invariant_determinism_and_gate_conjunction(tmp_path: Path) -> None:
    surface_dir = _ensure_surface_karya_cli(tmp_path)
    mod = _load_adapter()
    cases = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))["cases"]
    first = mod.evaluate_combined_rollout(cases[0], surface_dir=surface_dir)
    second = mod.evaluate_combined_rollout(cases[0], surface_dir=surface_dir)
    assert first == second
    assert first["combined_passed"] is (first["workspace_passed"] and first["surface_passed"])
    assert "surface_karya" not in sys.modules
