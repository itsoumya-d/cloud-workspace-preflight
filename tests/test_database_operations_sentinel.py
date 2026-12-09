"""Integration tests combining cloud-workspace-preflight with database-operations-sentinel."""

from __future__ import annotations

import importlib.util, json, os, subprocess, sys
from pathlib import Path
from typing import Any

import pytest

from cloud_preflight import PreflightConfigError
from cloud_preflight.bench import HARDENED_GITOPS_BUNDLE

ROOT = Path(__file__).resolve().parent.parent
INTEGRATION_DIR = ROOT / "integrations" / "database-operations-sentinel"
FIXTURE_PATH = INTEGRATION_DIR / "fixtures" / "release_cases.json"
RUN_EXAMPLE_PATH = INTEGRATION_DIR / "run_example.py"

_STUB_CLI = """import argparse, json
from pathlib import Path
p = argparse.ArgumentParser(); p.add_argument("--manifest", required=True)
raw = json.loads(Path(p.parse_args().manifest).read_text(encoding="utf-8"))
if not raw.get("promise_id") or raw.get("engine") not in ("postgresql", "mssql"):
    print(json.dumps({"error": "invalid promise manifest", "exit_code": 1})); raise SystemExit(1)
findings = []
if raw.get("storage_gb", 0) < 10: findings.append({"control_id": "storage_minimum"})
if raw.get("environment") == "prod" and (raw.get("ha_replicas", 0) < 1 or not raw.get("fencing_enabled")):
    findings.append({"control_id": "prod_ha_quorum"})
if float(raw.get("max_rpo_seconds", 99.0)) > 5.0: findings.append({"control_id": "rpo_lag_bound"})
if raw.get("environment") == "prod" and (not raw.get("tls_enabled") or not raw.get("encryption_at_rest")):
    findings.append({"control_id": "transport_and_storage_encryption"})
if any("secret" in k.lower() or "key" in k.lower() for k in (raw.get("labels") or {})):
    findings.append({"control_id": "secret_hygiene", "reason": "[REDACTED]"})
ready = not findings
print(json.dumps({"promise_id": raw["promise_id"], "ready": ready, "exit_code": 0 if ready else 2, "checks_total": 6, "checks_passed": 6 - len(findings), "findings": findings}))
raise SystemExit(0 if ready else 2)
"""


def _load_adapter():
    spec = importlib.util.spec_from_file_location("db_sentinel_adapter", INTEGRATION_DIR / "adapter.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _ensure_sentinel_cli(tmp_path: Path) -> Path:
    env_dir = os.environ.get("SENTINEL_DIR")
    for cand in (Path(env_dir) if env_dir else None, ROOT.parent / "ref" / "database-operations-sentinel", ROOT.parent / "database-operations-sentinel"):
        if cand is not None and (cand / "sentinel" / "promise_preflight.py").is_file():
            return cand
    pkg = tmp_path / "sentinel"
    pkg.mkdir(parents=True, exist_ok=True)
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "promise_preflight.py").write_text(_STUB_CLI, encoding="utf-8")
    return tmp_path


def test_normal_hardened_and_blocked_release_fixtures(tmp_path: Path) -> None:
    sentinel_dir = _ensure_sentinel_cli(tmp_path)
    mod = _load_adapter()
    cases = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))["cases"]
    res_ok = mod.evaluate_combined_release(cases[0], sentinel_dir=sentinel_dir)
    assert res_ok["infra_passed"] is True and res_ok["infra_score"] == 100
    assert res_ok["sentinel_ready"] is True and res_ok["combined_passed"] is True and res_ok["exit_code"] == 0
    res_bad = mod.evaluate_combined_release(cases[1], sentinel_dir=sentinel_dir)
    assert res_bad["infra_passed"] is False and res_bad["sentinel_ready"] is False
    assert res_bad["combined_passed"] is False and res_bad["exit_code"] == 2
    proc = subprocess.run([sys.executable, str(RUN_EXAMPLE_PATH), "--sentinel-dir", str(sentinel_dir)], cwd=str(ROOT), capture_output=True, text=True, check=False)
    assert proc.returncode == 0
    summary = json.loads(proc.stdout)
    assert summary["cases_evaluated"] == 2 and summary["matched_expected"] == 2


def test_empty_and_malformed_release_cases_rejected(tmp_path: Path) -> None:
    sentinel_dir = _ensure_sentinel_cli(tmp_path)
    mod = _load_adapter()
    with pytest.raises(mod.SentinelAdapterError):
        mod.evaluate_combined_release({}, sentinel_dir=sentinel_dir)
    with pytest.raises(PreflightConfigError):
        mod.evaluate_combined_release({"case_id": "bad-infra", "infra_bundle": {}, "promise_manifest": {"promise_id": "x"}}, sentinel_dir=sentinel_dir)


def test_boundary_rpo_lag_and_missing_fencing_blocks_otherwise_clean_infra(tmp_path: Path) -> None:
    sentinel_dir = _ensure_sentinel_cli(tmp_path)
    mod = _load_adapter()
    clean_infra_bad_db: dict[str, Any] = {
        "case_id": "clean-infra-rpo-breach",
        "target_name": "clean-infra-bad-db",
        "infra_bundle": HARDENED_GITOPS_BUNDLE,
        "promise_manifest": {
            "promise_id": "db-rpo-breach", "engine": "postgresql", "environment": "prod",
            "country": "nz", "region": "ap-southeast-2", "storage_gb": 100, "ha_replicas": 1,
            "max_rpo_seconds": 5.5, "tls_enabled": True, "encryption_at_rest": True,
            "fencing_enabled": False, "labels": {},
        },
    }
    res = mod.evaluate_combined_release(clean_infra_bad_db, sentinel_dir=sentinel_dir)
    assert res["infra_passed"] is True and res["sentinel_ready"] is False
    assert res["sentinel_exit_code"] == 2 and res["combined_passed"] is False and res["exit_code"] == 2


def test_missing_sentinel_dir_raises_actionable_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _load_adapter()
    monkeypatch.delenv("SENTINEL_DIR", raising=False)
    missing = tmp_path / "does-not-exist"
    with pytest.raises(mod.SentinelAdapterError) as exc_info:
        mod.resolve_sentinel_dir(missing)
    assert "--sentinel-dir" in str(exc_info.value)
    proc = subprocess.run([sys.executable, str(RUN_EXAMPLE_PATH), "--sentinel-dir", str(missing)], cwd=str(ROOT), capture_output=True, text=True, check=False)
    assert proc.returncode == 1 and "--sentinel-dir" in proc.stderr


def test_invalid_sentinel_cli_output_and_exit_one_fail_closed(tmp_path: Path) -> None:
    mod = _load_adapter()
    broken_dir = tmp_path / "broken_sentinel"
    pkg = broken_dir / "sentinel"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "promise_preflight.py").write_text("print('not-json'); raise SystemExit(1)\n", encoding="utf-8")
    with pytest.raises(mod.SentinelAdapterError):
        mod.run_promise_cli({"promise_id": "p1"}, sentinel_dir=broken_dir)


def test_invariant_determinism_and_gate_conjunction(tmp_path: Path) -> None:
    sentinel_dir = _ensure_sentinel_cli(tmp_path)
    mod = _load_adapter()
    cases = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))["cases"]
    first = mod.evaluate_combined_release(cases[0], sentinel_dir=sentinel_dir)
    second = mod.evaluate_combined_release(cases[0], sentinel_dir=sentinel_dir)
    assert first == second
    assert first["combined_passed"] is (first["infra_passed"] and first["sentinel_ready"])
