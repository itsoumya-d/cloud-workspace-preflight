"""Integration tests for the document-control-api approval adapter."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
ADAPTER_DIR = REPO_ROOT / "integrations" / "document-control-api"
FIXTURE_PATH = ADAPTER_DIR / "fixtures" / "approval_cases.json"


def _load_adapter():
    spec = importlib.util.spec_from_file_location("document_control_api_adapter", ADAPTER_DIR / "adapter.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _load_cases():
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))["cases"]


def test_normal_batch_matches_all_expected_decisions() -> None:
    mod = _load_adapter()
    cases = _load_cases()
    by_doc = {c["document_id"]: c["approval_response"] for c in cases}

    summary = mod.run_release_batch(cases, fetcher=lambda doc_id: by_doc[doc_id])
    assert summary["rows_in"] == 6
    assert summary["workspace_only_matched"] == 3
    assert summary["combined_matched"] == 6
    assert summary["allowed"] == 1
    assert summary["blocked"] == 5
    assert summary["conservation_ok"] is True


def test_empty_cases_rejected() -> None:
    mod = _load_adapter()
    with pytest.raises(mod.DocumentControlAdapterError, match="at least one case"):
        mod.run_release_batch([], fetcher=lambda _: {"approvable": True})


def test_malformed_approval_payload_rejected() -> None:
    mod = _load_adapter()
    case = _load_cases()[0]
    with pytest.raises(mod.DocumentControlAdapterError, match="boolean 'approvable'"):
        mod.evaluate_release_gate(case, fetcher=lambda _: {"document_id": "doc-kb-101"})


def test_boundary_min_score_threshold() -> None:
    mod = _load_adapter()
    case = _load_cases()[0]
    res_pass = mod.evaluate_release_gate(case, fetcher=lambda _: {"approvable": True, "reasons": []}, min_score=100)
    assert res_pass["decision"] == "ALLOW"
    assert res_pass["workspace_score"] == 100

    res_bad = mod.evaluate_release_gate(case, fetcher=lambda _: {"approvable": True, "reasons": []}, min_score=100)
    broken = dict(case)
    broken["workspace_spec"] = dict(case["workspace_spec"], eval_dataset_gate_enabled=False)
    res_edge_pass = mod.evaluate_release_gate(broken, fetcher=lambda _: {"approvable": True, "reasons": []}, min_score=85)
    assert res_edge_pass["decision"] == "ALLOW"
    res_edge_block = mod.evaluate_release_gate(broken, fetcher=lambda _: {"approvable": True, "reasons": []}, min_score=86)
    assert res_edge_block["decision"] == "BLOCK"
    assert res_bad["workspace_passed"] is True


def test_unreachable_api_raises_clear_error() -> None:
    mod = _load_adapter()
    with pytest.raises(mod.DocumentControlAdapterError, match="Failed to query"):
        mod.fetch_document_approval("doc-1", base_url="http://127.0.0.1:1", timeout=0.5, token="super-secret-token")


def test_conservation_invariant_and_no_secret_leak() -> None:
    mod = _load_adapter()
    with pytest.raises(mod.DocumentControlAdapterError) as exc_info:
        mod.fetch_document_approval("doc-1", base_url="http://127.0.0.1:1", timeout=0.5, token="tok_secret_xyz")
    assert "tok_secret_xyz" not in str(exc_info.value)

    cases = _load_cases()
    by_doc = {c["document_id"]: c["approval_response"] for c in cases}
    summary = mod.run_release_batch(cases, fetcher=lambda doc_id: by_doc[doc_id])
    assert summary["rows_in"] == summary["allowed"] + summary["blocked"]


def test_cli_example_runs_end_to_end() -> None:
    proc = subprocess.run(
        [sys.executable, str(ADAPTER_DIR / "run_example.py"), "--use-fixture-runner"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["workspace_only_matched"] == 3
    assert payload["combined_matched"] == 6
    assert payload["conservation_ok"] is True
