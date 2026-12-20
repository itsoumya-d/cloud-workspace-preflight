"""Integration tests for cloud-workspace-preflight + survey-analytics-privacy-runtime."""

from __future__ import annotations

import json
from importlib import import_module
from pathlib import Path
from typing import Any

import pytest

adapter = import_module("integrations.survey-analytics-privacy-runtime.adapter")
PrivacyRuntimeAdapterError = adapter.PrivacyRuntimeAdapterError
audit_workspace_with_privacy = adapter.audit_workspace_with_privacy
evaluate_privacy_batch = adapter.evaluate_privacy_batch

REPO_ROOT = Path(__file__).resolve().parents[1]
SIBLING_RUNTIME = REPO_ROOT.parent / "survey-analytics-privacy-runtime"


def _load_cases() -> list[dict[str, Any]]:
    return json.loads(adapter.DEFAULT_EVAL_CASES.read_text(encoding="utf-8"))


def test_eval_cases_improve_accuracy_over_infra_only():
    summary = evaluate_privacy_batch(_load_cases())
    assert summary["rows_in"] == 12
    assert summary["combined_matched"] == 12
    assert summary["infra_only_matched"] == 7
    assert summary["rows_out"] == 4
    assert summary["rows_rejected"] == 8


def test_blocks_k_anonymity_violation_with_source_url():
    cases = {c["case_id"]: c for c in _load_cases()}
    outcome = audit_workspace_with_privacy(cases["p08-fail-k-anonymity-5"])
    assert outcome["infra_passed"] is True
    assert outcome["decision"] == "block"
    assert outcome["privacy_violations"][0]["rule_id"] == "in-abdm-k-anonymity"
    assert "abdm.gov.in" in outcome["privacy_violations"][0]["source_url"]


def test_blocks_short_log_retention_and_null_retention():
    cases = {c["case_id"]: c for c in _load_cases()}
    for cid in ("p10-fail-log-retention-90d", "p12-fail-missing-retention"):
        outcome = audit_workspace_with_privacy(cases[cid])
        assert outcome["decision"] == "block"
        assert outcome["privacy_violations"][0]["rule_id"] == "in-cert-log-retention-days"


def test_blocks_minors_without_parental_consent():
    cases = {c["case_id"]: c for c in _load_cases()}
    outcome = audit_workspace_with_privacy(cases["p11-fail-minors-no-consent"])
    assert outcome["decision"] == "block"
    assert outcome["privacy_violations"][0]["rule_id"] == "in-dpdp-minor-age-threshold"
    assert "meity.gov.in" in outcome["privacy_violations"][0]["source_url"]


def test_blocks_infra_failure_even_when_privacy_passes():
    cases = {c["case_id"]: c for c in _load_cases()}
    outcome = audit_workspace_with_privacy(cases["p05-fail-infra-wildcard-iam"])
    assert outcome["infra_passed"] is False
    assert outcome["privacy_violations"] == []
    assert outcome["decision"] == "block"


def test_reads_threshold_from_pack_data_not_hardcoded(tmp_path):
    pack_file = tmp_path / "data" / "packs" / "in" / "rules.json"
    pack_file.parent.mkdir(parents=True)
    pack_file.write_text(
        json.dumps(
            {
                "country": "in",
                "name": "India Test",
                "rules": [
                    {
                        "id": "custom-k",
                        "metric": "k_anonymity",
                        "threshold": 20,
                        "source_url": "https://abdm.gov.in/home/ndhm_policy",
                        "checked_on": "2026-11-28",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    case = _load_cases()[0]  # cohort_k=12 passes default k=10, must block at k=20
    outcome = audit_workspace_with_privacy(case, runtime_dir=tmp_path)
    assert outcome["decision"] == "block"
    assert outcome["privacy_violations"][0]["rule_id"] == "custom-k"


def test_row_conservation_and_idempotency():
    cases = _load_cases()
    first = evaluate_privacy_batch(cases)
    second = evaluate_privacy_batch(cases)
    assert first["rows_in"] == first["rows_out"] + first["rows_rejected"]
    assert first["results"] == second["results"]
    assert first["elapsed_ms"] >= 0.0


def test_rejects_empty_cases_missing_dir_and_malformed_pack(tmp_path):
    with pytest.raises(PrivacyRuntimeAdapterError, match="non-empty"):
        evaluate_privacy_batch([])
    with pytest.raises(PrivacyRuntimeAdapterError, match="Could not find"):
        audit_workspace_with_privacy(_load_cases()[0], runtime_dir=tmp_path / "missing")
    bad_pack = tmp_path / "data" / "packs" / "in" / "rules.json"
    bad_pack.parent.mkdir(parents=True)
    bad_pack.write_text("{not-json", encoding="utf-8")
    with pytest.raises(PrivacyRuntimeAdapterError, match="malformed"):
        audit_workspace_with_privacy(_load_cases()[0], runtime_dir=tmp_path)


@pytest.mark.skipif(
    not (SIBLING_RUNTIME / "data" / "packs" / "in" / "rules.json").is_file(),
    reason="sibling survey-analytics-privacy-runtime checkout not present",
)
def test_live_sibling_checkout_end_to_end():
    summary = evaluate_privacy_batch(_load_cases(), runtime_dir=SIBLING_RUNTIME)
    assert summary["rows_in"] == 12
    assert summary["rows_out"] == 4
    assert summary["rows_rejected"] == 8
    assert summary["combined_matched"] == 12
    assert any(w.startswith("stale:") for r in summary["results"] for w in r["warnings"])
