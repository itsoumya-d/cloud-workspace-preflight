"""Integration tests bridging cloud-workspace-preflight with aeo_geo public rule packs."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from integrations.aeo_geo import (
    AeoGeoAdapterError,
    evaluate_aeo_geo_suite,
    evaluate_governed_workspace,
    load_aeo_pack_and_watch,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def _healthy_manifest() -> dict:
    return {
        "iam_actions": ["s3:GetObject"],
        "ebs_encrypted": True,
        "imdsv2_required": True,
        "ingress_cidrs": ["10.0.0.0/8"],
        "cpu_limit_millicores": 500,
        "run_as_non_root": True,
        "model_proxy_auth_required": True,
    }


def _healthy_compliance() -> dict:
    return {
        "has_dpo": True,
        "has_privacy_policy": True,
        "has_collection_notice": True,
        "sells_online": True,
        "gst_inclusive_prices": True,
        "breach_sla_hours": 24,
        "affected_individuals": 600,
    }


def test_normal_governed_workspace_and_cli() -> None:
    res = evaluate_governed_workspace(_healthy_manifest(), _healthy_compliance(), country="sg")
    assert res["passed"] is True
    assert res["compliance_failures"] == []
    assert res["stale_warnings"] == []

    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "integrations" / "aeo_geo" / "run_example.py"), "--eval"],
        capture_output=True,
        text=True,
        check=True,
    )
    out = json.loads(proc.stdout)
    assert out["combined_matched"] == 12


def test_empty_inputs_rejected() -> None:
    with pytest.raises(AeoGeoAdapterError, match="manifest"):
        evaluate_governed_workspace({}, _healthy_compliance(), country="sg")
    with pytest.raises(AeoGeoAdapterError, match="country"):
        evaluate_governed_workspace(_healthy_manifest(), _healthy_compliance(), country="  ")
    with pytest.raises(AeoGeoAdapterError, match="compliance"):
        evaluate_governed_workspace(_healthy_manifest(), {}, country="sg")


def test_malformed_rules_json_rejected(tmp_path: Path) -> None:
    sg_dir = tmp_path / "packs" / "sg"
    sg_dir.mkdir(parents=True)
    (sg_dir / "rules.json").write_text("{not valid json", encoding="utf-8")
    with pytest.raises(AeoGeoAdapterError, match="malformed"):
        load_aeo_pack_and_watch("sg", aeo_dir=tmp_path)


def test_boundary_breach_72h_gst_and_stale_watch(tmp_path: Path) -> None:
    at_edge = _healthy_compliance()
    at_edge["breach_sla_hours"] = 72
    at_edge["affected_individuals"] = 500
    assert evaluate_governed_workspace(_healthy_manifest(), at_edge, country="sg")["passed"] is True

    over = dict(at_edge)
    over["breach_sla_hours"] = 73
    rep_over = evaluate_governed_workspace(_healthy_manifest(), over, country="sg")
    assert rep_over["passed"] is False
    assert any(f["rule_id"] == "SG-PDPA-26D-BREACH-72H" for f in rep_over["compliance_failures"])

    gst_bad = _healthy_compliance()
    gst_bad["sells_online"] = True
    gst_bad["gst_inclusive_prices"] = False
    rep_gst = evaluate_governed_workspace(_healthy_manifest(), gst_bad, country="sg")
    assert rep_gst["passed"] is False
    assert any(f["rule_id"] == "SG-IRAS-GST-PRICE-DISPLAY" for f in rep_gst["compliance_failures"])

    # Stale source fixture triggers explicit stale_warnings when watch date exceeds rules_as_of
    pack_dir = tmp_path / "packs" / "sg"
    watch_dir = tmp_path / "watch"
    pack_dir.mkdir(parents=True)
    watch_dir.mkdir(parents=True)
    src_pack = REPO_ROOT / "integrations/aeo_geo/fixtures/aeo_geo_checkout/packs/sg/rules.json"
    (pack_dir / "rules.json").write_text(src_pack.read_text(encoding="utf-8"), encoding="utf-8")
    (watch_dir / "latest.json").write_text(
        json.dumps({"checked_on": "2026-12-16", "sources": {"https://www.pdpc.gov.sg/data-protection-obligations": {"country": "sg", "rule_ids": ["SG-PDPA-ACCOUNTABILITY-DPO"], "last_changed_on": "2026-12-16", "status": "ok"}}}),
        encoding="utf-8",
    )
    stale_rep = evaluate_governed_workspace(_healthy_manifest(), _healthy_compliance(), country="sg", aeo_dir=tmp_path)
    assert len(stale_rep["stale_warnings"]) == 1


def test_missing_aeo_geo_directory_raises(tmp_path: Path) -> None:
    with pytest.raises(AeoGeoAdapterError, match="Could not find aeo_geo"):
        evaluate_governed_workspace(_healthy_manifest(), _healthy_compliance(), aeo_dir=tmp_path / "missing")


def test_eval_suite_improves_baseline_7_to_12() -> None:
    r1 = evaluate_aeo_geo_suite()
    r2 = evaluate_aeo_geo_suite()
    assert r1 == r2
    assert r1["total"] == 12
    assert r1["baseline_matched"] == 7
    assert r1["combined_matched"] == 12
