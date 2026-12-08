"""Tests for multi-account AWS landing zone, Well-Architected, and SRE/DORA guardrails."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from cloud_preflight import (
    PreflightConfigError,
    audit_aws_landing_zone,
    extract_aws_landing_zone_spec,
)
from cloud_preflight.bench import (
    FLAWED_AWS_LANDING_ZONE_BUNDLE,
    HARDENED_AWS_LANDING_ZONE_BUNDLE,
    run_aws_landing_zone_benchmark,
)


def test_normal_hardened_aws_landing_zone_passes() -> None:
    report = audit_aws_landing_zone(HARDENED_AWS_LANDING_ZONE_BUNDLE, target_name="hardened-aws-lz")
    assert report.passed is True
    assert report.score == 100
    assert report.evaluated_rules_count == 6
    assert report.failed_count == 0
    assert report.critical_failures == 0


def test_empty_aws_landing_zone_rejected() -> None:
    with pytest.raises(PreflightConfigError) as exc_empty:
        extract_aws_landing_zone_spec({})
    assert exc_empty.value.code == "EMPTY_SPEC"

    with pytest.raises(PreflightConfigError) as exc_ous:
        audit_aws_landing_zone({**HARDENED_AWS_LANDING_ZONE_BUNDLE, "organizations": {**HARDENED_AWS_LANDING_ZONE_BUNDLE["organizations"], "organizationalUnits": []}})
    assert exc_ous.value.code == "EMPTY_SPEC"


def test_malformed_aws_landing_zone_rejected() -> None:
    with pytest.raises(PreflightConfigError) as exc_type:
        extract_aws_landing_zone_spec(["not-a-dict"])  # type: ignore[arg-type]
    assert exc_type.value.code == "MALFORMED_SPEC"

    with pytest.raises(PreflightConfigError) as exc_sub:
        audit_aws_landing_zone({**HARDENED_AWS_LANDING_ZONE_BUNDLE, "organizations": "bad"})
    assert exc_sub.value.code == "MALFORMED_SPEC"


def test_boundary_rpo_gt_rto_ou_count_and_dora_cfr_threshold() -> None:
    single_ou = {**HARDENED_AWS_LANDING_ZONE_BUNDLE, "organizations": {**HARDENED_AWS_LANDING_ZONE_BUNDLE["organizations"], "organizationalUnits": ["workloads"]}}
    assert audit_aws_landing_zone(single_ou).failed_count == 1

    bad_rpo = {**HARDENED_AWS_LANDING_ZONE_BUNDLE, "resilience": {**HARDENED_AWS_LANDING_ZONE_BUNDLE["resilience"], "rtoMinutes": 15, "rpoMinutes": 30}}
    assert audit_aws_landing_zone(bad_rpo).failed_count == 1

    high_cfr = {**HARDENED_AWS_LANDING_ZONE_BUNDLE, "sre": {**HARDENED_AWS_LANDING_ZONE_BUNDLE["sre"], "maxChangeFailureRatePct": 15.1}}
    assert audit_aws_landing_zone(high_cfr).failed_count == 1

    edge_cfr = {**HARDENED_AWS_LANDING_ZONE_BUNDLE, "sre": {**HARDENED_AWS_LANDING_ZONE_BUNDLE["sre"], "maxChangeFailureRatePct": 15.0, "sloAvailabilityTarget": 99.0}}
    assert audit_aws_landing_zone(edge_cfr).passed is True


def test_dependency_failure_missing_pack_and_manifest(tmp_path: Path) -> None:
    with pytest.raises(PreflightConfigError) as exc_pack:
        audit_aws_landing_zone(HARDENED_AWS_LANDING_ZONE_BUNDLE, packs_dir=tmp_path / "missing-packs")
    assert exc_pack.value.code == "PACK_NOT_FOUND"

    proc = subprocess.run([sys.executable, "-m", "cloud_preflight.cli", "audit-aws-landing-zone", str(tmp_path / "missing.json")], capture_output=True, text=True)
    assert proc.returncode == 1
    assert json.loads(proc.stderr)["error"] == "SPEC_NOT_FOUND"


def test_invariant_determinism_score_bounds_and_benchmark() -> None:
    r1, r2 = audit_aws_landing_zone(HARDENED_AWS_LANDING_ZONE_BUNDLE), audit_aws_landing_zone(HARDENED_AWS_LANDING_ZONE_BUNDLE)
    assert 0 <= r1.score <= 100 and r1.score == r2.score
    assert r1.passed_count + r1.failed_count == r1.evaluated_rules_count
    assert all(f.source_url.startswith("https://") for f in r1.findings)
    flawed = audit_aws_landing_zone(FLAWED_AWS_LANDING_ZONE_BUNDLE)
    assert flawed.passed is False and flawed.critical_failures == 2 and flawed.score == 0
    bench = run_aws_landing_zone_benchmark()
    assert bench["before_aws_lz_controls_caught"] == 0 and bench["after_aws_lz_controls_caught"] == 6
    assert bench["flawed_aws_lz_score"] == 0 and bench["hardened_aws_lz_score"] == 100


def test_cli_audit_aws_landing_zone_exit_code_2_and_ledger(tmp_path: Path) -> None:
    bundle, ledger = tmp_path / "flawed-lz.json", tmp_path / "lz-ledger.jsonl"
    bundle.write_text(json.dumps(FLAWED_AWS_LANDING_ZONE_BUNDLE), encoding="utf-8")
    proc = subprocess.run([sys.executable, "-m", "cloud_preflight.cli", "audit-aws-landing-zone", str(bundle), "--ledger", str(ledger)], capture_output=True, text=True)
    assert proc.returncode == 2
    payload = json.loads(proc.stdout)
    assert payload["score"] == 0 and payload["failed_count"] == 6
    assert ledger.is_file() and len(ledger.read_text(encoding="utf-8").splitlines()) == 1
