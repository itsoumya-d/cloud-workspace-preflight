"""Tests for mobile release performance, accessibility, and security preflight."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from cloud_preflight.mobile_release import (
    audit_mobile_release,
    audit_mobile_release_file,
    evaluate_mobile_release_suite,
)
from cloud_preflight.preflight import PreflightConfigError

REPO_ROOT = Path(__file__).resolve().parent.parent


def _hardened_mobile_bundle() -> dict:
    return {
        "performance": {"coldStartMs": 1450, "slowFramePct": 1.2, "bundleSizeMb": 34.5},
        "security": {
            "tlsPinningEnabled": True,
            "keystoreEncryptionEnabled": True,
            "authPkceOrBiometric": True,
            "configNotes": "OAuth2 PKCE flow verified",
        },
        "accessibility": {"labelsCoveragePct": 100, "minContrastRatio": 4.8, "textScalingSupported": True},
        "offline": {"encryptedCache": True, "cacheTtlSeconds": 3600, "syncIntervalSeconds": 600, "maxBackoffRetries": 3},
        "release": {"testCoveragePct": 88, "ciChecksGreen": True, "signedBuild": True, "rolloutPercent": 10},
    }


def _flawed_mobile_bundle() -> dict:
    return {
        "performance": {"coldStartMs": 3800, "slowFramePct": 8.4, "bundleSizeMb": 82.0},
        "security": {"tlsPinningEnabled": False, "keystoreEncryptionEnabled": False, "authPkceOrBiometric": False, "configNotes": "sk_live_abc"},
        "accessibility": {"labelsCoveragePct": 60, "minContrastRatio": 2.9, "textScalingSupported": False},
        "offline": {"encryptedCache": False, "cacheTtlSeconds": 10, "syncIntervalSeconds": 30, "maxBackoffRetries": 0},
        "release": {"testCoveragePct": 40, "ciChecksGreen": False, "signedBuild": False, "rolloutPercent": 100},
    }


def test_normal_hardened_mobile_release_and_cli(tmp_path: Path) -> None:
    rep = audit_mobile_release(_hardened_mobile_bundle())
    assert rep.passed is True
    assert rep.score == 100
    assert rep.evaluated_rules_count == 5

    bundle_path = tmp_path / "mobile.json"
    bundle_path.write_text(json.dumps(_hardened_mobile_bundle()), encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, "-m", "cloud_preflight.cli", "audit-mobile-release", str(bundle_path)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    out = json.loads(proc.stdout)
    assert out["passed"] is True
    assert out["score"] == 100


def test_empty_mobile_bundle_rejected() -> None:
    with pytest.raises(PreflightConfigError) as exc:
        audit_mobile_release({})
    assert exc.value.code == "EMPTY_SPEC"


def test_malformed_types_and_embedded_secret_rejected() -> None:
    bad = _hardened_mobile_bundle()
    bad["performance"]["coldStartMs"] = "fast"
    with pytest.raises(PreflightConfigError) as exc:
        audit_mobile_release(bad)
    assert exc.value.code == "MALFORMED_SPEC"

    secret_bad = _hardened_mobile_bundle()
    secret_bad["security"]["configNotes"] = "temp key AIzaSySecretTokenValue"
    rep = audit_mobile_release(secret_bad)
    assert rep.passed is False
    assert rep.findings[1].passed is False


def test_exact_mobile_perf_a11y_and_coverage_boundaries() -> None:
    at_edge = _hardened_mobile_bundle()
    at_edge["performance"] = {"coldStartMs": 2000, "slowFramePct": 2.0, "bundleSizeMb": 50.0}
    at_edge["accessibility"] = {"labelsCoveragePct": 100, "minContrastRatio": 4.5, "textScalingSupported": True}
    at_edge["release"] = {"testCoveragePct": 80, "ciChecksGreen": True, "signedBuild": True, "rolloutPercent": 25}
    assert audit_mobile_release(at_edge).passed is True

    over = _hardened_mobile_bundle()
    over["performance"]["coldStartMs"] = 2001
    over["accessibility"]["minContrastRatio"] = 4.4
    over["release"]["testCoveragePct"] = 79
    rep_over = audit_mobile_release(over)
    assert rep_over.passed is False
    assert rep_over.score == 40


def test_missing_file_or_missing_pack_dependency_error(tmp_path: Path) -> None:
    with pytest.raises(PreflightConfigError):
        audit_mobile_release_file(tmp_path / "missing-mobile.json")
    with pytest.raises(PreflightConfigError):
        audit_mobile_release(_hardened_mobile_bundle(), packs_dir=tmp_path / "no-packs")


def test_property_invariant_and_suite_score_separation() -> None:
    suite = evaluate_mobile_release_suite({"flawed": _flawed_mobile_bundle(), "hardened": _hardened_mobile_bundle()})
    assert suite["total_cases"] == 2
    assert suite["flawed_score"] == 0
    assert suite["hardened_score"] == 100
    assert suite["passed_before_vs_after"] == "0 / 1 -> 1 / 1"
