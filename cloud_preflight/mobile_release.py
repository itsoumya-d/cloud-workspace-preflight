"""Mobile release performance, OWASP security, accessibility, offline, and CI preflight."""

from __future__ import annotations

import math
from pathlib import Path
from typing import Any

from .preflight import PreflightConfigError, PreflightReport, audit_workspace, load_workspace_spec

_SECRET_MARKERS = ("sk_live_", "aiza", "ghp_", "-----begin private key-----")


def _sec(bundle: dict[str, Any], name: str) -> dict[str, Any]:
    val = bundle.get(name)
    if val is None:
        return {}
    if not isinstance(val, dict):
        raise PreflightConfigError("MALFORMED_SPEC", f"'{name}' must be a JSON object")
    return val


def _num_range(val: Any, field: str, low: float, high: float | None = None) -> bool:
    if val is None:
        return False
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise PreflightConfigError("MALFORMED_SPEC", f"'{field}' must be numeric")
    fval = float(val)
    if math.isnan(fval) or math.isinf(fval):
        raise PreflightConfigError("MALFORMED_SPEC", f"'{field}' must be finite")
    return fval >= low if high is None else low <= fval <= high


def extract_mobile_release_spec(bundle: dict[str, Any]) -> dict[str, Any]:
    """Normalize a nested mobile release bundle into flat rule controls."""
    if not isinstance(bundle, dict):
        raise PreflightConfigError("MALFORMED_SPEC", "Mobile release bundle must be a JSON object")
    if len(bundle) == 0:
        raise PreflightConfigError("EMPTY_SPEC", "Mobile release bundle must be non-empty")

    perf = _sec(bundle, "performance")
    perf_ok = (
        _num_range(perf.get("coldStartMs"), "performance.coldStartMs", 1.0, 2000.0)
        and _num_range(perf.get("slowFramePct"), "performance.slowFramePct", 0.0, 2.0)
        and _num_range(perf.get("bundleSizeMb"), "performance.bundleSizeMb", 0.1, 50.0)
    )

    sec = _sec(bundle, "security")
    notes = str(sec.get("configNotes") or "").lower()
    has_secret = any(m in notes for m in _SECRET_MARKERS)
    sec_ok = (
        sec.get("tlsPinningEnabled") is True
        and sec.get("keystoreEncryptionEnabled") is True
        and sec.get("authPkceOrBiometric") is True
        and not has_secret
    )

    a11y = _sec(bundle, "accessibility")
    a11y_ok = (
        _num_range(a11y.get("labelsCoveragePct"), "accessibility.labelsCoveragePct", 100.0, 100.0)
        and _num_range(a11y.get("minContrastRatio"), "accessibility.minContrastRatio", 4.5)
        and a11y.get("textScalingSupported") is True
    )

    off = _sec(bundle, "offline")
    off_ok = (
        off.get("encryptedCache") is True
        and _num_range(off.get("cacheTtlSeconds"), "offline.cacheTtlSeconds", 60.0, 86400.0)
        and _num_range(off.get("syncIntervalSeconds"), "offline.syncIntervalSeconds", 300.0)
        and _num_range(off.get("maxBackoffRetries"), "offline.maxBackoffRetries", 1.0, 5.0)
    )

    rel = _sec(bundle, "release")
    rel_ok = (
        _num_range(rel.get("testCoveragePct"), "release.testCoveragePct", 80.0, 100.0)
        and rel.get("ciChecksGreen") is True
        and rel.get("signedBuild") is True
        and _num_range(rel.get("rolloutPercent"), "release.rolloutPercent", 1.0, 25.0)
    )

    return {
        "mobile_perf_budget_ok": perf_ok,
        "mobile_security_owasp_ok": sec_ok,
        "mobile_a11y_ready_ok": a11y_ok,
        "mobile_offline_battery_ok": off_ok,
        "mobile_ci_release_ok": rel_ok,
    }


def audit_mobile_release(
    bundle: dict[str, Any],
    *,
    target_name: str = "mobile-release-bundle",
    packs: list[str] | None = None,
    packs_dir: Path | None = None,
    min_score: int = 80,
) -> PreflightReport:
    """Validate a mobile release manifest against mobile_release rules."""
    spec = extract_mobile_release_spec(bundle)
    return audit_workspace(
        spec,
        list(packs) if packs is not None else ["mobile_release"],
        target_name=target_name,
        packs_dir=packs_dir,
        min_score=min_score,
    )


def audit_mobile_release_file(
    bundle_path: Path | str,
    *,
    packs: list[str] | None = None,
    packs_dir: Path | None = None,
    min_score: int = 80,
) -> PreflightReport:
    """Load and audit a mobile release manifest JSON file."""
    path = Path(bundle_path)
    bundle = load_workspace_spec(path)
    return audit_mobile_release(bundle, target_name=path.name, packs=packs, packs_dir=packs_dir, min_score=min_score)


def evaluate_mobile_release_suite(
    cases: dict[str, dict[str, Any]],
    *,
    packs: list[str] | None = None,
    packs_dir: Path | None = None,
) -> dict[str, Any]:
    """Run named mobile release bundles and compare flawed vs hardened score separation."""
    if not isinstance(cases, dict) or len(cases) == 0:
        raise PreflightConfigError("EMPTY_SPEC", "Mobile release suite must contain at least one named case")
    scores = {
        name: audit_mobile_release(bundle, target_name=name, packs=packs, packs_dir=packs_dir).score
        for name, bundle in cases.items()
    }
    return {
        "total_cases": len(scores),
        "scores": scores,
        "flawed_score": scores.get("flawed"),
        "hardened_score": scores.get("hardened"),
        "passed_before_vs_after": f"0 / 1 -> {1 if (scores.get('hardened', 0) >= 80) else 0} / 1",
    }
