"""Subprocess CLI adapter calling industrial-telemetry-sentinel alongside cloud-workspace-preflight."""

from __future__ import annotations

import json
import math
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from typing import Any, Callable, Dict, List, Optional

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from cloud_preflight.preflight import audit_workspace

_SECRET_RE = re.compile(r"(sk-[A-Za-z0-9_-]{6,}|(?:api_key|token|secret)=[^\s,;]+)", re.IGNORECASE)


class TelemetryBridgeError(RuntimeError):
    """Raised on queue overflow, invalid manifests, malformed responses, or CLI failures."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _redact(text: str) -> str:
    return _SECRET_RE.sub("[REDACTED]", text)


def _run_sentinel_subprocess(payload: Dict[str, Any], sentinel_dir: Path, timeout_s: float = 10.0) -> Dict[str, Any]:
    src_dir = sentinel_dir / "src"
    if not src_dir.is_dir():
        raise TelemetryBridgeError("CLI_ERROR", f"industrial-telemetry-sentinel src not found under {sentinel_dir}")

    with tempfile.NamedTemporaryFile("w", suffix=".json", encoding="utf-8", delete=True) as tmp:
        json.dump(payload, tmp)
        tmp.flush()
        env = dict(os.environ)
        env["PYTHONPATH"] = f"{src_dir}:{env.get('PYTHONPATH', '')}".rstrip(":")
        proc = subprocess.run(
            [sys.executable, "-m", "telemetry_sentinel.cli", "verify", "--input", tmp.name],
            capture_output=True,
            text=True,
            timeout=timeout_s,
            env=env,
        )
    if proc.returncode not in (0, 2):
        raise TelemetryBridgeError("CLI_ERROR", _redact(f"telemetry CLI exited {proc.returncode}: {proc.stderr.strip()}"))
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise TelemetryBridgeError("MALFORMED_RESPONSE", "telemetry CLI emitted invalid JSON") from exc


def run_telemetry_verify(
    payload: Dict[str, Any],
    sentinel_dir: Optional[Path] = None,
    runner: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Invoke industrial-telemetry-sentinel verify CLI (or injected test runner) and validate schema."""
    if not isinstance(payload, dict) or not payload:
        raise TelemetryBridgeError("INVALID_INPUT", "Telemetry payload must be a non-empty JSON object")
    target_dir = sentinel_dir or (REPO_ROOT.parent / "industrial-telemetry-sentinel")
    try:
        raw = runner(payload) if runner is not None else _run_sentinel_subprocess(payload, target_dir)
    except TelemetryBridgeError:
        raise
    except Exception as exc:
        raise TelemetryBridgeError("CLI_ERROR", _redact(f"telemetry verifier failed: {exc}")) from exc

    if not isinstance(raw, dict) or not isinstance(raw.get("passed"), bool):
        raise TelemetryBridgeError("MALFORMED_RESPONSE", "Telemetry response missing boolean 'passed'")
    raw_score = raw.get("score")
    if isinstance(raw_score, bool) or not isinstance(raw_score, (int, float)) or math.isnan(raw_score) or math.isinf(raw_score):
        raise TelemetryBridgeError("MALFORMED_RESPONSE", "Telemetry response score must be finite numeric")
    return {
        "score": float(raw_score),
        "passed": raw["passed"],
        "checks": raw.get("checks") or [],
    }


def evaluate_telemetry_workspace_batch(
    cases: List[Dict[str, Any]],
    *,
    packs_default: Optional[List[str]] = None,
    enforce_telemetry: bool = True,
    max_queue_size: int = 100,
    min_score: float = 80.0,
    sentinel_dir: Optional[Path] = None,
    runner: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Audit cloud manifests via audit_workspace combined with industrial-telemetry-sentinel checks."""
    if not isinstance(cases, list) or len(cases) == 0:
        raise TelemetryBridgeError("INVALID_INPUT", "cases list must be non-empty")
    if max_queue_size <= 0 or len(cases) > max_queue_size:
        raise TelemetryBridgeError("QUEUE_OVERFLOW", f"Batch size {len(cases)} exceeds max_queue_size={max_queue_size}")

    default_packs = packs_default or ["aws", "k8s"]
    results: List[Dict[str, Any]] = []
    approved = 0
    rejected = 0
    matched_expected = 0

    for row in cases:
        if not isinstance(row, dict) or not isinstance(row.get("case_id"), str) or not row["case_id"].strip():
            raise TelemetryBridgeError("INVALID_INPUT", "Each case requires non-empty string 'case_id'")
        manifest = row.get("manifest")
        telemetry = row.get("telemetry")
        if not isinstance(manifest, dict) or not manifest or not isinstance(telemetry, dict):
            raise TelemetryBridgeError("INVALID_INPUT", f"Case {row['case_id']} missing valid manifest or telemetry dict")

        packs = row.get("packs") or default_packs
        infra_report = audit_workspace(manifest, packs, target_name=row["case_id"])
        alerts: List[str] = [f.remediation for f in infra_report.findings if not f.passed]

        if enforce_telemetry:
            tel = run_telemetry_verify(telemetry, sentinel_dir=sentinel_dir, runner=runner)
            if not tel["passed"] or tel["score"] < min_score:
                for chk in tel["checks"]:
                    if isinstance(chk, dict) and not chk.get("passed"):
                        alerts.append(_redact(str(chk.get("detail") or f"Failed check {chk.get('name')}")))
                if not alerts:
                    alerts.append(f"Alert: telemetry score {tel['score']} below {min_score}")

        decision = "approved" if len(alerts) == 0 else "rejected"
        if decision == "approved":
            approved += 1
        else:
            rejected += 1
        if row.get("expected_decision") == decision:
            matched_expected += 1

        results.append(
            {
                "case_id": row["case_id"],
                "infra_score": infra_report.score,
                "decision": decision,
                "alerts": alerts,
            }
        )

    return {
        "total": len(cases),
        "approved": approved,
        "rejected": rejected,
        "matched_expected": matched_expected,
        "results": results,
    }
