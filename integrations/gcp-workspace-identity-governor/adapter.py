"""Subprocess CLI adapter calling gcp-workspace-identity-governor alongside cloud-workspace-preflight."""

from __future__ import annotations

import json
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

from cloud_preflight.preflight import PreflightConfigError, audit_workspace

_SECRET_RE = re.compile(
    r"(?:\bAKIA[0-9A-Z]{16}\b|AIza[0-9A-Za-z\-_]{35}|sk-[A-Za-z0-9_-]{6,}|(?:api_key|token|secret)=[^\s,;]+)",
    re.IGNORECASE,
)


class GovernorAdapterError(RuntimeError):
    """Raised on invalid manifests, malformed CLI JSON, timeouts, or missing governor checkout."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _redact(text: str) -> str:
    return _SECRET_RE.sub("[REDACTED]", text)


def _resolve_governor_dir(governor_dir: Optional[Path] = None) -> Path:
    candidates: List[Path] = []
    if governor_dir is not None:
        candidates.append(Path(governor_dir))
    elif env_dir := os.environ.get("GOVERNOR_DIR"):
        candidates.append(Path(env_dir))
    else:
        candidates.extend([REPO_ROOT.parent / "gcp-workspace-identity-governor", REPO_ROOT.parent.parent / "gcp-workspace-identity-governor"])
    for cand in candidates:
        if (cand / "src" / "governor" / "ml_cicd_gate.py").is_file():
            return cand.resolve()
    raise GovernorAdapterError("CLI_ERROR", f"gcp-workspace-identity-governor src/governor/ml_cicd_gate.py not found in {[str(c) for c in candidates]}")


def _run_governor_subprocess(pipeline_manifest: Dict[str, Any], governor_dir: Path, timeout_s: float) -> Dict[str, Any]:
    src_dir = governor_dir / "src"
    with tempfile.NamedTemporaryFile("w", suffix=".json", encoding="utf-8", delete=True) as tmp:
        json.dump(pipeline_manifest, tmp)
        tmp.flush()
        env = dict(os.environ)
        env["PYTHONPATH"] = f"{src_dir}:{env.get('PYTHONPATH', '')}".rstrip(":")
        proc = subprocess.run(
            [sys.executable, "-m", "governor.ml_cicd_gate", tmp.name],
            capture_output=True,
            text=True,
            timeout=timeout_s,
            env=env,
        )
    if proc.returncode not in (0, 1):
        raise GovernorAdapterError("CLI_ERROR", _redact(f"governor CLI exited {proc.returncode}: {proc.stderr.strip()}"))
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise GovernorAdapterError("MALFORMED_RESPONSE", "governor CLI emitted invalid JSON") from exc


def run_ml_gate(
    pipeline_manifest: Dict[str, Any],
    governor_dir: Optional[Path] = None,
    runner: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None,
    timeout_s: float = 10.0,
) -> Dict[str, Any]:
    """Invoke gcp-workspace-identity-governor ml_cicd_gate CLI (or injected runner) and validate JSON."""
    if not isinstance(pipeline_manifest, dict) or not pipeline_manifest:
        raise GovernorAdapterError("INVALID_INPUT", "pipeline_manifest must be a non-empty JSON object")
    if timeout_s <= 0:
        raise GovernorAdapterError("INVALID_INPUT", "timeout_s must be positive")
    try:
        raw = runner(pipeline_manifest) if runner is not None else _run_governor_subprocess(
            pipeline_manifest, _resolve_governor_dir(governor_dir), timeout_s
        )
    except GovernorAdapterError:
        raise
    except Exception as exc:
        raise GovernorAdapterError("CLI_ERROR", _redact(f"governor ml_cicd_gate failed: {exc}")) from exc

    if not isinstance(raw, dict) or raw.get("decision") not in ("APPROVE", "BLOCK"):
        raise GovernorAdapterError("MALFORMED_RESPONSE", "governor response missing decision in ('APPROVE', 'BLOCK')")
    exit_code = raw.get("exit_code")
    if isinstance(exit_code, bool) or not isinstance(exit_code, int):
        raise GovernorAdapterError("MALFORMED_RESPONSE", "governor response exit_code must be an integer")
    findings = raw.get("findings") or []
    if not isinstance(findings, list):
        raise GovernorAdapterError("MALFORMED_RESPONSE", "governor response findings must be a list")
    return {"decision": raw["decision"], "exit_code": exit_code, "findings": findings}


def evaluate_governed_rollout_batch(
    cases: List[Dict[str, Any]],
    *,
    enforce_governor: bool = True,
    governor_dir: Optional[Path] = None,
    runner: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None,
    timeout_s: float = 10.0,
) -> Dict[str, Any]:
    """Audit cloud workspace manifests via audit_workspace combined with governor.ml_cicd_gate."""
    if not isinstance(cases, list) or not cases:
        raise GovernorAdapterError("INVALID_INPUT", "cases list must be non-empty")

    results: List[Dict[str, Any]] = []
    approved = 0
    rejected = 0
    matched_expected = 0

    for row in cases:
        if not isinstance(row, dict) or not isinstance(row.get("case_id"), str) or not row["case_id"].strip():
            raise GovernorAdapterError("INVALID_INPUT", "Each case requires non-empty string 'case_id'")
        manifest = row.get("manifest")
        pipeline = row.get("ml_pipeline")
        if not isinstance(manifest, dict) or not manifest or not isinstance(pipeline, dict) or not pipeline:
            raise GovernorAdapterError("INVALID_INPUT", f"Case {row['case_id']} missing valid manifest or ml_pipeline dict")
        packs = row.get("packs") or ["aws", "k8s"]
        try:
            infra_report = audit_workspace(manifest, packs, target_name=row["case_id"])
        except PreflightConfigError as exc:
            raise GovernorAdapterError("INVALID_INPUT", f"cloud preflight rejected {row['case_id']}: {exc}") from exc

        alerts: List[str] = [_redact(f.remediation) for f in infra_report.findings if not f.passed]
        gate_decision = "SKIPPED"
        if enforce_governor:
            gate = run_ml_gate(pipeline, governor_dir=governor_dir, runner=runner, timeout_s=timeout_s)
            gate_decision = gate["decision"]
            if gate_decision != "APPROVE" or gate["exit_code"] != 0:
                for item in gate["findings"]:
                    if isinstance(item, dict):
                        alerts.append(_redact(f"{item.get('control_id', 'GATE')}: {item.get('detail', 'blocked')}"))
                if gate_decision != "APPROVE" and not gate["findings"]:
                    alerts.append(f"GATE: decision={gate_decision} exit_code={gate['exit_code']}")

        decision = "approved" if not alerts and (not enforce_governor or gate_decision == "APPROVE") else "rejected"
        approved += int(decision == "approved")
        rejected += int(decision == "rejected")
        matched_expected += int(row.get("expected_decision") == decision)
        results.append({
            "case_id": row["case_id"],
            "infra_score": infra_report.score,
            "gate_decision": gate_decision,
            "decision": decision,
            "alerts": alerts,
        })

    return {
        "total": len(cases),
        "approved": approved,
        "rejected": rejected,
        "matched_expected": matched_expected,
        "results": results,
    }
