"""Subprocess CLI adapter combining cloud-workspace-preflight with llm-control-plane."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from cloud_preflight.preflight import audit_workspace  # noqa: E402


class LlmControlPlaneBridgeError(RuntimeError):
    """Typed error raised on invalid config, CLI failures, or malformed JSON output."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class CombinedRolloutReport:
    infra_score: int
    infra_passed: bool
    gateway_health_status: str
    audit_chain_valid: bool
    gateway_score: int
    gateway_passed: bool
    approved: bool
    blocked_reasons: tuple[str, ...]


class LlmControlPlaneCliClient:
    """Public CLI subprocess client invoking llm-control-plane (`health`, `verify`)."""

    def __init__(
        self,
        cli_cmd: Sequence[str] = (sys.executable, "-m", "llm_control_plane.cli"),
        *,
        cwd: str | Path | None = None,
        timeout_s: float = 10.0,
    ) -> None:
        cmd = tuple(str(part) for part in cli_cmd if str(part).strip())
        if not cmd:
            raise LlmControlPlaneBridgeError("INVALID_CONFIG", "cli_cmd must be non-empty.")
        if isinstance(timeout_s, bool) or not isinstance(timeout_s, (int, float)) or timeout_s <= 0:
            raise LlmControlPlaneBridgeError("INVALID_CONFIG", "timeout_s must be > 0.")
        self.cli_cmd = cmd
        self.cwd = str(cwd) if cwd is not None else None
        self.timeout_s = float(timeout_s)

    def _run_json(
        self, args: Sequence[str], *, allowed_codes: tuple[int, ...] = (0,)
    ) -> tuple[int, dict[str, Any]]:
        full_cmd = [*self.cli_cmd, *args]
        try:
            proc = subprocess.run(
                full_cmd,
                cwd=self.cwd,
                capture_output=True,
                text=True,
                timeout=self.timeout_s,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise LlmControlPlaneBridgeError(
                "CLI_ERROR",
                f"llm-control-plane CLI timed out after {self.timeout_s}s.",
            ) from exc
        except OSError as exc:
            raise LlmControlPlaneBridgeError(
                "CLI_ERROR",
                f"Failed to launch llm-control-plane CLI: {exc}",
            ) from exc

        if proc.returncode not in allowed_codes:
            detail = (proc.stderr or proc.stdout or "").strip()[:200]
            raise LlmControlPlaneBridgeError(
                "CLI_ERROR",
                f"llm-control-plane exited with {proc.returncode}: {detail}",
            )

        try:
            parsed = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            raise LlmControlPlaneBridgeError(
                "MALFORMED_RESPONSE",
                "llm-control-plane CLI did not emit valid JSON.",
            ) from exc
        if not isinstance(parsed, dict):
            raise LlmControlPlaneBridgeError(
                "MALFORMED_RESPONSE",
                "llm-control-plane CLI JSON output must be an object.",
            )
        return proc.returncode, parsed

    def health(self) -> dict[str, Any]:
        """Calls `llm_control_plane.cli health` and validates health fields."""
        _, parsed = self._run_json(["health"], allowed_codes=(0, 1))
        if "status" not in parsed or "audit_chain_valid" not in parsed:
            raise LlmControlPlaneBridgeError(
                "MALFORMED_RESPONSE",
                "health response missing 'status' or 'audit_chain_valid'.",
            )
        return parsed

    def verify(self, envelope: dict[str, Any]) -> dict[str, Any]:
        """Writes envelope to a temporary JSON file and calls `verify --input`."""
        if not isinstance(envelope, dict):
            raise LlmControlPlaneBridgeError(
                "INVALID_CONFIG", "gateway envelope must be a JSON object."
            )
        fd, tmp_path = tempfile.mkstemp(prefix="lcp_env_", suffix=".json")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(envelope, handle)
            _, parsed = self._run_json(["verify", "--input", tmp_path], allowed_codes=(0, 2))
        finally:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

        if "score" not in parsed or "passed" not in parsed:
            raise LlmControlPlaneBridgeError(
                "MALFORMED_RESPONSE",
                "verify response missing 'score' or 'passed'.",
            )
        return parsed


def evaluate_combined_rollout(
    manifest: dict[str, Any],
    gateway_envelope: dict[str, Any],
    packs: Sequence[str],
    client: LlmControlPlaneCliClient,
) -> CombinedRolloutReport:
    """Combines workspace preflight audit with llm-control-plane health & rubric checks."""
    infra = audit_workspace(manifest, list(packs))
    health = client.health()
    verify = client.verify(gateway_envelope)

    health_status = str(health["status"])
    audit_valid = bool(health["audit_chain_valid"])
    gateway_score = int(verify["score"])
    gateway_passed = bool(verify["passed"])

    blocked: list[str] = []
    if not infra.passed:
        failed_ids = ",".join(f.rule_id for f in infra.findings if not f.passed)
        blocked.append(f"infra_preflight_failed:{failed_ids or infra.score}")
    if health_status != "healthy" or not audit_valid:
        blocked.append(f"gateway_health_{health_status}")
    if not gateway_passed:
        blocked.append(f"gateway_verify_failed:{gateway_score}")

    return CombinedRolloutReport(
        infra_score=infra.score,
        infra_passed=infra.passed,
        gateway_health_status=health_status,
        audit_chain_valid=audit_valid,
        gateway_score=gateway_score,
        gateway_passed=gateway_passed,
        approved=len(blocked) == 0,
        blocked_reasons=tuple(blocked),
    )


def evaluate_combined_compliance_suite(
    fixture: dict[str, Any], client: LlmControlPlaneCliClient
) -> dict[str, Any]:
    """Measures infra-only preflight accuracy vs combined infra + LLM governance accuracy."""
    packs = list(fixture.get("packs") or ["aws", "k8s"])
    cases = list(fixture.get("cases") or [])
    infra_only_correct = 0
    combined_correct = 0
    results: list[dict[str, Any]] = []

    for case in cases:
        case_id = str(case["caseId"])
        expect_approved = bool(case.get("expectApproved", False))
        report = evaluate_combined_rollout(
            dict(case["manifest"]),
            dict(case["gatewayEnvelope"]),
            packs,
            client,
        )
        if report.infra_passed == expect_approved:
            infra_only_correct += 1
        if report.approved == expect_approved:
            combined_correct += 1
        results.append(
            {
                "case_id": case_id,
                "infra_score": report.infra_score,
                "gateway_score": report.gateway_score,
                "infra_passed": report.infra_passed,
                "approved": report.approved,
                "blocked_reasons": list(report.blocked_reasons),
            }
        )

    total = len(cases) or 1
    return {
        "total": len(cases),
        "infra_only_correct": infra_only_correct,
        "combined_correct": combined_correct,
        "infra_only_accuracy": round(infra_only_correct / total, 4),
        "combined_accuracy": round(combined_correct / total, 4),
        "results": results,
    }
