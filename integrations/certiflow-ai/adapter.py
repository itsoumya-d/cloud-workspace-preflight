"""HTTP API adapter combining cloud-workspace-preflight with certiflow-ai controls."""

from __future__ import annotations

import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from cloud_preflight.preflight import audit_workspace


class CertiFlowAdapterError(RuntimeError):
    """Raised when certiflow-ai configuration, inputs, or HTTP responses fail."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class CertiFlowHttpClient:
    """Typed HTTP client calling certiflow-ai /api/health, /api/verify, and /api/export."""

    def __init__(self, base_url: str, *, timeout_s: float = 5.0) -> None:
        cleaned = (base_url or "").strip().rstrip("/")
        if not cleaned or not (cleaned.startswith("http://") or cleaned.startswith("https://")):
            raise CertiFlowAdapterError("INVALID_CONFIG", "base_url must be a non-empty http(s) URL")
        if isinstance(timeout_s, bool) or not isinstance(timeout_s, (int, float)) or timeout_s <= 0:
            raise CertiFlowAdapterError("INVALID_CONFIG", "timeout_s must be a positive number")
        self.base_url = cleaned
        self.timeout_s = float(timeout_s)
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def _request_json(
        self,
        method: str,
        path_and_query: str,
        payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        url = f"{self.base_url}{path_and_query}"
        headers = {"Accept": "application/json"}
        data: bytes | None = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(payload).encode("utf-8")

        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with self._opener.open(req, timeout=self.timeout_s) as resp:
                raw_text = resp.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            raise CertiFlowAdapterError(
                "API_ERROR", f"certiflow-ai {path_and_query} returned HTTP {exc.code}"
            ) from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise CertiFlowAdapterError(
                "API_ERROR", f"certiflow-ai {path_and_query} request failed: {exc}"
            ) from exc

        try:
            parsed = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise CertiFlowAdapterError(
                "MALFORMED_RESPONSE", f"certiflow-ai {path_and_query} returned invalid JSON"
            ) from exc
        if not isinstance(parsed, dict):
            raise CertiFlowAdapterError(
                "MALFORMED_RESPONSE", f"certiflow-ai {path_and_query} returned non-object JSON"
            )
        return parsed

    def check_health(self) -> dict[str, Any]:
        """Call GET /api/health and verify health payload fields."""
        data = self._request_json("GET", "/api/health")
        if not isinstance(data.get("status"), str):
            raise CertiFlowAdapterError("MALFORMED_RESPONSE", "/api/health missing string 'status'")
        return data

    def verify_control(self, control: dict[str, Any]) -> dict[str, Any]:
        """Call POST /api/verify for a single compliance control specification."""
        if not isinstance(control, dict):
            raise CertiFlowAdapterError("INVALID_INPUT", "control must be a JSON object")
        cid = str(control.get("controlId") or "").strip()
        cname = str(control.get("controlName") or "").strip()
        if not cid or not cname:
            raise CertiFlowAdapterError("INVALID_INPUT", "controlId and controlName are required")
        data = self._request_json("POST", "/api/verify", control)
        if data.get("status") not in {"pass", "fail"}:
            raise CertiFlowAdapterError(
                "MALFORMED_RESPONSE", f"/api/verify for {cid} missing 'pass'/'fail' status"
            )
        return data

    def fetch_export_report(self, framework_id: str | None = None) -> dict[str, Any]:
        """Call GET /api/export?format=json and validate complianceSummary schema."""
        params: dict[str, str] = {"format": "json"}
        if framework_id and framework_id.strip():
            params["framework"] = framework_id.strip()
        qs = urllib.parse.urlencode(params)
        data = self._request_json("GET", f"/api/export?{qs}")
        summary = data.get("complianceSummary")
        if not isinstance(summary, dict) or not isinstance(summary.get("overallScore"), (int, float)):
            raise CertiFlowAdapterError(
                "MALFORMED_RESPONSE", "/api/export missing complianceSummary.overallScore"
            )
        return data


def evaluate_governed_workspace(
    spec: dict[str, Any],
    packs: list[str],
    controls: list[dict[str, Any]],
    *,
    client: CertiFlowHttpClient,
    framework_id: str = "soc2",
    min_workspace_score: int = 80,
    min_compliance_score: int = 80,
    target_name: str = "governed-workspace",
) -> dict[str, Any]:
    """Run workspace preflight plus certiflow-ai control verification and export score gates."""
    if not isinstance(controls, list) or len(controls) == 0:
        raise CertiFlowAdapterError("INVALID_INPUT", "At least one control check must be specified")
    if isinstance(min_compliance_score, bool) or not (0 <= min_compliance_score <= 100):
        raise CertiFlowAdapterError("INVALID_INPUT", "min_compliance_score must be within [0, 100]")

    t0 = time.perf_counter()
    report = audit_workspace(
        spec,
        packs,
        target_name=target_name,
        min_score=min_workspace_score,
    )
    verified_controls = [client.verify_control(ctrl) for ctrl in controls]
    export_report = client.fetch_export_report(framework_id)
    summary = export_report["complianceSummary"]
    framework_score = int(round(float(summary["overallScore"])))

    blockers: list[str] = []
    if not report.passed:
        blockers.append(
            f"Workspace preflight failed (score={report.score}, critical_failures={report.critical_failures})"
        )
    for vc in verified_controls:
        if vc["status"] != "pass":
            blockers.append(f"certiflow-ai control {vc.get('controlId')} failed verification")
    if framework_score < min_compliance_score:
        blockers.append(
            f"Framework {framework_id} score {framework_score} below threshold {min_compliance_score}"
        )

    compliance_passed = (
        all(vc["status"] == "pass" for vc in verified_controls)
        and framework_score >= min_compliance_score
    )
    allowed = report.passed and compliance_passed
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    return {
        "target_name": target_name,
        "allowed": allowed,
        "exit_code": 0 if allowed else 2,
        "workspace_passed": report.passed,
        "workspace_score": report.score,
        "compliance_passed": compliance_passed,
        "framework_score": framework_score,
        "verified_controls": verified_controls,
        "blockers": blockers,
        "elapsed_ms": elapsed_ms,
    }


def run_governance_benchmark(
    cases: list[dict[str, Any]],
    base_workspace: dict[str, Any],
    packs: list[str],
    controls: list[dict[str, Any]],
    *,
    client_factory: Callable[[dict[str, Any]], CertiFlowHttpClient],
    framework_id: str = "soc2",
    min_compliance_score: int = 80,
) -> dict[str, Any]:
    """Measure workspace-only preflight accuracy vs full certiflow-ai governed gating."""
    if not cases:
        raise CertiFlowAdapterError("INVALID_INPUT", "At least one benchmark case is required")

    t0 = time.perf_counter()
    baseline_matched = 0
    governed_matched = 0

    for item in cases:
        spec = dict(base_workspace)
        spec.update(item.get("workspaceOverrides") or {})
        expected_allowed = bool(item["expectedGoverned"])

        ws_only = audit_workspace(spec, packs, target_name=str(item["caseId"]))
        if ws_only.passed == expected_allowed:
            baseline_matched += 1

        res = evaluate_governed_workspace(
            spec,
            packs,
            controls,
            client=client_factory(item),
            framework_id=framework_id,
            min_compliance_score=min_compliance_score,
            target_name=str(item["caseId"]),
        )
        if res["allowed"] == expected_allowed:
            governed_matched += 1

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    return {
        "total_cases": len(cases),
        "baseline_matched": baseline_matched,
        "governed_matched": governed_matched,
        "accuracy": round(governed_matched / len(cases), 4),
        "elapsed_ms": elapsed_ms,
    }
