"""HTTP adapter calling document-control-api's public approval endpoint with cloud-workspace-preflight."""

from __future__ import annotations

import json
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from cloud_preflight.preflight import PreflightConfigError, audit_workspace

ApprovalFetcher = Callable[[str], Dict[str, Any]]


class DocumentControlAdapterError(RuntimeError):
    """Raised on empty input, malformed payloads, or document-control-api request failures."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _validate_approval_payload(payload: Any, document_id: str) -> Dict[str, Any]:
    if not isinstance(payload, dict) or not isinstance(payload.get("approvable"), bool):
        raise DocumentControlAdapterError(
            "MALFORMED_APPROVAL",
            f"Approval response for '{document_id}' must be a JSON object with boolean 'approvable'",
        )
    reasons_raw = payload.get("reasons", [])
    if not isinstance(reasons_raw, list):
        raise DocumentControlAdapterError(
            "MALFORMED_APPROVAL",
            f"Approval response for '{document_id}' must use a list for 'reasons'",
        )
    return {
        "document_id": str(payload.get("document_id") or document_id),
        "approvable": payload["approvable"],
        "reasons": [str(r) for r in reasons_raw],
    }


def fetch_document_approval(
    document_id: str,
    *,
    base_url: str,
    timeout: float = 5.0,
    token: Optional[str] = None,
) -> Dict[str, Any]:
    """Call `GET /documents/:id/approval` on a running document-control-api server."""
    doc_id = (document_id or "").strip()
    if not doc_id:
        raise DocumentControlAdapterError("INVALID_INPUT", "document_id must not be empty")
    clean_base = (base_url or "").strip().rstrip("/")
    if not clean_base.startswith(("http://", "https://")):
        raise DocumentControlAdapterError("INVALID_BASE_URL", "base_url must start with http:// or https://")

    url = f"{clean_base}/documents/{urllib.parse.quote(doc_id, safe='')}/approval"
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"

    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        detail = str(exc)
        if token:
            detail = detail.replace(token, "[REDACTED]")
        raise DocumentControlAdapterError(
            "UPSTREAM_ERROR",
            f"Failed to query document-control-api for '{doc_id}': {detail}",
        ) from exc

    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise DocumentControlAdapterError(
            "MALFORMED_JSON",
            f"Invalid JSON returned by document-control-api for '{doc_id}': {exc}",
        ) from exc

    return _validate_approval_payload(parsed, doc_id)


def evaluate_release_gate(
    case: Dict[str, Any],
    *,
    fetcher: Optional[ApprovalFetcher] = None,
    base_url: Optional[str] = None,
    packs: Sequence[str] = ("conversational_ai",),
    min_score: int = 80,
) -> Dict[str, Any]:
    """Evaluate one release candidate across workspace preflight and document approval."""
    if not isinstance(case, dict):
        raise DocumentControlAdapterError("INVALID_CASE", "Release case must be a JSON object")
    case_id = str(case.get("case_id", "")).strip()
    doc_id = str(case.get("document_id", "")).strip()
    workspace_spec = case.get("workspace_spec")
    if not case_id or not doc_id:
        raise DocumentControlAdapterError("INVALID_CASE", "Each case requires non-empty case_id and document_id")
    if not isinstance(workspace_spec, dict) or not workspace_spec:
        raise DocumentControlAdapterError("INVALID_CASE", f"Case '{case_id}' requires non-empty workspace_spec")

    try:
        preflight = audit_workspace(
            workspace_spec,
            list(packs),
            target_name=case_id,
            min_score=min_score,
        )
    except PreflightConfigError as exc:
        raise DocumentControlAdapterError(exc.code, str(exc)) from exc

    if fetcher is not None:
        approval = _validate_approval_payload(fetcher(doc_id), doc_id)
    elif base_url:
        approval = fetch_document_approval(doc_id, base_url=base_url)
    else:
        raise DocumentControlAdapterError(
            "MISSING_SOURCE",
            "Provide either an approval fetcher callback or --api-base-url for document-control-api",
        )

    reasons: List[str] = []
    if not preflight.passed:
        failed_ids = [f.rule_id for f in preflight.findings if not f.passed]
        reasons.append(f"workspace_preflight_failed:{','.join(failed_ids)}")
    if not approval["approvable"]:
        reasons.extend(approval["reasons"] or ["document_not_approvable"])

    decision = "ALLOW" if (preflight.passed and approval["approvable"]) else "BLOCK"
    return {
        "case_id": case_id,
        "document_id": doc_id,
        "decision": decision,
        "workspace_passed": preflight.passed,
        "workspace_score": preflight.score,
        "doc_approvable": approval["approvable"],
        "reasons": reasons,
    }


def run_release_batch(
    cases: Sequence[Dict[str, Any]],
    *,
    fetcher: Optional[ApprovalFetcher] = None,
    base_url: Optional[str] = None,
    packs: Sequence[str] = ("conversational_ai",),
    min_score: int = 80,
) -> Dict[str, Any]:
    """Run release gating over a non-empty list of cases and report conservation metrics."""
    if not cases:
        raise DocumentControlAdapterError("EMPTY_BATCH", "Release batch must contain at least one case")

    results: List[Dict[str, Any]] = []
    allowed = 0
    blocked = 0
    baseline_matched = 0
    combined_matched = 0
    has_expected = True

    for case in cases:
        res = evaluate_release_gate(case, fetcher=fetcher, base_url=base_url, packs=packs, min_score=min_score)
        results.append(res)
        if res["decision"] == "ALLOW":
            allowed += 1
        else:
            blocked += 1

        expected = case.get("expected_decision")
        if expected in ("ALLOW", "BLOCK"):
            baseline_decision = "ALLOW" if res["workspace_passed"] else "BLOCK"
            if baseline_decision == expected:
                baseline_matched += 1
            if res["decision"] == expected:
                combined_matched += 1
        else:
            has_expected = False

    rows_in = len(cases)
    return {
        "rows_in": rows_in,
        "allowed": allowed,
        "blocked": blocked,
        "conservation_ok": rows_in == (allowed + blocked),
        "workspace_only_matched": baseline_matched if has_expected else None,
        "combined_matched": combined_matched if has_expected else None,
        "results": results,
    }
