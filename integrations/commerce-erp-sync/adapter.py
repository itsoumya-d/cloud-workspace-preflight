"""HTTP API bridge invoking commerce-erp-sync alongside cloud-workspace-preflight."""
from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from cloud_preflight.preflight import audit_workspace  # noqa: E402


class CommerceErpAdapterError(RuntimeError):
    """Raised on malformed rollout input or unreachable commerce-erp-sync service."""


def resolve_commerce_url(commerce_url: str | None = None) -> str:
    """Resolve and validate the base URL of a running commerce-erp-sync server."""
    raw = (commerce_url if commerce_url is not None else os.environ.get("COMMERCE_ERP_URL", "")).strip()
    if not raw or not (raw.startswith("http://") or raw.startswith("https://")):
        raise CommerceErpAdapterError(
            "Missing valid commerce-erp-sync URL. Start the server with "
            "`uvicorn commerceerp.api:app --port 8000` and pass --commerce-url http://127.0.0.1:8000 "
            "or set COMMERCE_ERP_URL."
        )
    return raw.rstrip("/")


def _request_json(url: str, *, payload: dict[str, Any] | None = None) -> tuple[int, dict[str, Any]]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if payload is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method="POST" if data else "GET")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=5) as resp:
            return int(resp.status), json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(body) if body.strip() else {}
        except json.JSONDecodeError:
            parsed = {"detail": body.strip()}
        return int(exc.code), parsed
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
        raise CommerceErpAdapterError(f"commerce-erp-sync request failed ({url}): {exc}") from exc


def check_erp_health(base_url: str) -> bool:
    """Verify GET /health returns status='ok'."""
    status, data = _request_json(f"{base_url}/health")
    if status != 200 or data.get("status") != "ok":
        raise CommerceErpAdapterError(f"commerce-erp-sync unhealthy at {base_url}/health (status={status})")
    return True


def evaluate_combined_rollout(case: dict[str, Any], *, commerce_url: str | None = None) -> dict[str, Any]:
    """Gate one rollout across workspace security packs and commerce-erp-sync endpoints."""
    if not isinstance(case, dict) or not case:
        raise CommerceErpAdapterError("Rollout case must be a non-empty JSON object")
    if not isinstance(case.get("workspace_manifest"), dict) or not case["workspace_manifest"]:
        raise CommerceErpAdapterError("Rollout case must include non-empty workspace_manifest")

    base_url = resolve_commerce_url(commerce_url)
    check_erp_health(base_url)

    target_name = str(case.get("target_name") or case.get("case_id") or "commerce-rollout")
    packs = list(case.get("packs") or ["aws", "k8s"])
    ws_report = audit_workspace(case["workspace_manifest"], packs, target_name=target_name)

    ps = case.get("product_sync") or {}
    oi = case.get("order_intake") or {}
    erp_rows = list(case.get("reconcile_erp") or [])

    _, sync_res = _request_json(
        f"{base_url}/products/sync",
        payload={"source_system": str(ps.get("source_system") or "shopify"), "records": list(ps.get("records") or [])},
    )
    order_status, order_res = _request_json(
        f"{base_url}/orders",
        payload={"source_system": str(oi.get("source_system") or "shopify"), "order": dict(oi.get("order") or {})},
    )
    _, rec_res = _request_json(f"{base_url}/reconcile", payload={"erp": erp_rows})

    erp_rejected = int(sync_res.get("rejected", 0))
    order_accepted = order_status == 200 and bool(order_res.get("order_id"))
    discrepancies = list(rec_res.get("discrepancies", []))
    combined_passed = bool(ws_report.passed and erp_rejected == 0 and order_accepted and len(discrepancies) == 0)

    return {
        "case_id": str(case.get("case_id") or target_name),
        "workspace_passed": bool(ws_report.passed),
        "workspace_score": int(ws_report.score),
        "erp_rejected": erp_rejected,
        "order_accepted": order_accepted,
        "discrepancy_count": len(discrepancies),
        "combined_passed": combined_passed,
        "exit_code": 0 if combined_passed else 2,
    }
