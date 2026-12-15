"""Integration tests combining cloud-workspace-preflight with commerce-erp-sync HTTP APIs."""
from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from cloud_preflight.preflight import PreflightConfigError

ROOT = Path(__file__).resolve().parent.parent
INTEGRATION_DIR = ROOT / "integrations" / "commerce-erp-sync"
FIXTURE_PATH = INTEGRATION_DIR / "fixtures" / "rollout_cases.json"
RUN_EXAMPLE_PATH = INTEGRATION_DIR / "run_example.py"


def _load_adapter():
    adapter_path = INTEGRATION_DIR / "adapter.py"
    if not adapter_path.is_file():
        raise ImportError(f"Missing adapter module: {adapter_path}")
    spec = importlib.util.spec_from_file_location("commerce_erp_sync_adapter", adapter_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _start_stub_erp_server():
    stock_by_sku: dict[str, int] = {}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return None

        def _send(self, status: int, body: dict[str, Any]) -> None:
            raw = json.dumps(body).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            if self.path == "/health":
                self._send(200, {"status": "ok"})
            else:
                self._send(404, {"detail": "not found"})

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            payload = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
            if self.path == "/products/sync":
                rejected, dead_letters, created = 0, [], 0
                for rec in payload.get("records", []):
                    sku = str(rec.get("sku", "")).strip()
                    if not sku or float(rec.get("price", 0)) < 0:
                        rejected += 1
                        dead_letters.append({"sku": sku, "errors": ["invalid sku or price"]})
                    else:
                        stock_by_sku[sku] = int(rec.get("stock", 0))
                        created += 1
                self._send(200, {"source_system": payload.get("source_system", ""), "received": len(payload.get("records", [])), "created": created, "updated": 0, "unchanged": 0, "rejected": rejected, "dead_letters": dead_letters, "audit": []})
            elif self.path == "/orders":
                order = payload.get("order", {})
                items = order.get("items", [])
                if not order.get("order_id") or not items or any(i.get("sku") not in stock_by_sku or int(i.get("qty", 0)) > stock_by_sku[i["sku"]] for i in items):
                    self._send(422, {"detail": {"errors": ["unknown sku or insufficient stock"]}})
                    return
                total = 0.0
                for i in items:
                    stock_by_sku[i["sku"]] -= int(i["qty"])
                    total += int(i["qty"]) * float(i.get("unit_price", 0))
                self._send(200, {"order_id": order["order_id"], "status": "reserved", "total": f"{total:.2f}"})
            elif self.path == "/reconcile":
                discrepancies = []
                for erp_row in payload.get("erp", []):
                    sku = erp_row.get("sku")
                    actual = stock_by_sku.get(sku)
                    if actual != erp_row.get("stock"):
                        discrepancies.append({"sku": sku, "commerce_stock": actual, "erp_stock": erp_row.get("stock")})
                self._send(200, {"discrepancies": discrepancies})
            else:
                self._send(404, {"detail": "not found"})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


def test_clean_rollout_passes_both_gates() -> None:
    mod = _load_adapter()
    cases = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))["cases"]
    srv = _start_stub_erp_server()
    try:
        res = mod.evaluate_combined_rollout(cases[0], commerce_url=f"http://127.0.0.1:{srv.server_address[1]}")
        assert res["workspace_passed"] is True and res["workspace_score"] == 100
        assert res["erp_rejected"] == 0 and res["order_accepted"] is True and res["discrepancy_count"] == 0
        assert res["combined_passed"] is True and res["exit_code"] == 0
    finally:
        srv.shutdown()


def test_flawed_workspace_and_rejected_product_blocked() -> None:
    mod = _load_adapter()
    cases = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))["cases"]
    srv = _start_stub_erp_server()
    try:
        res = mod.evaluate_combined_rollout(cases[1], commerce_url=f"http://127.0.0.1:{srv.server_address[1]}")
        assert res["workspace_passed"] is False and res["erp_rejected"] == 1
        assert res["order_accepted"] is False and res["combined_passed"] is False and res["exit_code"] == 2
    finally:
        srv.shutdown()


def test_clean_workspace_with_reconcile_discrepancy_blocked() -> None:
    mod = _load_adapter()
    cases = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))["cases"]
    srv = _start_stub_erp_server()
    try:
        res = mod.evaluate_combined_rollout(cases[2], commerce_url=f"http://127.0.0.1:{srv.server_address[1]}")
        assert res["workspace_passed"] is True and res["erp_rejected"] == 0 and res["order_accepted"] is True
        assert res["discrepancy_count"] == 1 and res["combined_passed"] is False and res["exit_code"] == 2
    finally:
        srv.shutdown()


def test_empty_malformed_and_unreachable_endpoint_raise_error() -> None:
    mod = _load_adapter()
    with pytest.raises(mod.CommerceErpAdapterError):
        mod.evaluate_combined_rollout({}, commerce_url="http://127.0.0.1:9")
    with pytest.raises(mod.CommerceErpAdapterError):
        mod.evaluate_combined_rollout({"case_id": "unreachable", "workspace_manifest": {"ebs_encrypted": True}, "product_sync": {"source_system": "s", "records": [{}]}, "order_intake": {"order": {"order_id": "x"}}}, commerce_url="http://127.0.0.1:9")
    srv = _start_stub_erp_server()
    try:
        with pytest.raises(PreflightConfigError):
            mod.evaluate_combined_rollout({"case_id": "bad-pack", "packs": ["../bad"], "workspace_manifest": {"ebs_encrypted": True}, "product_sync": {"source_system": "s", "records": [{"sku": "A", "price": "1.00", "stock": 1}]}, "order_intake": {"order": {"order_id": "O1", "items": [{"sku": "A", "qty": 1, "unit_price": "1.00"}]}}}, commerce_url=f"http://127.0.0.1:{srv.server_address[1]}")
    finally:
        srv.shutdown()


def test_run_example_cli_exit_and_summary() -> None:
    _load_adapter()
    srv = _start_stub_erp_server()
    try:
        proc = subprocess.run(
            [sys.executable, str(RUN_EXAMPLE_PATH), "--commerce-url", f"http://127.0.0.1:{srv.server_address[1]}"],
            cwd=str(ROOT), capture_output=True, text=True, check=False,
        )
        assert proc.returncode == 0
        summary = json.loads(proc.stdout)
        assert summary["workspace_only_matched"] == 2 and summary["combined_matched"] == 3 and summary["cases_evaluated"] == 3
    finally:
        srv.shutdown()


def test_health_failure_surfaces_actionable_error() -> None:
    mod = _load_adapter()
    with pytest.raises(mod.CommerceErpAdapterError, match="uvicorn commerceerp.api:app"):
        mod.resolve_commerce_url(" ")
