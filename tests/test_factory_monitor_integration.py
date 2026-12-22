"""Integration tests combining cloud-workspace-preflight with factory-monitor HTTP APIs."""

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

from cloud_preflight import PreflightConfigError

ROOT = Path(__file__).resolve().parent.parent
INTEGRATION_DIR = ROOT / "integrations" / "factory-monitor"
FIXTURE_PATH = INTEGRATION_DIR / "fixtures" / "deployment_cases.json"
RUN_EXAMPLE_PATH = INTEGRATION_DIR / "run_example.py"


def _load_adapter() -> Any:
    spec = importlib.util.spec_from_file_location(
        "factory_monitor_adapter", INTEGRATION_DIR / "adapter.py"
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _start_mock_server(
    routes: dict[str, tuple[int, str]],
    seen_keys: list[str | None] | None = None,
) -> tuple[ThreadingHTTPServer, str]:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if seen_keys is not None:
                seen_keys.append(self.headers.get("X-Api-Key"))
            status, body = routes.get(self.path, (404, json.dumps({"error": "not found"})))
            data = body.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{port}"


def test_hardened_and_blocked_fixture_cases() -> None:
    mod = _load_adapter()
    cases = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))["cases"]

    res_ok = mod.evaluate_combined_deployment(cases[0])
    assert res_ok["azure_passed"] is True
    assert res_ok["azure_failed_rules"] == []
    assert res_ok["ops_ready"] is True
    assert res_ok["combined_passed"] is True
    assert res_ok["exit_code"] == 0

    res_bad = mod.evaluate_combined_deployment(cases[1])
    assert res_bad["azure_passed"] is False
    assert res_bad["ops_ready"] is False
    assert res_bad["combined_passed"] is False
    assert res_bad["exit_code"] == 2

    res_split = mod.evaluate_combined_deployment(cases[2])
    assert res_split["azure_passed"] is True
    assert res_split["ops_ready"] is False
    assert res_split["combined_passed"] is False
    assert res_split["exit_code"] == 2


def test_empty_and_malformed_inputs_rejected() -> None:
    mod = _load_adapter()
    cases = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))["cases"]

    with pytest.raises(mod.FactoryMonitorAdapterError):
        mod.evaluate_combined_deployment({})

    with pytest.raises(PreflightConfigError):
        mod.evaluate_combined_deployment(
            {"case_id": "bad-arm", "arm_template": {}, "ops_snapshot": cases[0]["ops_snapshot"]}
        )

    bad_bool_snapshot = dict(cases[0]["ops_snapshot"], outbox_dead_letter=False)
    with pytest.raises(mod.FactoryMonitorAdapterError, match="non-negative integer"):
        mod.evaluate_factory_ops_snapshot(bad_bool_snapshot)

    with pytest.raises(mod.FactoryMonitorAdapterError, match="must be a boolean"):
        mod.evaluate_factory_ops_snapshot(dict(cases[0]["ops_snapshot"], ready="yes"))


def test_boundary_dead_letter_and_variance_thresholds() -> None:
    mod = _load_adapter()
    base = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))["cases"][0]["ops_snapshot"]

    assert mod.evaluate_factory_ops_snapshot(dict(base, outbox_pending=100))["ops_ready"] is True
    over_pending = mod.evaluate_factory_ops_snapshot(dict(base, outbox_pending=101))
    assert over_pending["ops_ready"] is False
    assert over_pending["ops_findings"][0]["control_id"] == "fm_outbox_pending_bound"

    dead_letter = mod.evaluate_factory_ops_snapshot(dict(base, outbox_dead_letter=1))
    assert dead_letter["ops_ready"] is False
    assert dead_letter["ops_findings"][0]["control_id"] == "fm_outbox_dead_letter"

    variance = mod.evaluate_factory_ops_snapshot(dict(base, reconciliation_variances=1))
    assert variance["ops_ready"] is False
    assert variance["ops_findings"][0]["control_id"] == "fm_reconciliation_variance"


def test_live_http_server_integration_balanced() -> None:
    mod = _load_adapter()
    case = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))["cases"][0]
    seen_keys: list[str | None] = []
    routes = {
        "/healthz": (200, json.dumps({"status": "ok"})),
        "/readyz": (200, json.dumps({"ready": True})),
        "/api/v1/lifecycle": (
            200,
            json.dumps({"state": "running", "since": "2026-12-22T00:00:00Z", "reason": None}),
        ),
        "/api/v1/ops/metrics": (
            200,
            json.dumps(
                {
                    "sites": 4,
                    "dispensers": 16,
                    "transactions": 1200,
                    "outboxPending": 2,
                    "outboxSent": 1198,
                    "outboxDeadLetter": 0,
                    "reconciliationRuns": 12,
                    "reconciliationVariances": 0,
                }
            ),
        ),
    }
    server, base_url = _start_mock_server(routes, seen_keys=seen_keys)
    try:
        res = mod.evaluate_combined_deployment(
            case,
            api_base_url=base_url,
            ops_base_url=base_url,
            api_key="test-key-value",
        )
    finally:
        server.shutdown()
        server.server_close()

    assert res["mode"] == "live-http"
    assert res["combined_passed"] is True
    assert res["exit_code"] == 0
    assert seen_keys == ["test-key-value"] * 4


def test_live_http_server_503_and_invalid_json() -> None:
    mod = _load_adapter()
    case = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))["cases"][0]

    server_503, url_503 = _start_mock_server(
        {
            "/healthz": (200, json.dumps({"status": "ok"})),
            "/readyz": (503, json.dumps({"ready": False, "repo": "error"})),
            "/api/v1/lifecycle": (200, json.dumps({"state": "running"})),
            "/api/v1/ops/metrics": (
                200,
                json.dumps(
                    {
                        "sites": 2,
                        "outboxPending": 0,
                        "outboxDeadLetter": 0,
                        "reconciliationVariances": 0,
                    }
                ),
            ),
        }
    )
    try:
        res = mod.evaluate_combined_deployment(case, api_base_url=url_503)
    finally:
        server_503.shutdown()
        server_503.server_close()
    assert res["ops_ready"] is False
    assert res["exit_code"] == 2
    assert res["ops_findings"][0]["control_id"] == "fm_readyz"

    server_bad, url_bad = _start_mock_server({"/healthz": (200, "not-json")})
    try:
        with pytest.raises(mod.FactoryMonitorAdapterError, match="non-JSON"):
            mod.fetch_factory_snapshot(url_bad)
    finally:
        server_bad.shutdown()
        server_bad.server_close()


def test_live_http_server_unreachable_raises_actionable_error() -> None:
    mod = _load_adapter()
    server, url = _start_mock_server({})
    server.shutdown()
    server.server_close()
    with pytest.raises(mod.FactoryMonitorAdapterError, match="Could not reach factory-monitor"):
        mod.fetch_factory_snapshot(url, timeout_s=1.0)


def test_cli_run_example_and_p95_latency_budget() -> None:
    proc = subprocess.run(
        [sys.executable, str(RUN_EXAMPLE_PATH), "--measure-p95", "20"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
    summary = json.loads(proc.stdout)
    assert summary["cases_evaluated"] == 3
    assert summary["matched_expected"] == 3
    assert summary["iterations"] == 20
    assert summary["p95_ms"] < 50.0
