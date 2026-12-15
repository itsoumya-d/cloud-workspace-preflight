"""Integration tests combining cloud-workspace-preflight with certiflow-ai."""
from __future__ import annotations

import http.server
import importlib.util
import json
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parent.parent
INTEGRATION_DIR = ROOT / "integrations" / "certiflow-ai"
FIXTURE_PATH = INTEGRATION_DIR / "fixtures" / "compliance_preflight_cases.json"
RUN_EXAMPLE_PATH = INTEGRATION_DIR / "run_example.py"


def _load_adapter():
    spec = importlib.util.spec_from_file_location("certiflow_adapter", INTEGRATION_DIR / "adapter.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _start_stub_server(
    *,
    verify_statuses: list[str] | None = None,
    export_score: int = 92,
    health_status: str = "healthy",
    http_error: int | None = None,
    malformed_json: bool = False,
    delay_s: float = 0.0,
) -> tuple[http.server.ThreadingHTTPServer, str]:
    statuses = list(verify_statuses or ["pass", "pass"])
    state = {"idx": 0}

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send(self, code: int, payload: str) -> None:
            raw = payload.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802
            if delay_s > 0:
                time.sleep(delay_s)
            if http_error is not None:
                self._send(http_error, json.dumps({"error": "upstream error"}))
                return
            if malformed_json:
                self._send(200, "not-valid-json{")
                return
            if self.path == "/api/health":
                self._send(200, json.dumps({"status": health_status, "version": "1.0.0-mvp"}))
                return
            if self.path.startswith("/api/export"):
                self._send(
                    200,
                    json.dumps(
                        {
                            "generatedAt": "2026-12-15T00:00:00.000Z",
                            "complianceSummary": {
                                "overallScore": export_score,
                                "totalControls": 10,
                                "passingControls": round(export_score / 10),
                                "failingControls": max(0, 10 - round(export_score / 10)),
                                "pendingControls": 0,
                            },
                            "frameworks": [{"id": "soc2", "name": "SOC 2", "complianceScore": export_score}],
                        }
                    ),
                )
                return
            self._send(404, json.dumps({"error": "not found"}))

        def do_POST(self) -> None:  # noqa: N802
            if delay_s > 0:
                time.sleep(delay_s)
            if http_error is not None:
                self._send(http_error, json.dumps({"error": "upstream error"}))
                return
            if malformed_json:
                self._send(200, "corrupt-json")
                return
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
            if self.path == "/api/verify":
                st = statuses[state["idx"] % len(statuses)]
                state["idx"] += 1
                self._send(
                    200,
                    json.dumps(
                        {
                            "controlId": body.get("controlId"),
                            "controlName": body.get("controlName"),
                            "verificationMethod": "computer-use",
                            "status": st,
                            "confidence": 0.95,
                            "timestamp": "2026-12-15T00:00:00.000Z",
                        }
                    ),
                )
                return
            self._send(404, json.dumps({"error": "not found"}))

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    return srv, f"http://127.0.0.1:{port}"


def _unused_port_url() -> str:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return f"http://127.0.0.1:{s.getsockname()[1]}"


def test_1_normal_compliant_workspace_passes() -> None:
    mod = _load_adapter()
    fx = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    srv, url = _start_stub_server(verify_statuses=["pass", "pass"], export_score=92)
    try:
        client = mod.CertiFlowHttpClient(url)
        res = mod.evaluate_governed_workspace(
            fx["clean_workspace"],
            fx["packs"],
            fx["controls"],
            client=client,
            framework_id=fx["framework_id"],
            min_compliance_score=fx["min_compliance_score"],
        )
        assert res["allowed"] is True
        assert res["exit_code"] == 0
        assert res["workspace_passed"] is True
        assert res["compliance_passed"] is True
        assert res["framework_score"] == 92
        assert res["blockers"] == []
    finally:
        srv.shutdown()


def test_2_failing_control_or_low_export_blocks_clean_workspace() -> None:
    mod = _load_adapter()
    fx = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    srv_fail, url_fail = _start_stub_server(verify_statuses=["fail", "pass"], export_score=92)
    srv_low, url_low = _start_stub_server(verify_statuses=["pass", "pass"], export_score=60)
    try:
        r1 = mod.evaluate_governed_workspace(
            fx["clean_workspace"],
            fx["packs"],
            fx["controls"],
            client=mod.CertiFlowHttpClient(url_fail),
            framework_id=fx["framework_id"],
            min_compliance_score=fx["min_compliance_score"],
        )
        assert r1["workspace_passed"] is True
        assert r1["compliance_passed"] is False
        assert r1["allowed"] is False
        assert r1["exit_code"] == 2
        assert any("CC6.1" in b for b in r1["blockers"])

        r2 = mod.evaluate_governed_workspace(
            fx["clean_workspace"],
            fx["packs"],
            fx["controls"],
            client=mod.CertiFlowHttpClient(url_low),
            framework_id=fx["framework_id"],
            min_compliance_score=fx["min_compliance_score"],
        )
        assert r2["workspace_passed"] is True
        assert r2["allowed"] is False
        assert r2["exit_code"] == 2
    finally:
        srv_fail.shutdown()
        srv_low.shutdown()


def test_3_empty_and_malformed_inputs_raise_clear_errors() -> None:
    mod = _load_adapter()
    fx = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    with pytest.raises(mod.CertiFlowAdapterError) as exc_url:
        mod.CertiFlowHttpClient("   ")
    assert exc_url.value.code == "INVALID_CONFIG"

    with pytest.raises(mod.CertiFlowAdapterError) as exc_to:
        mod.CertiFlowHttpClient("http://127.0.0.1:3000", timeout_s=0)
    assert exc_to.value.code == "INVALID_CONFIG"

    client = mod.CertiFlowHttpClient("http://127.0.0.1:3000")
    with pytest.raises(mod.CertiFlowAdapterError) as exc_ctrl:
        mod.evaluate_governed_workspace(
            fx["clean_workspace"],
            fx["packs"],
            [],
            client=client,
        )
    assert exc_ctrl.value.code == "INVALID_INPUT"


def test_4_boundary_compliance_score_threshold() -> None:
    mod = _load_adapter()
    fx = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    srv_ok, url_ok = _start_stub_server(verify_statuses=["pass", "pass"], export_score=80)
    srv_bad, url_bad = _start_stub_server(verify_statuses=["pass", "pass"], export_score=79)
    try:
        r_ok = mod.evaluate_governed_workspace(
            fx["clean_workspace"],
            fx["packs"],
            fx["controls"],
            client=mod.CertiFlowHttpClient(url_ok),
            min_compliance_score=80,
        )
        r_bad = mod.evaluate_governed_workspace(
            fx["clean_workspace"],
            fx["packs"],
            fx["controls"],
            client=mod.CertiFlowHttpClient(url_bad),
            min_compliance_score=80,
        )
        assert r_ok["allowed"] is True and r_ok["exit_code"] == 0
        assert r_bad["allowed"] is False and r_bad["exit_code"] == 2
    finally:
        srv_ok.shutdown()
        srv_bad.shutdown()


def test_5_upstream_timeout_http_error_and_malformed_json() -> None:
    mod = _load_adapter()
    fx = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))

    # Unreachable / silent host
    dead_client = mod.CertiFlowHttpClient(_unused_port_url(), timeout_s=0.3)
    with pytest.raises(mod.CertiFlowAdapterError) as exc_conn:
        dead_client.check_health()
    assert exc_conn.value.code == "API_ERROR"

    # Late response triggering timeout
    srv_slow, url_slow = _start_stub_server(delay_s=0.4)
    # HTTP 500 response
    srv_err, url_err = _start_stub_server(http_error=500)
    # Malformed JSON response
    srv_bad, url_bad = _start_stub_server(malformed_json=True)
    try:
        with pytest.raises(mod.CertiFlowAdapterError) as exc_late:
            mod.CertiFlowHttpClient(url_slow, timeout_s=0.1).verify_control(fx["controls"][0])
        assert exc_late.value.code == "API_ERROR"

        with pytest.raises(mod.CertiFlowAdapterError) as exc_500:
            mod.CertiFlowHttpClient(url_err).verify_control(fx["controls"][0])
        assert exc_500.value.code == "API_ERROR"

        with pytest.raises(mod.CertiFlowAdapterError) as exc_json:
            mod.CertiFlowHttpClient(url_bad).fetch_export_report("soc2")
        assert exc_json.value.code == "MALFORMED_RESPONSE"
    finally:
        srv_slow.shutdown()
        srv_err.shutdown()
        srv_bad.shutdown()


def test_6_twelve_case_eval_and_run_example_subprocess() -> None:
    mod = _load_adapter()
    fx = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    servers: list[http.server.ThreadingHTTPServer] = []

    def client_factory(case: dict[str, Any]):
        srv, url = _start_stub_server(
            verify_statuses=case["verifyStatuses"],
            export_score=case["exportScore"],
        )
        servers.append(srv)
        return mod.CertiFlowHttpClient(url)

    try:
        summary = mod.run_governance_benchmark(
            fx["judged_cases"],
            fx["clean_workspace"],
            fx["packs"],
            fx["controls"],
            client_factory=client_factory,
            framework_id=fx["framework_id"],
            min_compliance_score=fx["min_compliance_score"],
        )
        assert summary["total_cases"] == 12
        assert summary["baseline_matched"] == 7
        assert summary["governed_matched"] == 12
        assert summary["accuracy"] == 1.0
    finally:
        for srv in servers:
            srv.shutdown()

    srv_e2e, url_e2e = _start_stub_server(verify_statuses=["pass", "pass"], export_score=92)
    try:
        proc = subprocess.run(
            [sys.executable, str(RUN_EXAMPLE_PATH), "--url", url_e2e],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0
        out = json.loads(proc.stdout)
        assert out["health_status"] == "healthy"
        assert out["framework_score"] == 92
        assert out["allowed"] is True
        assert out["exit_code"] == 0
    finally:
        srv_e2e.shutdown()
