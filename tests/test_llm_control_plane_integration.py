import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
ADAPTER_PATH = ROOT / "integrations" / "llm-control-plane" / "adapter.py"
FIXTURE_PATH = ROOT / "integrations" / "llm-control-plane" / "fixtures" / "combined_eval.json"
EXAMPLE_PATH = ROOT / "integrations" / "llm-control-plane" / "run_example.py"
FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))

_SPEC = importlib.util.spec_from_file_location("lcp_bridge_test_mod", ADAPTER_PATH)
assert _SPEC is not None and _SPEC.loader is not None
_MOD = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = _MOD
_SPEC.loader.exec_module(_MOD)

LlmControlPlaneBridgeError = _MOD.LlmControlPlaneBridgeError
LlmControlPlaneCliClient = _MOD.LlmControlPlaneCliClient
evaluate_combined_compliance_suite = _MOD.evaluate_combined_compliance_suite
evaluate_combined_rollout = _MOD.evaluate_combined_rollout


def _make_stub(tmp_path: Path, mode: str = "healthy") -> Path:
    stub = tmp_path / f"lcp_stub_{mode}.py"
    stub.write_text(
        f'''import argparse, json, sys
from pathlib import Path
p = argparse.ArgumentParser()
sub = p.add_subparsers(dest="cmd", required=True)
sub.add_parser("health")
vp = sub.add_parser("verify")
vp.add_argument("--input", required=True)
args = p.parse_args()
if "{mode}" == "crash":
    sys.stderr.write("fatal cli failure")
    sys.exit(9)
if "{mode}" == "bad_json":
    print("{{not-json")
    sys.exit(0)
if args.cmd == "health":
    degraded = "{mode}" == "degraded"
    print(json.dumps({{"status": "degraded" if degraded else "healthy", "audit_chain_valid": not degraded}}))
    sys.exit(1 if degraded else 0)
d = json.loads(Path(args.input).read_text(encoding="utf-8"))
req = {{"text", "provider", "model", "usage", "cost_usd", "latency_ms", "trace_id", "audit_seq"}}
score = 0
if req.issubset(d.keys()): score += 20
if isinstance(d.get("trace_id"), str) and d["trace_id"].strip() and d["trace_id"] == d["trace_id"].strip(): score += 10
u = d.get("usage") if isinstance(d.get("usage"), dict) else {{}}
pt, ct, tt = u.get("prompt_tokens", -1), u.get("completion_tokens", -1), u.get("total_tokens", -1)
if min(pt, ct) >= 0 and tt == pt + ct: score += 20
if isinstance(d.get("cost_usd"), (int, float)) and d["cost_usd"] >= 0 and isinstance(d.get("latency_ms"), (int, float)) and d["latency_ms"] >= 0: score += 20
if isinstance(d.get("text"), str) and d["text"].strip() and isinstance(d.get("provider"), str) and d["provider"].strip(): score += 30
passed = score >= 80
print(json.dumps({{"score": score, "threshold": 80, "passed": passed}}))
sys.exit(0 if passed else 2)
''',
        encoding="utf-8",
    )
    return stub


def test_combined_rollout_approves_compliant_bundle(tmp_path: Path):
    client = LlmControlPlaneCliClient((sys.executable, str(_make_stub(tmp_path))))
    case = FIXTURE["cases"][0]
    res = evaluate_combined_rollout(case["manifest"], case["gatewayEnvelope"], FIXTURE["packs"], client)
    assert res.approved is True
    assert res.infra_score == 100
    assert res.gateway_score == 100
    assert res.audit_chain_valid is True


def test_combined_rollout_blocks_failing_gateway_envelope(tmp_path: Path):
    client = LlmControlPlaneCliClient((sys.executable, str(_make_stub(tmp_path))))
    case = FIXTURE["cases"][6]
    res = evaluate_combined_rollout(case["manifest"], case["gatewayEnvelope"], FIXTURE["packs"], client)
    assert res.infra_passed is True
    assert res.gateway_passed is False
    assert res.approved is False
    assert any(r.startswith("gateway_verify_failed:") for r in res.blocked_reasons)


def test_combined_rollout_blocks_degraded_audit_chain(tmp_path: Path):
    client = LlmControlPlaneCliClient((sys.executable, str(_make_stub(tmp_path, "degraded"))))
    case = FIXTURE["cases"][0]
    res = evaluate_combined_rollout(case["manifest"], case["gatewayEnvelope"], FIXTURE["packs"], client)
    assert res.approved is False
    assert "gateway_health_degraded" in res.blocked_reasons


def test_cli_errors_and_bad_json_raise_typed_errors(tmp_path: Path):
    with pytest.raises(LlmControlPlaneBridgeError) as bad_cfg:
        LlmControlPlaneCliClient((), timeout_s=5.0)
    assert bad_cfg.value.code == "INVALID_CONFIG"

    with pytest.raises(LlmControlPlaneBridgeError) as crash_err:
        LlmControlPlaneCliClient((sys.executable, str(_make_stub(tmp_path, "crash")))).health()
    assert crash_err.value.code == "CLI_ERROR"

    with pytest.raises(LlmControlPlaneBridgeError) as json_err:
        LlmControlPlaneCliClient((sys.executable, str(_make_stub(tmp_path, "bad_json")))).health()
    assert json_err.value.code == "MALFORMED_RESPONSE"


def test_ten_case_suite_before_after_accuracy(tmp_path: Path):
    client = LlmControlPlaneCliClient((sys.executable, str(_make_stub(tmp_path))))
    summary = evaluate_combined_compliance_suite(FIXTURE, client)
    assert summary["total"] == 10
    assert summary["infra_only_correct"] == 5
    assert summary["combined_correct"] == 10
    assert summary["infra_only_accuracy"] == 0.5
    assert summary["combined_accuracy"] == 1.0


def test_run_example_end_to_end():
    proc = subprocess.run(
        [sys.executable, str(EXAMPLE_PATH), "--eval"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    parsed = json.loads(proc.stdout)
    assert parsed["total"] == 10
    assert parsed["infra_only_correct"] == 5
    assert parsed["combined_correct"] == 10
