# Combined Cloud Preflight & LLM Control Plane Compliance Gate

Together, `cloud-workspace-preflight` and [`llm-control-plane`](https://github.com/itsoumya-d/llm-control-plane) enforce both cloud infrastructure controls (`audit_workspace`) and LLM gateway envelope/audit-chain governance (`python3 -m llm_control_plane.cli health` and `verify --input`) before deployment.

Run: `python3 integrations/llm-control-plane/run_example.py --eval` (or against a local checkout with `--llm-control-plane-dir ../llm-control-plane`, and `pytest -v tests/test_llm_control_plane_integration.py`).

Limits: offline evaluation runs against static deployment fixtures and invokes `llm-control-plane` via its CLI subprocess without calling live cloud accounts or hosted model APIs.
