Together, `cloud-workspace-preflight` and `commerce-erp-sync` gate commerce deployments on both cloud workspace security (`audit_workspace`) and REST ERP catalog/order/reconciliation ledger verification (`GET /health`, `POST /products/sync`, `POST /orders`, `POST /reconcile`).
Run the combined example from this repo: `python3 integrations/commerce-erp-sync/run_example.py --commerce-url http://127.0.0.1:8000`
Measured before -> after on `rollout_cases.json`: workspace-only `2 / 3` -> combined **`3 / 3` rollout cases matched (`6 / 6` integration tests passing)**.
