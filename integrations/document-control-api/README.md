# Integration: `document-control-api`

Together, `cloud-workspace-preflight` and `document-control-api` gate conversational-AI releases on both cloud workspace security (`audit_workspace` with the `conversational_ai` pack) and approved grounding document versions (`GET /documents/:id/approval`). Neither repository copies the other's code.

Run offline with fixtures (or pass `--api-base-url http://127.0.0.1:3000` against a live `document-control-api` instance):

```bash
python3 integrations/document-control-api/run_example.py --use-fixture-runner && pytest -v tests/test_document_control_api_integration.py
```

Measured on `fixtures/approval_cases.json` (`6` cases): workspace-only baseline **`3 / 6`** -> combined gate **`6 / 6`** (`rows_in = 6`, `allowed = 1`, `blocked = 5`, `conservation_ok = true`, blocking draft, stale, and deprecated grounding documents even when workspace config passes).

Limits: calls `GET /documents/:id/approval` synchronously over HTTP; does not manage authentication refreshes or push notifications.
