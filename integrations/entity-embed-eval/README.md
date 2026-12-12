# Combined Cloud Preflight & Retrieval Quality Gate (`entity-embed-eval`)

Together, `cloud-workspace-preflight` and [`entity-embed-eval`](https://github.com/itsoumya-d/entity-embed-eval) gate AI search deployments on both cloud infrastructure posture (`audit_workspace`) and retrieval relevance (`python3 -m entity_embed_eval.cli benchmark`). Neither tool alone blocks both insecure cloud manifests and degraded RAG retrieval; together they enforce both before rollout.

Run end to end against a local checkout:
```bash
python3 integrations/entity-embed-eval/run_example.py --entity-embed-eval-dir ../entity-embed-eval
```

Measured before -> after: `workspace_only_matched = 2 / 3` -> combined `3 / 3` rollout cases matched (`6 / 6` tests passing in `tests/test_entity_embed_eval_integration.py`).
Limits: evaluates offline JSON manifests and judged query pairs via CLI subprocess rather than dialing live cloud APIs or live vector clusters.
