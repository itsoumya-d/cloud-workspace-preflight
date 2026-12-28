# Integration: `gcp-workspace-identity-governor`

Combines `cloud-workspace-preflight` infrastructure checks (`audit_workspace`) with `gcp-workspace-identity-governor`'s public `python3 -m governor.ml_cicd_gate` CLI (least-privilege IAM, pinned `@sha256` image/dataset digests, secret hygiene, eval score, GPU budget, canary rollback).

Run: `python3 integrations/gcp-workspace-identity-governor/run_example.py --governor-dir ../gcp-workspace-identity-governor` (or pass `--use-fixture-runner` offline).

Limits: calls `governor.ml_cicd_gate` via subprocess without importing or copying its source; live cloud IAM/GPU APIs are not queried.
