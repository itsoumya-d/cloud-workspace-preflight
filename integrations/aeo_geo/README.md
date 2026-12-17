## Governance & Compliance Bridge (`aeo_geo`)

Together, `cloud-workspace-preflight` and `aeo_geo` combine AWS/Kubernetes workspace preflight checks (`audit_workspace`) with `aeo_geo`'s country rule packs (`packs/sg/rules.json`) and watch freshness index (`watch/latest.json`) across PDPA DPO/privacy/72h-breach and IRAS GST display obligations (`7/12` infra-only baseline -> `12/12` combined decisions).
Run: `python3 integrations/aeo_geo/run_example.py --eval` (or `python3 -m pytest -v tests/test_aeo_geo_integration.py`).
Limits: Reads `aeo_geo` public pack and watch JSON files from a local checkout or bundled fixtures offline without calling live AWS APIs or hosted audit endpoints.
