Together, `cloud-workspace-preflight` and `surface-karya` combine AWS/Docker/privacy workspace preflight checks (`audit_workspace`) with Generative UI surface rubric verification via `python3 -m surface_karya.cli verify` so a rollout passes only when both gates succeed (`exit 0`).
Run the combined example from this repo: `python3 integrations/surface-karya/run_example.py --surface-karya-dir ../surface-karya`
Measured before -> after on `rollout_cases.json`: `0 / 2 -> 2 / 2` expected rollout gates matched (`elapsed_ms: 237.32 ms`, `6 / 6` pytest integration tests passing in `0.79s`).
