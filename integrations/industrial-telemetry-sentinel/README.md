# cloud-workspace-preflight + industrial-telemetry-sentinel

Together, `cloud-workspace-preflight` and `industrial-telemetry-sentinel` validate AWS/Kubernetes compute infrastructure alongside OT device heartbeat freshness, stream lag SLAs, and payload integrity via `telemetry_sentinel.cli verify`, improving 12-case readiness decisions from `7/12` infra-only baseline to `12/12` (`approved=5`, `rejected=7`, `1` command).

Run: `python3 integrations/industrial-telemetry-sentinel/run_example.py` (or pass `--sentinel-dir=/path/to/industrial-telemetry-sentinel` to execute the sibling CLI subprocess directly).

Limits: enforces bounded queue sizes (`max_queue_size`) and invokes `industrial-telemetry-sentinel`'s CLI/JSON contract rather than bundling its OT rules in-process.
