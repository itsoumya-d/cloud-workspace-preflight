"""Integration bridge combining cloud-workspace-preflight with industrial-telemetry-sentinel."""

from .adapter import (
    TelemetryBridgeError,
    evaluate_telemetry_workspace_batch,
    run_telemetry_verify,
)

__all__ = [
    "TelemetryBridgeError",
    "evaluate_telemetry_workspace_batch",
    "run_telemetry_verify",
]
