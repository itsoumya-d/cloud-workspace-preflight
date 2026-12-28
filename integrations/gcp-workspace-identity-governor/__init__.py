"""Integration adapter joining cloud-workspace-preflight with gcp-workspace-identity-governor."""

from .adapter import (
    GovernorAdapterError,
    evaluate_governed_rollout_batch,
    run_ml_gate,
)

__all__ = [
    "GovernorAdapterError",
    "evaluate_governed_rollout_batch",
    "run_ml_gate",
]
