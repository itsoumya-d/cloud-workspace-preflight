"""Adapter combining cloud-workspace-preflight with database-operations-sentinel."""

from .adapter import (
    SentinelAdapterError,
    evaluate_combined_release,
    resolve_sentinel_dir,
    run_promise_cli,
)

__all__ = [
    "SentinelAdapterError",
    "evaluate_combined_release",
    "resolve_sentinel_dir",
    "run_promise_cli",
]
