"""Integration adapter combining cloud-workspace-preflight with factory-monitor."""

from .adapter import (
    FactoryMonitorAdapterError,
    evaluate_combined_deployment,
    evaluate_factory_ops_snapshot,
    fetch_factory_snapshot,
)

__all__ = [
    "FactoryMonitorAdapterError",
    "evaluate_combined_deployment",
    "evaluate_factory_ops_snapshot",
    "fetch_factory_snapshot",
]
