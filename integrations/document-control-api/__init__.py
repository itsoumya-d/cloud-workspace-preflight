"""Bridge combining cloud-workspace-preflight with document-control-api approval checks."""

from .adapter import (
    DocumentControlAdapterError,
    evaluate_release_gate,
    fetch_document_approval,
    run_release_batch,
)

__all__ = [
    "DocumentControlAdapterError",
    "evaluate_release_gate",
    "fetch_document_approval",
    "run_release_batch",
]
