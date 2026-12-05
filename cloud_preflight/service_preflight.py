"""Dockerfile + web application runtime manifest extraction and preflight auditing."""

from __future__ import annotations

from pathlib import Path
import re
from typing import Any

from .preflight import PreflightConfigError, PreflightReport, audit_workspace

_FROM_RE = re.compile(r"^\s*FROM\s+(?:--platform=\S+\s+)?([^\s#]+)", re.IGNORECASE | re.MULTILINE)
_USER_RE = re.compile(r"^\s*USER\s+([^\s#]+)", re.IGNORECASE | re.MULTILINE)
_HEALTH_RE = re.compile(r"^\s*HEALTHCHECK\b", re.IGNORECASE | re.MULTILINE)


def extract_docker_service_spec(dockerfile_text: str, runtime_config: dict[str, Any]) -> dict[str, Any]:
    """Normalize a Dockerfile and runtime metadata dict into a preflight manifest."""
    if not isinstance(dockerfile_text, str) or not dockerfile_text.strip():
        raise PreflightConfigError("EMPTY_DOCKERFILE", "Dockerfile content must be a non-empty string")
    if not isinstance(runtime_config, dict):
        raise PreflightConfigError("MALFORMED_SPEC", "runtime_config must be a JSON object dictionary")
    if len(runtime_config) == 0:
        raise PreflightConfigError("EMPTY_SPEC", "runtime_config must be non-empty")

    from_matches = _FROM_RE.findall(dockerfile_text)
    if not from_matches:
        raise PreflightConfigError("MALFORMED_DOCKERFILE", "Dockerfile must declare at least one FROM instruction")
    final_base = from_matches[-1].strip()
    if ":" not in final_base and "@" not in final_base:
        final_base = f"{final_base}:latest"

    user_matches = _USER_RE.findall(dockerfile_text)
    final_user = user_matches[-1].strip().lower() if user_matches else "root"
    non_root = final_user not in {"root", "0", "0:0"}
    has_health = bool(_HEALTH_RE.search(dockerfile_text)) or bool(runtime_config.get("healthcheck_endpoint_defined"))

    return {
        **runtime_config,
        "base_image_tag": final_base,
        "non_root_user_configured": non_root,
        "healthcheck_endpoint_defined": has_health,
    }


def audit_dockerfile_service(
    dockerfile_text: str,
    runtime_config: dict[str, Any],
    *,
    target_name: str = "service-container",
    packs: list[str] | None = None,
    min_score: int = 80,
    packs_dir: Path | None = None,
) -> PreflightReport:
    """Evaluate a Dockerfile and web runtime config against docker + privacy rule packs."""
    spec = extract_docker_service_spec(dockerfile_text, runtime_config)
    chosen_packs = packs if packs is not None else ["docker", "privacy"]
    return audit_workspace(
        spec,
        chosen_packs,
        target_name=target_name,
        min_score=min_score,
        packs_dir=packs_dir,
    )
