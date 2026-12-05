"""Tests for Docker web-app and privacy compliance preflight packs and Dockerfile parser."""

from __future__ import annotations

from pathlib import Path

import pytest

from cloud_preflight import PreflightConfigError
from cloud_preflight.bench import run_service_benchmark
from cloud_preflight.service_preflight import (
    audit_dockerfile_service,
    extract_docker_service_spec,
)

GOOD_DOCKERFILE = """
FROM python:3.11-slim
RUN adduser --disabled-password appuser
USER appuser
HEALTHCHECK --interval=30s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health')"
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
""".strip()

GOOD_RUNTIME = {
    "cors_allow_origins": ["https://app.example.com"],
    "pii_redaction_enabled": True,
    "tls_in_transit_enforced": True,
    "data_retention_days": 90,
    "consent_opt_out_supported": True,
}


def test_normal_case_container_webapp_and_privacy_audit() -> None:
    report = audit_dockerfile_service(GOOD_DOCKERFILE, GOOD_RUNTIME, target_name="fastapi-web")
    assert report.passed is True
    assert report.score == 100
    assert report.evaluated_rules_count == 8
    assert report.failed_count == 0


def test_empty_input_rejected() -> None:
    with pytest.raises(PreflightConfigError) as exc_df:
        extract_docker_service_spec("   ", GOOD_RUNTIME)
    assert exc_df.value.code == "EMPTY_DOCKERFILE"

    with pytest.raises(PreflightConfigError) as exc_rt:
        audit_dockerfile_service(GOOD_DOCKERFILE, {})
    assert exc_rt.value.code == "EMPTY_SPEC"


def test_malformed_input_rejected() -> None:
    with pytest.raises(PreflightConfigError) as exc_from:
        extract_docker_service_spec("RUN echo no base image", GOOD_RUNTIME)
    assert exc_from.value.code == "MALFORMED_DOCKERFILE"

    with pytest.raises(PreflightConfigError) as exc_type:
        audit_dockerfile_service(GOOD_DOCKERFILE, ["not-a-dict"])  # type: ignore[arg-type]
    assert exc_type.value.code == "MALFORMED_SPEC"


def test_boundary_value_retention_days_and_pin_tag() -> None:
    zero_ret = audit_dockerfile_service(GOOD_DOCKERFILE, {**GOOD_RUNTIME, "data_retention_days": 0})
    assert zero_ret.failed_count == 1 and zero_ret.passed is True

    one_ret = audit_dockerfile_service(GOOD_DOCKERFILE, {**GOOD_RUNTIME, "data_retention_days": 1})
    assert one_ret.failed_count == 0 and one_ret.score == 100

    latest_df = "FROM node:20-alpine\nUSER node\nHEALTHCHECK CMD curl -f http://localhost:3000/health"
    assert audit_dockerfile_service(latest_df, GOOD_RUNTIME).passed is True
    unpinned = "FROM node:latest\nUSER node\nHEALTHCHECK CMD curl -f http://localhost:3000/health"
    rep_unpinned = audit_dockerfile_service(unpinned, GOOD_RUNTIME)
    assert rep_unpinned.passed is False and rep_unpinned.critical_failures == 1


def test_dependency_failure_missing_dockerfile_or_pack(tmp_path: Path) -> None:
    with pytest.raises(PreflightConfigError) as exc_pack:
        audit_dockerfile_service(GOOD_DOCKERFILE, GOOD_RUNTIME, packs_dir=tmp_path / "missing-packs")
    assert exc_pack.value.code == "PACK_NOT_FOUND"


def test_invariant_every_finding_has_source_url_and_benchmark() -> None:
    rep = audit_dockerfile_service(GOOD_DOCKERFILE, GOOD_RUNTIME)
    assert 0 <= rep.score <= 100
    assert rep.passed_count + rep.failed_count == rep.evaluated_rules_count
    assert all(f.source_url.startswith("https://") for f in rep.findings)

    bench = run_service_benchmark()
    assert bench["before_service_controls_caught"] == 0
    assert bench["after_service_controls_caught"] == 8
    assert bench["total_service_controls"] == 8
