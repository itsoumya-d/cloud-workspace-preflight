"""Tests for multimodal audio-video & TTS model serving preflight."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from cloud_preflight import PreflightConfigError, audit_media_inference, verify_report
from cloud_preflight.bench import FLAWED_MEDIA_INFERENCE_BUNDLE, HARDENED_MEDIA_INFERENCE_BUNDLE
from cloud_preflight.cli import main


def test_normal_hardened_and_flawed_media_inference_bundles() -> None:
    hardened = audit_media_inference(HARDENED_MEDIA_INFERENCE_BUNDLE, target_name="prod-tts-avatar")
    assert hardened.passed is True
    assert hardened.score == 100
    assert hardened.failed_count == 0
    assert hardened.evaluated_rules_count == 6

    flawed = audit_media_inference(FLAWED_MEDIA_INFERENCE_BUNDLE, target_name="flawed-tts-avatar")
    assert flawed.passed is False
    assert flawed.score == 0
    assert flawed.failed_count == 6
    assert flawed.critical_failures == 3


def test_empty_inputs_raise_empty_spec() -> None:
    with pytest.raises(PreflightConfigError) as exc_empty:
        audit_media_inference({})
    assert exc_empty.value.code == "EMPTY_SPEC"

    with pytest.raises(PreflightConfigError) as exc_models:
        audit_media_inference({"pipelines": []})
    assert exc_models.value.code == "EMPTY_SPEC"


def test_malformed_inputs_raise_malformed_spec() -> None:
    with pytest.raises(PreflightConfigError) as exc_type:
        audit_media_inference("bad-spec")  # type: ignore[arg-type]
    assert exc_type.value.code == "MALFORMED_SPEC"

    with pytest.raises(PreflightConfigError) as exc_pipe:
        audit_media_inference({"pipelines": [{"name": "tts"}], "queue": "bad"})
    assert exc_pipe.value.code == "MALFORMED_SPEC"

    with pytest.raises(PreflightConfigError) as exc_bool:
        audit_media_inference({
            "pipelines": [{"name": "tts", "modality": "audio", "sampleRateHz": True, "maxDurationSec": 30, "maxBatchSize": 8, "framework": "pytorch", "digest": "sha256:abc", "gpuMemoryMb": 4096, "p95BudgetMs": 180, "p95LatencyMs": 120, "endpoint": "https://tts.example.com"}],
            "queue": {"maxQueueDepth": 64, "workerCount": 4, "dropPolicy": "shed"},
            "evaluation": {"evalGateEnabled": True, "metrics": ["mos"], "minEvalCases": 50},
        })
    assert exc_bool.value.code == "MALFORMED_SPEC"


def test_boundary_values_for_latency_budget_and_queue_depth() -> None:
    exact_budget = json.loads(json.dumps(HARDENED_MEDIA_INFERENCE_BUNDLE))
    exact_budget["pipelines"][0]["p95LatencyMs"] = exact_budget["pipelines"][0]["p95BudgetMs"]
    exact_budget["queue"]["maxQueueDepth"] = 1
    assert audit_media_inference(exact_budget).passed is True

    over_budget = json.loads(json.dumps(HARDENED_MEDIA_INFERENCE_BUNDLE))
    over_budget["pipelines"][0]["p95LatencyMs"] = over_budget["pipelines"][0]["p95BudgetMs"] + 1
    over_budget["queue"]["maxQueueDepth"] = 0
    failed = {f.rule_id for f in audit_media_inference(over_budget).findings if not f.passed}
    assert "MI-LAT-001" in failed
    assert "MI-BP-001" in failed


def test_dependency_failure_missing_pack_and_cli_missing_file(tmp_path: Path) -> None:
    with pytest.raises(PreflightConfigError) as exc_pack:
        audit_media_inference(HARDENED_MEDIA_INFERENCE_BUNDLE, packs_dir=tmp_path / "missing-packs")
    assert exc_pack.value.code == "PACK_NOT_FOUND"
    assert main(["audit-media-inference", str(tmp_path / "missing.json")]) == 1


def test_property_score_conservation_monotonicity_and_rubric() -> None:
    rep = audit_media_inference(HARDENED_MEDIA_INFERENCE_BUNDLE)
    assert rep.passed_count + rep.failed_count == rep.evaluated_rules_count
    assert 0 <= rep.score <= rep.max_score == 100
    assert verify_report(rep.to_dict())["score"] == 100

    degraded = json.loads(json.dumps(HARDENED_MEDIA_INFERENCE_BUNDLE))
    degraded["pipelines"][0]["endpoint"] = "http://tts.internal"
    degraded["pipelines"][0]["digest"] = "latest"
    degraded_rep = audit_media_inference(degraded)
    assert degraded_rep.score < rep.score


def test_cli_audit_media_inference_writes_ledger(tmp_path: Path) -> None:
    bundle_path = tmp_path / "media.json"
    ledger_path = tmp_path / "ledger.jsonl"
    bundle_path.write_text(json.dumps(HARDENED_MEDIA_INFERENCE_BUNDLE), encoding="utf-8")
    assert main(["audit-media-inference", str(bundle_path), "--ledger", str(ledger_path)]) == 0
    assert len(ledger_path.read_text(encoding="utf-8").strip().splitlines()) == 1
