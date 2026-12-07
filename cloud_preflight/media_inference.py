"""Multimodal audio-video synthesis and ML serving latency/backpressure preflight validator."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .preflight import PreflightConfigError, PreflightReport, audit_workspace

VALID_FRAMEWORKS = {"pytorch", "onnx", "safetensors", "tensorrt"}
VALID_MODALITIES = {"audio", "video", "tts", "avatar"}
VALID_DROP_POLICIES = {"reject", "shed", "backoff"}


def _pos_num(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and value > 0


def _num_in_range(value: Any, lo: float, hi: float) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and lo <= value <= hi


def extract_media_inference_spec(bundle: dict[str, Any]) -> dict[str, Any]:
    """Normalize a TTS/avatar model serving & backpressure bundle into preflight flags."""
    if not isinstance(bundle, dict):
        raise PreflightConfigError("MALFORMED_SPEC", "Media inference bundle must be a JSON object")
    if len(bundle) == 0:
        raise PreflightConfigError("EMPTY_SPEC", "Media inference bundle must be non-empty")

    pipelines = bundle.get("pipelines")
    if not isinstance(pipelines, list):
        raise PreflightConfigError("MALFORMED_SPEC", "'pipelines' must be a list")
    if len(pipelines) == 0:
        raise PreflightConfigError("EMPTY_SPEC", "'pipelines' list must be non-empty")

    queue = bundle.get("queue")
    if queue is not None and not isinstance(queue, dict):
        raise PreflightConfigError("MALFORMED_SPEC", "'queue' must be a JSON object when provided")
    ev = bundle.get("evaluation")
    if ev is not None and not isinstance(ev, dict):
        raise PreflightConfigError("MALFORMED_SPEC", "'evaluation' must be a JSON object when provided")

    inputs_ok: list[bool] = []
    models_ok: list[bool] = []
    latency_ok: list[bool] = []
    endpoints: list[str] = []

    for pipe in pipelines:
        if not isinstance(pipe, dict) or not str(pipe.get("name", "")).strip():
            raise PreflightConfigError("MALFORMED_SPEC", "Each pipeline must define a non-empty 'name'")
        sr = pipe.get("sampleRateHz")
        if sr is not None and (isinstance(sr, bool) or not isinstance(sr, (int, float))):
            raise PreflightConfigError("MALFORMED_SPEC", "'sampleRateHz' must be numeric")
        fps = pipe.get("fps")
        if fps is not None and (isinstance(fps, bool) or not isinstance(fps, (int, float))):
            raise PreflightConfigError("MALFORMED_SPEC", "'fps' must be numeric")

        mod = str(pipe.get("modality", "")).strip().lower()
        rate_ok = (sr is not None and _num_in_range(sr, 16000, 48000)) or (fps is not None and _num_in_range(fps, 24, 60))
        inputs_ok.append(mod in VALID_MODALITIES and rate_ok and _pos_num(pipe.get("maxDurationSec")) and _pos_num(pipe.get("maxBatchSize")))

        fw = str(pipe.get("framework", "")).strip().lower()
        digest = str(pipe.get("digest", "")).strip().lower()
        models_ok.append(fw in VALID_FRAMEWORKS and bool(digest) and digest != "latest" and _pos_num(pipe.get("gpuMemoryMb")))

        budget = pipe.get("p95BudgetMs")
        lat = pipe.get("p95LatencyMs")
        latency_ok.append(_pos_num(budget) and _pos_num(lat) and lat <= budget)

        ep = str(pipe.get("endpoint", "")).strip()
        if ep:
            endpoints.append(ep)

    q_obj = queue or {}
    drop_policy = str(q_obj.get("dropPolicy", "")).strip().lower()
    bp_ok = _pos_num(q_obj.get("maxQueueDepth")) and _pos_num(q_obj.get("workerCount")) and drop_policy in VALID_DROP_POLICIES

    ev_obj = ev or {}
    metrics = ev_obj.get("metrics")
    metrics_ok = isinstance(metrics, list) and len(metrics) > 0 and all(isinstance(m, str) and bool(m.strip()) for m in metrics)
    eval_ok = ev_obj.get("evalGateEnabled") is True and metrics_ok and _pos_num(ev_obj.get("minEvalCases"))

    return {
        "pipeline_inputs_bounded": all(inputs_ok),
        "model_artifacts_pinned": all(models_ok),
        "latency_budget_enforced": all(latency_ok),
        "backpressure_queue_bounded": bp_ok,
        "quality_eval_gate_enabled": eval_ok,
        "endpoint_urls": endpoints,
    }


def audit_media_inference(
    bundle: dict[str, Any],
    *,
    target_name: str = "media-inference",
    packs: list[str] | None = None,
    min_score: int = 80,
    packs_dir: Path | None = None,
) -> PreflightReport:
    """Evaluate a TTS/avatar ML serving bundle against the media_inference pack."""
    spec = extract_media_inference_spec(bundle)
    return audit_workspace(
        spec,
        packs if packs is not None else ["media_inference"],
        target_name=target_name,
        min_score=min_score,
        packs_dir=packs_dir,
    )
