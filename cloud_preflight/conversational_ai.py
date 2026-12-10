"""Conversational NLP/speech LLM chatbot and enterprise integration preflight validator."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .preflight import PreflightConfigError, PreflightReport, audit_workspace


def _is_positive_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and value > 0


def extract_conversational_ai_spec(bundle: dict[str, Any]) -> dict[str, Any]:
    """Normalize speech/text NLP chatbot, guardrails, and enterprise connector configs."""
    if not isinstance(bundle, dict):
        raise PreflightConfigError("MALFORMED_SPEC", "Conversational AI bundle must be a JSON object dictionary")
    if len(bundle) == 0:
        raise PreflightConfigError("EMPTY_SPEC", "Conversational AI bundle must be non-empty")

    channels = bundle.get("channels")
    if not isinstance(channels, dict):
        raise PreflightConfigError("MALFORMED_SPEC", "Bundle must define a 'channels' object")
    text_cfg = channels.get("text")
    speech_cfg = channels.get("speech")
    if not isinstance(text_cfg, dict) or not isinstance(speech_cfg, dict):
        raise PreflightConfigError("MALFORMED_SPEC", "'channels' must include 'text' and 'speech' objects")

    asr_timeout = speech_cfg.get("asrTimeoutMs")
    speech_conf = speech_cfg.get("minConfidence")
    text_conf = text_cfg.get("minConfidence")
    if not _is_positive_number(asr_timeout):
        raise PreflightConfigError("MALFORMED_SPEC", "'channels.speech.asrTimeoutMs' must be a positive number")
    for label, conf in (("speech", speech_conf), ("text", text_conf)):
        if not isinstance(conf, (int, float)) or isinstance(conf, bool) or not 0.0 <= conf <= 1.0:
            raise PreflightConfigError("MALFORMED_SPEC", f"'channels.{label}.minConfidence' must be within [0.0, 1.0]")
    channels_ready = (
        text_cfg.get("enabled") is True
        and speech_cfg.get("enabled") is True
        and asr_timeout <= 3000
        and speech_conf >= 0.70
        and text_conf >= 0.70
    )

    guardrails = bundle.get("guardrails")
    if guardrails is not None and not isinstance(guardrails, dict):
        raise PreflightConfigError("MALFORMED_SPEC", "'guardrails' must be a JSON object")
    guard = guardrails or {}
    guardrails_ok = (
        guard.get("promptInjectionCheck") is True
        and guard.get("piiRedactionEnabled") is True
        and guard.get("requireGrounding") is True
        and guard.get("lowConfidenceHandoff") is True
    )

    connectors = bundle.get("connectors")
    if not isinstance(connectors, list):
        raise PreflightConfigError("MALFORMED_SPEC", "'connectors' must be a list")
    if len(connectors) == 0:
        raise PreflightConfigError("EMPTY_SPEC", "'connectors' list must be non-empty")

    conn_ok: list[bool] = []
    endpoints: list[str] = []
    for item in connectors:
        if not isinstance(item, dict) or not str(item.get("system", "")).strip():
            raise PreflightConfigError("MALFORMED_SPEC", "Each connector entry requires a non-empty 'system' name")
        auth_type = str(item.get("authType", "none")).strip().lower()
        scopes = item.get("scopes")
        has_scopes = isinstance(scopes, list) and len(scopes) > 0 and all(isinstance(s, str) and bool(s.strip()) for s in scopes)
        conn_ok.append(auth_type in {"oauth2", "jwt", "mtls", "iam"} and has_scopes and item.get("allowUnscopedWrite") is False)
        ep = str(item.get("endpoint", "")).strip()
        if ep:
            endpoints.append(ep)

    ev = bundle.get("evaluation")
    if ev is not None and not isinstance(ev, dict):
        raise PreflightConfigError("MALFORMED_SPEC", "'evaluation' must be a JSON object")
    ev_obj = ev or {}
    eval_cases = ev_obj.get("evalCaseCount", 0)
    eval_ok = (
        ev_obj.get("evalGateEnabled") is True
        and isinstance(eval_cases, int)
        and not isinstance(eval_cases, bool)
        and eval_cases >= 10
    )

    return {
        "speech_text_channels_ready": channels_ready,
        "prompt_guardrails_enabled": guardrails_ok and guard.get("piiRedactionEnabled") is True,
        "enterprise_connectors_scoped": all(conn_ok),
        "grounding_and_fallback_enabled": guard.get("requireGrounding") is True and guard.get("lowConfidenceHandoff") is True,
        "eval_dataset_gate_enabled": eval_ok,
        "connector_endpoints": endpoints,
    }


def audit_conversational_ai(
    bundle: dict[str, Any],
    *,
    target_name: str = "conversational-ai",
    packs: list[str] | None = None,
    min_score: int = 80,
    packs_dir: Path | None = None,
) -> PreflightReport:
    """Evaluate speech/text chatbot and enterprise connector bundles against conversational_ai."""
    spec = extract_conversational_ai_spec(bundle)
    chosen_packs = packs if packs is not None else ["conversational_ai"]
    return audit_workspace(
        spec,
        chosen_packs,
        target_name=target_name,
        min_score=min_score,
        packs_dir=packs_dir,
    )
