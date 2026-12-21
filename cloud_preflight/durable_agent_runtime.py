"""Preflight audit for durable agent runtime execution, recovery, and state-lifecycle semantics."""

from __future__ import annotations

import json
import math
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping

StateStoreProbe = Callable[[], tuple[bool, str]]


@dataclass(frozen=True)
class RuntimeSpec:
    """Declarative specification for one durable agent runtime deployment."""

    name: str
    checkpoint_store: str
    checkpoint_interval_steps: int
    max_retries: int
    retry_backoff_ms: int
    timeout_ms: float
    deterministic_replay: bool
    idempotency_keys: bool
    retention_days: int
    pii_redaction: bool
    encryption_at_rest: bool


@dataclass(frozen=True)
class RuntimePolicy:
    """Operating bounds enforced by :func:`audit_durable_runtime`."""

    max_checkpoint_interval: int = 5
    max_retries_cap: int = 5
    min_backoff_ms: int = 100
    max_timeout_ms: float = 60_000.0
    min_retention_days: int = 1
    max_retention_days: int = 365


@dataclass(frozen=True)
class RuntimeAuditReport:
    """Result returned by :func:`audit_durable_runtime`."""

    name: str
    passed: bool
    score: int
    checks_total: int
    checks_passed: int
    violations: tuple[str, ...]


def _is_valid_int(val: object) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _is_positive_finite(val: object) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val) and val > 0


def load_runtime_spec(path: Path | str) -> RuntimeSpec:
    """Load a :class:`RuntimeSpec` from a JSON file with explicit error messages."""
    target = Path(path)
    if not target.is_file():
        raise FileNotFoundError(f"runtime spec file not found: {target}")
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"malformed JSON in {target}: {exc.msg}") from exc
    if not isinstance(raw, dict):
        raise ValueError(f"expected JSON object in {target}")
    try:
        return RuntimeSpec(**raw)
    except TypeError as exc:
        raise ValueError(f"invalid RuntimeSpec fields in {target}: {exc}") from exc


def audit_durable_runtime(
    spec: RuntimeSpec,
    policy: RuntimePolicy = RuntimePolicy(),
    state_store_probe: StateStoreProbe | None = None,
) -> RuntimeAuditReport:
    """Audit a durable agent runtime spec against recovery, retry, timeout, and privacy invariants."""
    violations: list[str] = []
    checks_total = 10

    name = spec.name.strip() if isinstance(spec.name, str) else ""
    if not name:
        violations.append("name must be a non-empty string")

    store = spec.checkpoint_store.strip() if isinstance(spec.checkpoint_store, str) else ""
    if not store:
        violations.append("checkpoint_store must be configured")

    if not _is_valid_int(spec.checkpoint_interval_steps) or not (
        1 <= spec.checkpoint_interval_steps <= policy.max_checkpoint_interval
    ):
        violations.append(
            f"checkpoint_interval_steps must be in [1, {policy.max_checkpoint_interval}], "
            f"got {spec.checkpoint_interval_steps!r}"
        )

    if not _is_valid_int(spec.max_retries) or not (1 <= spec.max_retries <= policy.max_retries_cap):
        violations.append(f"max_retries must be in [1, {policy.max_retries_cap}], got {spec.max_retries!r}")

    if not _is_valid_int(spec.retry_backoff_ms) or spec.retry_backoff_ms < policy.min_backoff_ms:
        violations.append(f"retry_backoff_ms must be >= {policy.min_backoff_ms}, got {spec.retry_backoff_ms!r}")

    if not _is_positive_finite(spec.timeout_ms) or spec.timeout_ms > policy.max_timeout_ms:
        violations.append(f"timeout_ms must be finite in (0, {policy.max_timeout_ms}], got {spec.timeout_ms!r}")

    if spec.deterministic_replay is not True:
        violations.append("deterministic_replay must be enabled for safe recovery")

    if spec.idempotency_keys is not True:
        violations.append("idempotency_keys must be enabled to prevent duplicate side effects")

    if not _is_valid_int(spec.retention_days) or not (
        policy.min_retention_days <= spec.retention_days <= policy.max_retention_days
    ):
        violations.append(
            f"retention_days must be in [{policy.min_retention_days}, {policy.max_retention_days}], "
            f"got {spec.retention_days!r}"
        )

    if spec.pii_redaction is not True or spec.encryption_at_rest is not True:
        violations.append("pii_redaction and encryption_at_rest must both be enabled for agent state")

    if state_store_probe is not None:
        checks_total += 1
        try:
            ok, detail = state_store_probe()
            if not ok:
                violations.append(f"state_store_probe failed: {detail}")
        except Exception as exc:
            violations.append(f"state_store_probe error: {exc}")

    failed = len(violations)
    passed = failed == 0
    score = max(0, round(((checks_total - failed) / checks_total) * 100))
    return RuntimeAuditReport(
        name=name or "(unnamed)",
        passed=passed,
        score=score,
        checks_total=checks_total,
        checks_passed=max(0, checks_total - failed),
        violations=tuple(violations),
    )


def _eval_cases() -> list[tuple[str, RuntimeSpec, bool, StateStoreProbe | None]]:
    def mk(name: str, **over: object) -> RuntimeSpec:
        base: dict[str, object] = {
            "name": name,
            "checkpoint_store": "s3://checkpoints/prod",
            "checkpoint_interval_steps": 1,
            "max_retries": 3,
            "retry_backoff_ms": 250,
            "timeout_ms": 15_000.0,
            "deterministic_replay": True,
            "idempotency_keys": True,
            "retention_days": 30,
            "pii_redaction": True,
            "encryption_at_rest": True,
        }
        base.update(over)
        return RuntimeSpec(**base)  # type: ignore[arg-type]

    return [
        ("healthy_s3_runtime", mk("c0"), True, None),
        ("healthy_boundary_limits", mk("c1", max_retries=5, retry_backoff_ms=100, timeout_ms=60_000.0, retention_days=365), True, None),
        ("healthy_probe_ok", mk("c2"), True, lambda: (True, "ok")),
        ("missing_checkpoint_store", mk("c3", checkpoint_store=""), False, None),
        ("wide_checkpoint_interval", mk("c4", checkpoint_interval_steps=20), False, None),
        ("unbounded_retries", mk("c5", max_retries=50), False, None),
        ("zero_backoff", mk("c6", retry_backoff_ms=0), False, None),
        ("timeout_exceeds_cap", mk("c7", timeout_ms=120_000.0), False, None),
        ("no_deterministic_replay", mk("c8", deterministic_replay=False), False, None),
        ("no_idempotency_keys", mk("c9", idempotency_keys=False), False, None),
        ("unencrypted_no_redaction", mk("c10", pii_redaction=False, encryption_at_rest=False), False, None),
        ("state_store_probe_down", mk("c11"), False, lambda: (False, "kms key disabled")),
    ]


def run_durable_runtime_eval() -> Mapping[str, Any]:
    """Compare naive checkpoint-store-presence check against audit_durable_runtime on 12 fixed cases."""
    policy = RuntimePolicy()
    baseline_correct = 0
    audited_correct = 0
    rows: list[str] = []
    cases = _eval_cases()
    for label, spec, expect_pass, probe in cases:
        baseline_pass = bool(spec.checkpoint_store.strip())
        rep = audit_durable_runtime(spec, policy, state_store_probe=probe)
        if baseline_pass == expect_pass:
            baseline_correct += 1
        if rep.passed == expect_pass:
            audited_correct += 1
        rows.append(
            f"{label}: expect={'PASS' if expect_pass else 'FAIL'} "
            f"baseline={'PASS' if baseline_pass else 'FAIL'} "
            f"audit={'PASS' if rep.passed else 'FAIL'} "
            f"violations={list(rep.violations)}"
        )
    return {
        "total": len(cases),
        "baseline_correct": baseline_correct,
        "audited_correct": audited_correct,
        "rows": rows,
    }


def main() -> None:
    summary = run_durable_runtime_eval()
    print(
        f"checkpoint_only_baseline={summary['baseline_correct']}/{summary['total']} "
        f"-> durable_runtime_audit={summary['audited_correct']}/{summary['total']}"
    )
    for row in summary["rows"]:
        print(f"  {row}")


if __name__ == "__main__":
    main()
