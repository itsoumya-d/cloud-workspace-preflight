"""Runs the original `evaluate_observability` of this repo and writes fixtures/evaluateobservability.json.

The Go core in go/evaluateobservability must give the same answer for every case.
"""

import dataclasses
import enum
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from cloud_preflight.platform_observability import evaluate_observability  # noqa: E402

# Each case: ("short_name", [first argument, second argument, ...]).
CASES = [
    (
        "all_controls_pass",
        [
            {
                "service_id": "payments-api",
                "pillars": {"metrics": True, "logs": True, "traces": True, "dashboards": True},
                "retention_days": 90,
                "error_rate_alert_pct": 1.5,
                "trace_correlation_enabled": True,
                "agent_action_audit_enabled": True,
            }
        ],
    ),
    (
        "missing_dashboards_only",
        [
            {
                "service_id": "billing-worker",
                "pillars": {"metrics": True, "logs": True, "traces": True, "dashboards": False},
                "retention_days": 60,
                "error_rate_alert_pct": 2.0,
                "trace_correlation_enabled": True,
                "agent_action_audit_enabled": True,
            }
        ],
    ),
    (
        "missing_traces_and_low_retention",
        [
            {
                "service_id": "ingest-pipeline",
                "pillars": {"metrics": True, "logs": True, "traces": False, "dashboards": True},
                "retention_days": 14,
                "error_rate_alert_pct": 3.25,
                "trace_correlation_enabled": True,
                "agent_action_audit_enabled": True,
            }
        ],
    ),
    (
        "five_controls_bankers_round_down",
        [
            {
                "service_id": "agent-router",
                "pillars": {"metrics": True, "logs": True, "traces": False, "dashboards": True},
                "retention_days": 30,
                "error_rate_alert_pct": 6.5,
                "trace_correlation_enabled": True,
                "agent_action_audit_enabled": False,
            }
        ],
    ),
    (
        "half_controls_pass",
        [
            {
                "service_id": "search-indexer",
                "pillars": {"metrics": True, "logs": False, "traces": False, "dashboards": True},
                "retention_days": 45,
                "error_rate_alert_pct": 4.0,
                "trace_correlation_enabled": False,
                "agent_action_audit_enabled": False,
            }
        ],
    ),
    (
        "three_controls_pass",
        [
            {
                "service_id": "legacy-adapter",
                "pillars": {"metrics": False, "logs": True, "traces": False, "dashboards": False},
                "retention_days": 7,
                "error_rate_alert_pct": 1.0,
                "trace_correlation_enabled": False,
                "agent_action_audit_enabled": True,
            }
        ],
    ),
    ("empty_manifest", [{}]),
    (
        "zero_error_rate_alert",
        [
            {
                "service_id": "strict-alerts",
                "pillars": {"metrics": True, "logs": True, "traces": True, "dashboards": True},
                "retention_days": 30,
                "error_rate_alert_pct": 0.0,
                "trace_correlation_enabled": True,
                "agent_action_audit_enabled": True,
            }
        ],
    ),
    (
        "limit_exact_boundary_values",
        [
            {
                "service_id": "boundary-svc",
                "pillars": {"metrics": True, "logs": True, "traces": True, "dashboards": True},
                "retention_days": 30,
                "error_rate_alert_pct": 5.0,
                "trace_correlation_enabled": True,
                "agent_action_audit_enabled": True,
            }
        ],
    ),
    (
        "negative_retention_days",
        [
            {
                "service_id": "bad-retention",
                "pillars": {"metrics": True, "logs": True, "traces": True, "dashboards": True},
                "retention_days": -7,
                "error_rate_alert_pct": 1.0,
                "trace_correlation_enabled": True,
                "agent_action_audit_enabled": True,
            }
        ],
    ),
    (
        "unicode_service_id_trimmed",
        [
            {
                "service_id": "  tāmaki-ōpōtiki-λ  ",
                "pillars": {"metrics": True, "logs": True, "traces": True, "dashboards": True},
                "retention_days": 31,
                "error_rate_alert_pct": 2.5,
                "trace_correlation_enabled": True,
                "agent_action_audit_enabled": True,
            }
        ],
    ),
    (
        "invalid_missing_pillars_key",
        [
            {
                "service_id": "incomplete-pillars",
                "pillars": {"metrics": True, "logs": True, "traces": True},
                "retention_days": 30,
                "error_rate_alert_pct": 1.0,
                "trace_correlation_enabled": True,
                "agent_action_audit_enabled": True,
            }
        ],
    ),
]


def call(args):
    """Calls the original function with the arguments of one case."""
    return evaluate_observability(*args)


def plain(value):
    """Turns a result into plain JSON data."""
    if dataclasses.is_dataclass(value):
        return plain(dataclasses.asdict(value))
    if isinstance(value, enum.Enum):
        return plain(value.value)
    if isinstance(value, dict):
        return {str(k): plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [plain(v) for v in value]
    if isinstance(value, (set, frozenset)):
        return sorted(plain(v) for v in value)
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    return str(value)


def main():
    cases = []
    for name, args in CASES:
        case = {"name": name, "args": plain(args)}
        try:
            case["expected"] = plain(call(args))
        except Exception as error:
            case["error"] = type(error).__name__
        cases.append(case)
    data = {"unit": "evaluateobservability", "source": "cloud_preflight/platform_observability.py:evaluate_observability", "cases": cases}
    out = ROOT / "fixtures" / "evaluateobservability.json"
    out.parent.mkdir(exist_ok=True)
    text = json.dumps(data, indent=2, ensure_ascii=False, allow_nan=False)
    out.write_text(text + "\n", encoding="utf-8")
    print(f"{len(cases)} cases written to fixtures/evaluateobservability.json")


if __name__ == "__main__":
    main()
