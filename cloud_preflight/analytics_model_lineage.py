"""Analytics model DAG lineage, column-contract, and hop-by-hop row-conservation gate."""
from __future__ import annotations

import argparse
import hashlib
import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence


class AnalyticsLineageError(ValueError):
    """Raised when model specs, DAG topology, contracts, or hop counts are invalid."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


@dataclass(frozen=True)
class LineageReport:
    execution_order: list[str]
    hops_checked: int
    rows_in_total: int
    rows_out_total: int
    rows_rejected_total: int
    elapsed_ms: float
    manifest_sha256: str
    findings: list[str] = field(default_factory=list)


def _is_non_neg_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and val >= 0


def _topo_sort(nodes: dict[str, dict[str, Any]]) -> list[str]:
    state: dict[str, int] = {}  # 0=unvisited, 1=visiting, 2=done
    order: list[str] = []

    def visit(name: str) -> None:
        st = state.get(name, 0)
        if st == 2:
            return
        if st == 1:
            raise AnalyticsLineageError("CYCLE_DETECTED", f"dependency cycle involves model '{name}'")
        state[name] = 1
        for dep in nodes[name]["depends_on"]:
            if dep not in nodes:
                raise AnalyticsLineageError(
                    "MISSING_UPSTREAM", f"model '{name}' depends on unknown model '{dep}'"
                )
            visit(dep)
        state[name] = 2
        order.append(name)

    for key in sorted(nodes):
        visit(key)
    return order


def validate_model_dag(
    models: Sequence[Any],
    hops: Sequence[Any] = (),
) -> LineageReport:
    """Validate DAG topology, column contracts, and hop-level row conservation."""
    started = time.perf_counter()
    if isinstance(models, (str, bytes)) or not isinstance(models, Sequence):
        raise AnalyticsLineageError("MALFORMED_SPEC", "'models' must be a list of objects")
    if len(models) == 0:
        raise AnalyticsLineageError("EMPTY_SPEC", "'models' must be non-empty")
    if isinstance(hops, (str, bytes)) or not isinstance(hops, Sequence):
        raise AnalyticsLineageError("MALFORMED_SPEC", "'hops' must be a list of objects")

    nodes: dict[str, dict[str, Any]] = {}
    for raw in models:
        if not isinstance(raw, Mapping):
            raise AnalyticsLineageError("MALFORMED_SPEC", "each model must be a JSON object")
        name = str(raw.get("name") or "").strip()
        if not name:
            raise AnalyticsLineageError("MALFORMED_SPEC", "model 'name' must be non-empty")
        if name in nodes:
            raise AnalyticsLineageError("DUPLICATE_MODEL", f"duplicate model name '{name}'")
        deps = raw.get("depends_on", [])
        out_cols = raw.get("output_columns", [])
        req_cols = raw.get("required_columns", [])
        if not isinstance(deps, list) or not all(isinstance(d, str) and d.strip() for d in deps):
            raise AnalyticsLineageError("MALFORMED_SPEC", f"model '{name}' depends_on must be a list of strings")
        if not isinstance(out_cols, list) or not all(isinstance(c, str) and c.strip() for c in out_cols):
            raise AnalyticsLineageError("MALFORMED_SPEC", f"model '{name}' output_columns must be a list of strings")
        if not isinstance(req_cols, list) or not all(isinstance(c, str) and c.strip() for c in req_cols):
            raise AnalyticsLineageError("MALFORMED_SPEC", f"model '{name}' required_columns must be a list of strings")
        nodes[name] = {
            "depends_on": [d.strip() for d in deps],
            "output_columns": sorted({c.strip() for c in out_cols}),
            "required_columns": sorted({c.strip() for c in req_cols}),
        }

    order = _topo_sort(nodes)

    for name in order:
        deps = nodes[name]["depends_on"]
        if not deps:
            continue
        upstream_cols: set[str] = set()
        for dep in deps:
            upstream_cols.update(nodes[dep]["output_columns"])
        missing_cols = [c for c in nodes[name]["required_columns"] if c not in upstream_cols]
        if missing_cols:
            raise AnalyticsLineageError(
                "CONTRACT_DRIFT",
                f"model '{name}' requires columns missing upstream: {', '.join(missing_cols)}",
            )

    rows_in_total = 0
    rows_out_total = 0
    rows_rejected_total = 0
    hop_records: list[dict[str, Any]] = []
    for raw_hop in hops:
        if not isinstance(raw_hop, Mapping):
            raise AnalyticsLineageError("MALFORMED_HOP", "each hop must be a JSON object")
        model = str(raw_hop.get("model") or "").strip()
        if model not in nodes:
            raise AnalyticsLineageError("UNKNOWN_HOP_MODEL", f"hop references unknown model '{model}'")
        r_in = raw_hop.get("rows_in")
        r_out = raw_hop.get("rows_out")
        r_rej = raw_hop.get("rows_rejected", 0)
        if not (_is_non_neg_int(r_in) and _is_non_neg_int(r_out) and _is_non_neg_int(r_rej)):
            raise AnalyticsLineageError("MALFORMED_HOP", f"hop '{model}' row counts must be non-negative ints")
        if r_in != r_out + r_rej:
            raise AnalyticsLineageError(
                "ROW_CONSERVATION_FAILED",
                f"hop '{model}' violated conservation: {r_in} != {r_out} + {r_rej}",
            )
        rows_in_total += r_in
        rows_out_total += r_out
        rows_rejected_total += r_rej
        hop_records.append({"model": model, "rows_in": r_in, "rows_out": r_out, "rows_rejected": r_rej})

    payload = {"order": order, "nodes": nodes, "hops": hop_records}
    digest = hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 3)
    return LineageReport(
        execution_order=order,
        hops_checked=len(hop_records),
        rows_in_total=rows_in_total,
        rows_out_total=rows_out_total,
        rows_rejected_total=rows_rejected_total,
        elapsed_ms=elapsed_ms,
        manifest_sha256=digest,
    )


def validate_model_dag_file(path: Path) -> LineageReport:
    """Load a JSON DAG manifest from disk and run validate_model_dag."""
    if not path.is_file():
        raise AnalyticsLineageError("MISSING_FILE", f"lineage manifest not found: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise AnalyticsLineageError("INVALID_JSON", f"cannot parse {path}: {exc}") from exc
    if not isinstance(data, Mapping):
        raise AnalyticsLineageError("MALFORMED_SPEC", "manifest root must be a JSON object")
    return validate_model_dag(data.get("models", []), data.get("hops", []))


def run_lineage_benchmark() -> dict[str, Any]:
    """Run the built-in 3-hop 10,000-row DAG and report conservation and timing."""
    models = [
        {"name": "stg_events", "depends_on": [], "output_columns": ["event_id", "user_id", "amount"]},
        {"name": "int_scored", "depends_on": ["stg_events"], "required_columns": ["event_id", "amount"], "output_columns": ["event_id", "amount", "tier"]},
        {"name": "mart_revenue", "depends_on": ["int_scored"], "required_columns": ["event_id", "tier"], "output_columns": ["event_id", "tier"]},
    ]
    hops = [
        {"model": "stg_events", "rows_in": 10000, "rows_out": 9920, "rows_rejected": 80},
        {"model": "int_scored", "rows_in": 9920, "rows_out": 9900, "rows_rejected": 20},
        {"model": "mart_revenue", "rows_in": 9900, "rows_out": 9900, "rows_rejected": 0},
    ]
    report = validate_model_dag(models, hops)
    return {
        "order": report.execution_order,
        "hops": report.hops_checked,
        "rows_in": report.rows_in_total,
        "rows_out": report.rows_out_total,
        "rows_rejected": report.rows_rejected_total,
        "elapsed_ms": report.elapsed_ms,
        "sha256": report.manifest_sha256,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate analytics DAG lineage, contracts, and row conservation.")
    parser.add_argument("manifest", nargs="?", type=Path, default=None, help="Optional JSON manifest path.")
    args = parser.parse_args(argv)
    if args.manifest is not None:
        rep = validate_model_dag_file(args.manifest)
        print(json.dumps(rep.__dict__, indent=2))
    else:
        print(json.dumps(run_lineage_benchmark(), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
