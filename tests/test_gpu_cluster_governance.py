"""Unit tests for Kubernetes GPU cluster governance & scheduling preflight."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from cloud_preflight.gpu_cluster_governance import (
    GpuGovernanceError,
    evaluate_gpu_cluster_file,
    evaluate_gpu_cluster_governance,
    run_gpu_governance_eval,
)


def _valid_manifest(**overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "cluster_id": "ai-prod-01",
        "scheduler": "kueue",
        "cluster_gpu_capacity": 64,
        "tenant_gpu_quotas": {"research": 32, "inference": 24},
        "max_gpus_per_tenant": 40,
        "multi_tenant_isolation_enabled": True,
        "gpu_operator_enabled": True,
        "rdma_enabled": True,
        "network_operator_enabled": True,
        "preemption_policy": "reclaim_within_cohort",
        "dcgm_metrics_enabled": True,
    }
    base.update(overrides)
    return base


class TestGpuClusterGovernance(unittest.TestCase):
    def test_normal_compliant_cluster_passes(self) -> None:
        report = evaluate_gpu_cluster_governance(_valid_manifest())
        self.assertTrue(report.passed)
        self.assertEqual(report.score, 100)
        self.assertEqual(report.findings, ())
        self.assertEqual(report.allocated_gpus, 56)

    def test_empty_manifest_raises(self) -> None:
        with self.assertRaises(GpuGovernanceError):
            evaluate_gpu_cluster_governance({})

    def test_malformed_inputs_raise_clear_errors(self) -> None:
        with self.assertRaises(GpuGovernanceError):
            evaluate_gpu_cluster_governance(_valid_manifest(cluster_gpu_capacity=0))
        with self.assertRaises(GpuGovernanceError):
            evaluate_gpu_cluster_governance(_valid_manifest(tenant_gpu_quotas={"a": -1}))
        with self.assertRaises(GpuGovernanceError):
            evaluate_gpu_cluster_governance(_valid_manifest(gpu_operator_enabled="yes"))
        with self.assertRaises(GpuGovernanceError):
            evaluate_gpu_cluster_governance(_valid_manifest(cluster_id="   "))

    def test_boundary_exact_gpu_capacity_and_per_tenant_cap(self) -> None:
        exact = evaluate_gpu_cluster_governance(
            _valid_manifest(tenant_gpu_quotas={"a": 32, "b": 32}, max_gpus_per_tenant=32)
        )
        self.assertTrue(exact.passed)
        over = evaluate_gpu_cluster_governance(
            _valid_manifest(tenant_gpu_quotas={"a": 33, "b": 32}, max_gpus_per_tenant=33)
        )
        self.assertFalse(over.passed)
        self.assertTrue(any("overcommit" in f.lower() for f in over.findings))

    def test_file_loader_missing_corrupt_and_timeout_errors(self) -> None:
        with self.assertRaises(GpuGovernanceError) as ctx1:
            evaluate_gpu_cluster_file(Path("/nonexistent/gpu_cluster.json"))
        self.assertIn("not found", str(ctx1.exception).lower())

        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.json"
            bad.write_text("{bad json", encoding="utf-8")
            with self.assertRaises(GpuGovernanceError) as ctx2:
                evaluate_gpu_cluster_file(bad)
            self.assertIn("malformed json", str(ctx2.exception).lower())

        def timeout_reader(_p: Path) -> str:
            raise TimeoutError("storage timed out")

        with self.assertRaises(GpuGovernanceError) as ctx3:
            evaluate_gpu_cluster_file(Path("x.json"), reader=timeout_reader)
        self.assertIn("timed out", str(ctx3.exception).lower())

    def test_monotonic_score_invariant_and_12_case_eval(self) -> None:
        flawed = evaluate_gpu_cluster_governance(
            _valid_manifest(gpu_operator_enabled=False, dcgm_metrics_enabled=False)
        )
        partial = evaluate_gpu_cluster_governance(_valid_manifest(dcgm_metrics_enabled=False))
        full = evaluate_gpu_cluster_governance(_valid_manifest())
        self.assertLess(flawed.score, partial.score)
        self.assertLess(partial.score, full.score)
        self.assertEqual(flawed.checked_controls, partial.checked_controls)

        summary = run_gpu_governance_eval()
        print(f"gpu_governance eval: naive={summary['naive_correct']}/{summary['total']} -> gate={summary['gate_correct']}/{summary['total']}")
        self.assertLess(summary["naive_correct"], summary["total"])
        self.assertEqual(summary["gate_correct"], summary["total"])


if __name__ == "__main__":
    unittest.main()
