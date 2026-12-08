---
name: cloud-workspace-preflight
description: Audit multi-cloud developer workspaces, Azure/GitOps infrastructure, AI gateways, and media inference pipelines against pinned security rule packs, run rubric verification, and gate edits on human approval.
---

# Cloud Workspace Preflight Skill

## When to Use
Use this skill whenever an AI coding agent (`Claude Code`, `Codex`, or `Cursor`) is asked to validate a developer workspace manifest, AI/MCP gateway bundle, Voice/media inference config, Dockerfile/runtime pair, Azure ARM JSON template, or GitOps/Kubernetes bundle before deployment or merge, without reading the repository README first. All audit commands are read-only; any file edit or remediation remains blocked until a human explicitly approves the proposed change.

## Steps

1. Discover available rule packs and official `source_url` pins:
   ```bash
   python3 -m cloud_preflight.cli list-packs
   ```
   Good result: JSON object on stdout with `packs_count >= 11` (`aws`, `gcp`, `azure`, `k8s`, `ai_platform`, `media_inference`, etc.) and exit code `0`.

2. Audit a workspace JSON manifest against the baseline cloud packs:
   ```bash
   python3 -m cloud_preflight.cli audit examples/flawed-pilot.json --pack aws --pack gcp --pack azure --pack k8s --ledger logs/preflight.jsonl
   ```
   Good result: structured JSON report on stdout + 1 JSON line appended to `logs/preflight.jsonl`. Exit `0` when compliant (`score >= 80`, `critical_failures: 0`), or exit `2` with concrete `findings[].remediation` and `source_url` entries when misconfigurations exist.

3. Audit an AI gateway, routing fallback, and MCP runtime bundle:
   ```bash
   python3 -m cloud_preflight.cli audit-ai-platform path/to/ai-platform.json --ledger logs/preflight.jsonl
   ```
   Good result: `passed: true`, `score: 100`, pinned MCP servers (`unrestrictedShell: false`), spend budgets, and eval gates verified with exit `0`.

4. Audit a real-time media or Voice inference serving bundle (latency budgets, queues, evals):
   ```bash
   python3 -m cloud_preflight.cli audit-media-inference path/to/media-inference.json --ledger logs/preflight.jsonl
   ```
   Good result: `passed: true`, `score: 100`, `p95LatencyMs <= p95BudgetMs`, bounded backpressure queues, and TLS-only endpoints with exit `0`.

5. Check report integrity with bounded mechanical repair — **HUMAN APPROVAL GATE**:
   ```bash
   python3 -m cloud_preflight.cli verify-repair path/to/report.json --ledger logs/repair-ledger.jsonl
   ```
   Good result: JSON output with `before_score`, `after_score`, and `human_review_required`. **STOP HERE** if any `human_review_required` items remain or before applying remediations: present the exact diff and `source_url` to a human reviewer and wait for explicit human approval before editing any workspace manifest, Dockerfile, ARM template, Terraform, or Kubernetes file.

6. Run the full repository test suite and p95 latency benchmark after human-approved edits:
   ```bash
   pytest -q && python3 -m cloud_preflight.bench
   ```
   Good result: all unit and skill end-to-end tests pass (`exit 0`), and the benchmark outputs `compliant_score: 100`, `hardened_media_score: 100`, and measured `media_p95_ms`.
