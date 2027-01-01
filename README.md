# cloud-workspace-preflight

**Single-command preflight validator for multi-cloud developer workspaces and AI coding-agent sandboxes across AWS, GCP, Azure, and Kubernetes (`28` rule packs, `148` declarative rules, zero third-party runtime dependencies).**

## Measured Impact (Verified)
One engine (`cloud_preflight/`) evaluates normalized JSON workspace manifests against declarative rule packs (`packs/<provider>/rules.json`, upstream docs pinned in `sources.lock.json`) and exits `2` on critical failures.

Measured on this repository (latest green `main` CI run `52705492322`):
- **Misconfigurations caught:** `0 / 10` (`flawed_score: 0`) without preflight -> **`10 / 10`** (`compliant_score: 100`, `1.638 ms` in `python3 -m cloud_preflight.bench`)
- **Rule pack coverage:** **`28` packs / `148` rules** (each pinned to official vendor docs)
- **Commands from clean clone to audit:** **`1`** (CLI exits `2` on the seeded `6` critical / `10` total failures in `examples/flawed-pilot.json`, `1.783 ms`)
- **Test suite:** **`301 passed, 1 skipped`** in `14.48s` (`pytest -q`)

## How to Run

```bash
# Audit the flawed multi-cloud example (exits 2 with JSON findings and remediation)
python3 -m cloud_preflight.cli audit examples/flawed-pilot.json --pack aws --pack gcp --pack azure --pack k8s

# Run the reproducible benchmark and full test suite
python3 -m cloud_preflight.bench
pytest -q
```

## Who It Is For & The Problem
Platform engineering and solutions teams onboarding enterprise customers across AWS, Google Cloud, Azure, and Kubernetes waste days manually checking workspace manifests for wildcard IAM actions, unencrypted disks, open `0.0.0.0/0` ingress, missing container CPU bounds, privileged containers, and unauthenticated LLM proxy routes. Because policies are usually buried in wiki docs, misconfigurations reach live pilots and delay rollout. Adding another cloud provider or compliance baseline only adds a new `rules.json` file under `packs/`.

## Provider Coverage Table

| Pack | Rules File | Rules Count | Official Source Reference |
|---|---|---|---|
| `aws` | [packs/aws/rules.json](packs/aws/rules.json) | 3 | [AWS IAM Best Practices](https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html) |
| `gcp` | [packs/gcp/rules.json](packs/gcp/rules.json) | 2 | [GKE Security Overview](https://cloud.google.com/kubernetes-engine/docs/concepts/security-overview) |
| `azure` | [packs/azure/rules.json](packs/azure/rules.json) | 2 | [AKS Cluster Security Best Practices](https://learn.microsoft.com/en-us/azure/aks/operator-best-practices-cluster-security) |
| `k8s` | [packs/k8s/rules.json](packs/k8s/rules.json) | 3 | [Kubernetes Resource Management](https://kubernetes.io/docs/concepts/configuration/manage-resources-containers/) |
| `docker` | [packs/docker/rules.json](packs/docker/rules.json) | 4 | [Dockerfile Best Practices](https://docs.docker.com/develop/develop-images/dockerfile_best-practices/) |
| `privacy` | [packs/privacy/rules.json](packs/privacy/rules.json) | 4 | [California CCPA Privacy Guidance](https://oag.ca.gov/privacy/ccpa) |
| `azure_deploy` | [packs/azure_deploy/rules.json](packs/azure_deploy/rules.json) | 6 | [Azure Storage, App Service & Key Vault Security Docs](https://learn.microsoft.com/en-us/azure/storage/blobs/anonymous-read-access-prevent) |
| `gitops_k8s` | [packs/gitops_k8s/rules.json](packs/gitops_k8s/rules.json) | 7 | [Kubernetes Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/) |
| `capacity` | [packs/capacity/rules.json](packs/capacity/rules.json) | 6 | [Kubernetes Horizontal Pod Autoscaling](https://kubernetes.io/docs/tasks/run-application/horizontal-pod-autoscale/) |
| `ai_platform` | [packs/ai_platform/rules.json](packs/ai_platform/rules.json) | 6 | [OWASP Top 10 for LLM Applications](https://genai.owasp.org/llm-top-10/) |
| `media_inference` | [packs/media_inference/rules.json](packs/media_inference/rules.json) | 6 | [PyTorch Serialization & Model Serving Docs](https://docs.pytorch.org/docs/stable/notes/serialization.html) |
| `api_gateway_qa` | [packs/api_gateway_qa/rules.json](packs/api_gateway_qa/rules.json) | 6 | [AWS API Gateway Access & X-Ray Docs](https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-control-access-to-api.html) |
| `aws_landing_zone` | [packs/aws_landing_zone/rules.json](packs/aws_landing_zone/rules.json) | 6 | [AWS Control Tower Controls & Well-Architected](https://docs.aws.amazon.com/controltower/latest/userguide/controls.html) |
| `conversational_ai` | [packs/conversational_ai/rules.json](packs/conversational_ai/rules.json) | 6 | [OWASP Top 10 for LLM Applications](https://genai.owasp.org/llm-top-10/) |
| `cloud_governance` | [packs/cloud_governance/rules.json](packs/cloud_governance/rules.json) | 6 | [Azure Policy & Well-Architected Framework](https://learn.microsoft.com/en-us/azure/governance/policy/overview) |
| `snowflake_dbt` | [packs/snowflake_dbt/rules.json](packs/snowflake_dbt/rules.json) | 6 | [dbt Model Contracts Docs](https://docs.getdbt.com/docs/mesh/govern/model-contracts) |
| `service_standards` | [packs/service_standards/rules.json](packs/service_standards/rules.json) | 6 | [DORA Metrics Four Keys](https://dora.dev/guides/dora-metrics-four-keys/) |
| `agent_instructions` | [packs/agent_instructions/rules.json](packs/agent_instructions/rules.json) | 6 | [Claude Code Memory & Best Practices](https://docs.anthropic.com/en/docs/claude-code/memory) |
| `aks_workloads` | [packs/aks_workloads/rules.json](packs/aks_workloads/rules.json) | 6 | [AKS Cluster & Container Registry Best Practices](https://learn.microsoft.com/en-us/azure/aks/cluster-container-registry-integration) |
| `responsible_ai_tracing` | [packs/responsible_ai_tracing/rules.json](packs/responsible_ai_tracing/rules.json) | 6 | [OpenTelemetry GenAI Semantic Conventions](https://opentelemetry.io/docs/specs/semconv/gen-ai/) |

## Quick Start (1 Command, Zero Third-Party Runtime Dependencies)

```bash
python3 -m cloud_preflight.cli audit examples/flawed-pilot.json --pack aws --pack gcp --pack azure --pack k8s
```

Run tests and the reproducible benchmark:

```bash
pytest -v
python3 -m cloud_preflight.bench
```

## Verification Loop & Human Approval
- `sources.lock.json` pins upstream AWS, GCP, Azure, and Kubernetes reference URLs so rule owners can detect stale controls on a weekly schedule.
- `--ledger <path.jsonl>` records every audit run for regression tracking.
- [skills/cloud-workspace-preflight/SKILL.md](skills/cloud-workspace-preflight/SKILL.md) lets AI coding agents run preflight checks and surface remediation hints while requiring explicit human approval before modifying cluster or IaC files.

## Limits
- Evaluates normalized JSON workspace manifests cleanly without spawning `terraform plan` or connecting to live cloud APIs.

## Platform Observability Readiness

`cloud_preflight.platform_observability` (`evaluate_observability`, `evaluate_observability_file`) validates observability manifests across services, infrastructure, data pipelines, and AI agent workflows: required pillars (`metrics`, `logs`, `traces`, `dashboards`), minimum 30-day retention, error-rate alert bounds (`(0, 5.0]`), trace correlation propagation, and agent-action audit logging.

```python
from cloud_preflight.platform_observability import evaluate_observability

report = evaluate_observability({
    "service_id": "research-api",
    "pillars": {"metrics": True, "logs": True, "traces": True, "dashboards": True},
    "retention_days": 90,
    "error_rate_alert_pct": 1.0,
    "trace_correlation_enabled": True,
    "agent_action_audit_enabled": True,
})
print(report.passed, report.score, report.missing_pillars)
```

Measured with `pytest tests/test_platform_observability.py -v`: `0/8` observability checks before -> **`8/8` checks (`7/7` tests passing)**, including empty/malformed inputs, retention & error-rate boundaries, missing/corrupt file & reader timeout errors, and pillar-score monotonicity.

### Limits
- Validates declarative JSON observability manifests; does not scrape live Prometheus, OpenTelemetry Collector, or cloud monitoring APIs.

## GPU Cluster Governance & Scheduling Preflight (`cloud_preflight.gpu_cluster_governance`)

`evaluate_gpu_cluster_governance`, `evaluate_gpu_cluster_file`, and `run_gpu_governance_eval` check Kubernetes/GPU AI cluster manifests across eight deterministic controls: supported batch/gang scheduler (`kueue`, `volcano`, `slurm`, `ray`, `default-scheduler-with-quota`), multi-tenant isolation, zero GPU overcommit (`sum(tenant_gpu_quotas) <= cluster_gpu_capacity`), per-tenant GPU caps, GPU Operator, RDMA + Network Operator pairing, explicit preemption policy, and DCGM observability metrics.

```bash
python3 -m cloud_preflight.gpu_cluster_governance && python3 -m unittest tests/test_gpu_cluster_governance.py -v
```

Measured across the 12-case fixed suite (`run_gpu_governance_eval`): capacity-only check **`4 / 12`** -> `evaluate_gpu_cluster_governance` **`12 / 12`** (`6 / 6` tests passing, zero new dependencies).

### Limits
- Validates declarative JSON cluster governance manifests; does not query live Kubernetes API servers, Slurm controllers, or NVIDIA DCGM exporters directly.
## Containerized Web-App & Privacy Preflight (`docker`, `privacy`)

`cloud_preflight.service_preflight` (`audit_dockerfile_service`, `extract_docker_service_spec`, CLI `audit-service`) parses multi-stage Dockerfiles (`FROM` tag pinning, non-root `USER`, `HEALTHCHECK`) alongside web-service privacy/CORS settings (`cors_allow_origins`, `pii_redaction_enabled`, `tls_in_transit_enforced`, `data_retention_days`, `consent_opt_out_supported`) against declarative `packs/docker/rules.json` and `packs/privacy/rules.json`.

Measured with `python3 -m cloud_preflight.bench` and `pytest -v`:
- Container + privacy controls caught before this addition: `0 / 8` (`flawed_service_score: 0`)
- Container + privacy controls caught after this addition: `8 / 8` (`hardened_service_score: 100`, `13 / 13` tests passing in `0.09s`)

```bash
python3 -m cloud_preflight.cli audit-service ./Dockerfile --runtime ./runtime.json
```

```python
from cloud_preflight import audit_dockerfile_service

report = audit_dockerfile_service(
    "FROM python:3.11-slim\nUSER appuser\nHEALTHCHECK CMD curl -f http://127.0.0.1:8000/health",
    {"cors_allow_origins": ["https://app.example.com"], "pii_redaction_enabled": True, "tls_in_transit_enforced": True, "data_retention_days": 90, "consent_opt_out_supported": True},
)
print(report.passed, report.score, report.evaluated_rules_count)
```

### Limits
- Parses top-level `FROM`, `USER`, and `HEALTHCHECK` Dockerfile directives and normalized JSON runtime metadata rather than running live container builds or Kubernetes API discovery.

- Raw `.tf` HCL / multi-document YAML AST parsing and live cluster `kubectl` inspection are not covered in this initial release.

## Azure Cloud Deployment Preflight (`azure_deploy`)

`cloud_preflight.azure_deploy` (`audit_azure_deployment`, `extract_arm_deployment_spec`, CLI `audit-azure`) extracts Azure Storage (`supportsHttpsTrafficOnly`, `allowBlobPublicAccess`, `minimumTlsVersion`), App Service (`httpsOnly`, `minTlsVersion`, `identity.type`), Key Vault (`enableRbacAuthorization`), and log retention settings from Azure ARM/Bicep JSON templates and scores them against declarative `packs/azure_deploy/rules.json`.

Measured with `python3 -m cloud_preflight.bench` and `pytest -v`:
- Azure deployment controls caught before this addition: `0 / 6` (`flawed_azure_score: 0`)
- Azure deployment controls caught after this addition: `6 / 6` (`hardened_azure_score: 100`, `7 / 7` tests in `tests/test_azure_deploy.py` passing)

```bash
python3 -m cloud_preflight.cli audit-azure ./deploy/main.json
```

```python
from cloud_preflight import audit_azure_deployment
from cloud_preflight.bench import HARDENED_ARM_TEMPLATE

report = audit_azure_deployment(HARDENED_ARM_TEMPLATE, target_name="prod-rg")
print(report.passed, report.score, report.evaluated_rules_count)
```

### Limits
- Inspects compiled ARM/Bicep JSON `resources[]` templates locally without invoking `az deployment group what-if` or calling Azure Resource Manager APIs.
- ARM nested linked templates (`Microsoft.Resources/deployments`) and Bicep source `.bicep` parsing (before `az bicep build`) are not covered yet.

## Verify-and-Repair Loop (`rubric.json`)

`cloud_preflight.verify_repair` (`verify_report`, `repair_and_verify`, CLI `verify-repair`) scores preflight report outputs (`0..100`) against [rubric.json](rubric.json), applies bounded mechanical repairs (at most `3` rounds, writing one JSON line per round to `--ledger`), and leaves non-mechanical critical policy failures untouched for human review.

| Check ID | Check Name | Weight | Threshold | Mechanical | What it checks |
|---|---|---:|---:|---|---|
| `VR-01` | `target_name_present` | 20 | 1 | Yes | Non-empty trimmed `target_name` |
| `VR-02` | `score_in_range` | 20 | 100 | Yes | `0 <= score <= 100` and `max_score == 100` |
| `VR-03` | `counts_consistent` | 20 | 1 | Yes | Totals match `findings[]` verdicts |
| `VR-04` | `finding_metadata_valid` | 20 | 1 | Yes | Lowercase `severity` and valid `https://` `source_url` |
| `VR-05` | `policy_critical_zero` | 20 | 0 | No | Zero critical policy failures (escalated to humans) |

Measured with `python3 -m cloud_preflight.bench`:
- Before repair on broken mechanical fixture (`BROKEN_MECHANICAL_REPORT`): `before_verify_score: 20 / 100` (fails threshold `80`)
- After `repair_and_verify` (`1` round): `after_repair_score: 100 / 100` (`passed: True`); non-mechanical critical faults remain unmutated and flagged in `human_review_required`.

```bash
python3 -m cloud_preflight.cli verify-repair ./report.json --ledger ./repair-ledger.jsonl
```

### Limits
- Repairs only deterministic structural, normalization, and derived-count defects; security policy remediation requires human review and confirmation.

## GitOps, Kubernetes & Infrastructure Preflight (`gitops_k8s`)

`cloud_preflight.gitops_k8s` (`audit_gitops_infra`, `extract_gitops_infra_spec`, CLI `audit-gitops`) validates Kubernetes workload container hardening (`privileged: false`, `allowPrivilegeEscalation: false`, immutable image tags/digests, CPU/memory limits), GitOps sync pinning (`targetRevision` not `HEAD`/`main`/`master` and `automatedSelfHeal: true`), Terraform remote state encryption/locking, and database TLS + backup retention against declarative [packs/gitops_k8s/rules.json](packs/gitops_k8s/rules.json).

Measured with `python3 -m cloud_preflight.bench` and `pytest -v`:
- GitOps/K8s/Terraform controls caught before this addition: `0 / 7` (`flawed_gitops_score: 0`)
- GitOps/K8s/Terraform controls caught after this addition: `7 / 7` (`hardened_gitops_score: 100`, `34 / 34` pytest tests passing in `0.3s`)

```bash
python3 -m cloud_preflight.cli audit-gitops ./infra-bundle.json --ledger ./audit-ledger.jsonl
```

```python
from cloud_preflight import audit_gitops_infra
from cloud_preflight.bench import HARDENED_GITOPS_BUNDLE

report = audit_gitops_infra(HARDENED_GITOPS_BUNDLE, target_name="prod-gitops")
print(report.passed, report.score, report.evaluated_rules_count)
```

### Limits
- Evaluates normalized JSON bundles offline without running `kubectl`, `argocd`, or `terraform plan` against live clusters or backends.
- Raw multi-document YAML manifests and HCL `.tf` AST parsing are not covered yet.

## Elastic Capacity Preflight (`capacity`)

`cloud_preflight.capacity_preflight` (`audit_capacity`, `extract_capacity_spec`, CLI `audit-capacity`) audits whether a workload can actually scale under a traffic peak: horizontal autoscaling enabled, a positive replica floor, at least twice that floor as headroom (`max_replicas >= 2 * min_replicas`, repo policy), a positive target CPU utilization, a downscale stabilization window of at least 60 seconds (the HPA behavior default is 300s; 60s is the documented custom example), and a readiness probe so new pods only take traffic once ready. Rules are declarative in [packs/capacity/rules.json](packs/capacity/rules.json), pinned to the official Kubernetes HPA documentation in `sources.lock.json`; the headroom/stabilization derivations live in `extract_capacity_spec` so the pack stays readable data.

Measured with `python3 -m cloud_preflight.bench` and `pytest tests/test_capacity_preflight.py -v`:
- Capacity controls caught before this addition: `0 / 6` (`flawed_capacity_score: 0`)
- Capacity controls caught after this addition: `6 / 6` (`hardened_capacity_score: 100`, `6 / 6` tests passing)

```bash
python3 -m cloud_preflight.cli audit-capacity ./capacity.json --ledger ./audit-ledger.jsonl
```

```python
from cloud_preflight import audit_capacity

report = audit_capacity({
    "hpa_enabled": True,
    "min_replicas": 3,
    "max_replicas": 12,
    "target_cpu_utilization_percent": 65,
    "downscale_stabilization_seconds": 300,
    "readiness_probe_configured": True,
})
print(report.passed, report.score, report.evaluated_rules_count)  # True 100 6
```

### Limits
- Audits normalized JSON capacity specs offline; it does not talk to the Kubernetes API, create HPAs, or simulate metric-driven scaling decisions.
- Thresholds that the HPA documentation leaves to operators (headroom multiple, 60s stabilization floor) are this repo's policy values, labelled as such in the pack messages.

## Shared AI Gateway, Model Routing & MCP Preflight (`ai_platform`)

`cloud_preflight.ai_platform` (`audit_ai_platform`, `extract_ai_platform_spec`, CLI `audit-ai-platform`) validates shared LLM gateway authentication and rate limits, ordered fallback routing with bounded timeouts, per-route spend budgets (`spendBudgetUsd > 0`) and `costCenter` attribution, pinned MCP server versions with non-empty `allowedTools` and `unrestrictedShell: false`, OpenTelemetry tracing, eval gates (`evalGateEnabled`, `evalCaseCount > 0`), and TLS-only endpoints against [packs/ai_platform/rules.json](packs/ai_platform/rules.json).

Measured with `python3 -m cloud_preflight.bench` and `pytest -v`:
- AI platform controls caught before this addition: `0 / 6` (`flawed_ai_platform_score: 0`)
- AI platform controls caught after this addition: `6 / 6` (`hardened_ai_platform_score: 100`, `41 / 41` pytest tests passing in `0.33s`)

```bash
python3 -m cloud_preflight.cli audit-ai-platform ./ai-platform-bundle.json --ledger ./audit-ledger.jsonl
```

```python
from cloud_preflight import audit_ai_platform
from cloud_preflight.bench import HARDENED_AI_PLATFORM_BUNDLE

report = audit_ai_platform(HARDENED_AI_PLATFORM_BUNDLE, target_name="prod-ai-gw")
print(report.passed, report.score, report.evaluated_rules_count)
```

### Limits
- Inspects declarative JSON gateway/MCP runtime manifests offline without calling live LLM providers, MCP transports, or tracing backends.
- Live token-cost metering, prompt-injection fuzzing, and dynamic traffic shifting are not covered yet.

## Medallion Warehouse & Dataform Transform Preflight (`dataform_warehouse`)

`cloud_preflight.dataform_warehouse` (`audit_warehouse_transform`, `extract_warehouse_transform_spec`, CLI `audit-warehouse`) checks medallion coverage (`bronze`, `silver`, `gold`), incremental model idempotency (`uniqueKey`, `partitionBy`, `retries > 0`), Dataform assertions across `silver`/`gold` transforms, explicit `semantic_definitions`, freshness SLAs (`maxStalenessHours <= 24`, `alertOnStale: true`), and PII masking + retention bounds against [packs/dataform_warehouse/rules.json](packs/dataform_warehouse/rules.json).

Measured with `python3 -m cloud_preflight.bench` and `pytest -v`:
- Warehouse controls caught before this addition: `0 / 6` (`flawed_warehouse_score: 0`)
- Warehouse controls caught after this addition: `6 / 6` (`hardened_warehouse_score: 100`, `53 / 53` pytest tests passing in `0.36s`)

```python
from cloud_preflight import audit_warehouse_transform
from cloud_preflight.bench import HARDENED_WAREHOUSE_BUNDLE

report = audit_warehouse_transform(HARDENED_WAREHOUSE_BUNDLE, target_name="prod-dw")
print(report.passed, report.score, report.evaluated_rules_count)  # True 100 6
```

### Limits
- Audits declarative warehouse/Dataform JSON bundles offline without connecting to BigQuery, Snowflake, or dbt/Dataform runtimes.
- Column-level SQL AST lineage and warehouse cost estimation are not covered yet.

## Media Synthesis & ML Serving Preflight (`media_inference`)

`cloud_preflight.media_inference` (`audit_media_inference`, `extract_media_inference_spec`, CLI `audit-media-inference`) validates audio/video and TTS serving pipelines against bounded `sampleRateHz`/`fps` + batch/duration caps, pinned immutable model artifacts (`pytorch`/`onnx`/`safetensors`/`tensorrt`, never `latest`), `p95LatencyMs <= p95BudgetMs`, bounded backpressure queues (`maxQueueDepth > 0`, `workerCount > 0`, `shed`/`reject`/`backoff`), quality eval gates (`mos`, `wer`), and TLS endpoints via [packs/media_inference/rules.json](packs/media_inference/rules.json).

Measured with `pytest -v` and `python3 -m cloud_preflight.bench`:
- `pytest tests/test_media_inference.py -v`: `0/7` before implementation -> `7/7` passing after (`60/60` total suite in `0.40s`); `0/6 -> 6/6` serving controls caught (`media_p95_ms: 0.058 ms` across 100 load runs).

```python
from cloud_preflight import audit_media_inference
from cloud_preflight.bench import HARDENED_MEDIA_INFERENCE_BUNDLE

report = audit_media_inference(HARDENED_MEDIA_INFERENCE_BUNDLE, target_name="prod-media-gw")
print(report.passed, report.score, report.evaluated_rules_count)  # True 100 6
```

### Limits
- Evaluates normalized media inference serving manifests locally without executing GPU model inference, live audio/video generation, or TensorFlow SavedModel graphs.

## Use it from an agent

Install the skill and package into `Claude Code`, `Codex`, or `Cursor` in three lines:
```bash
git clone https://github.com/itsoumya-d/cloud-workspace-preflight.git
mkdir -p .claude/skills && cp -r cloud-workspace-preflight/skills/cloud-workspace-preflight .claude/skills/
python3 -m pip install -e ./cloud-workspace-preflight
```
(Replace `.claude/skills/` with `~/.codex/skills/` for Codex or `.cursor/skills/` for Cursor.)

First prompt to give the agent:
> Run the `cloud-workspace-preflight` skill against `examples/flawed-pilot.json`, list every critical finding with its `source_url`, and wait for my approval before changing any file.

Measured with `pytest tests/test_agent_skill.py -v`:
- End-to-end skill steps verified before this addition: `0 / 6` (`list-packs` missing; workflow untested)
- End-to-end skill steps passing after this addition: `6 / 6` (100-iteration CLI load `p95`: `1.042 ms` vs `25 ms` budget; `media_p95_ms: 0.102 ms` in `cloud_preflight.bench`)

### Limits
- Drives only local deterministic JSON/Dockerfile audits and rubric report verification without mutating source IaC manifests unless a human reviewer edits or approves changes.

## AWS Landing Zone & SRE Guardrails Preflight (`aws_landing_zone`)

`cloud_preflight.aws_landing_zone` (`audit_aws_landing_zone`, `extract_aws_landing_zone_spec`, CLI `audit-aws-landing-zone`) validates multi-account AWS Organizations / Control Tower SCP guardrails (`denyRootUser`, `regionDenyEnabled`, `>= 2` OUs), organization-wide KMS-encrypted CloudTrail logging to a dedicated Log Archive account, IAM Identity Center SSO + OIDC federation without static IAM keys, pinned encrypted Terraform/CDK/CloudFormation modules with plan approval, Multi-AZ resilience (`rpoMinutes <= rtoMinutes`), and SRE/DORA SLO guardrails (`sloAvailabilityTarget >= 99.0`, all 4 DORA metrics tracked, `maxChangeFailureRatePct <= 15.0`) against [packs/aws_landing_zone/rules.json](packs/aws_landing_zone/rules.json).

Measured with `python3 -m cloud_preflight.bench` and `pytest -v`:
- Commands from clean clone to audit result: `1` (`python3 -m cloud_preflight.cli audit-aws-landing-zone ./aws-lz-bundle.json`)
- Landing-zone / SRE controls caught before -> after: `0 / 6 -> 6 / 6` (`flawed_aws_lz_score: 0`, `hardened_aws_lz_score: 100`, `aws_lz_elapsed_ms: 0.129 ms`, `73 / 73` pytest tests passing in `0.55s`)

```bash
python3 -m cloud_preflight.cli audit-aws-landing-zone ./aws-lz-bundle.json --ledger ./lz-ledger.jsonl
```

```python
from cloud_preflight import audit_aws_landing_zone
from cloud_preflight.bench import HARDENED_AWS_LANDING_ZONE_BUNDLE

report = audit_aws_landing_zone(HARDENED_AWS_LANDING_ZONE_BUNDLE, target_name="prod-aws-lz")
print(report.passed, report.score, report.evaluated_rules_count)  # True 100 6
```

### Limits
- Evaluates declarative JSON landing-zone and SRE configuration bundles offline without calling AWS Organizations, Control Tower APIs, or live DORA telemetry stores.
- Terraform HCL AST parsing across nested account-factory modules is not covered yet.

## AWS API Gateway QA & X-Ray Preflight (`api_gateway_qa`)

`cloud_preflight.api_gateway_qa` (`audit_api_gateway_qa`, `extract_api_gateway_qa_spec`, CLI `audit-api-qa`) validates route authentication (`jwt`/`iam`/`cognito`/`mtls` + `wafEnabled`), error-contract coverage (`400`, `401`/`403`, `429`, `500` with `leakStackTrace: false`), throttling & timeout bounds (`1 <= timeoutMs <= 29000`), AWS X-Ray tracing & CloudWatch alarms, CI functional/edge/security case counts, and HTTPS endpoints against [packs/api_gateway_qa/rules.json](packs/api_gateway_qa/rules.json).

Measured with `pytest tests/test_api_gateway_qa.py -v` and `python3 -m cloud_preflight.bench`:
- API QA controls caught before -> after: `0 / 6 -> 6 / 6` (`flawed_api_qa_score: 0`, `hardened_api_qa_score: 100`, `api_qa_p95_ms: 0.146 ms`, `79 / 79` pytest suite passing in `0.99s`)

```bash
python3 -m cloud_preflight.cli audit-api-qa ./api-qa-bundle.json --ledger ./qa-ledger.jsonl
```

### Limits
- Validates normalized API Gateway QA & X-Ray test bundles offline without invoking live AWS API Gateway stages, Postman/Newman runners, or live load generators.

## Conversational AI & Enterprise Connector Preflight (`conversational_ai`)

`cloud_preflight.conversational_ai` (`audit_conversational_ai`, `extract_conversational_ai_spec`, CLI `audit-conversational-ai`) validates speech/text NLP channel thresholds (`asrTimeoutMs <= 3000`, `minConfidence >= 0.70`), prompt-injection and PII redaction guardrails, citation grounding with low-confidence handoff, scoped `https://` enterprise connectors (`oauth2`/`jwt`/`mtls`/`iam`), and `>= 10`-case eval gates against [packs/conversational_ai/rules.json](packs/conversational_ai/rules.json).

Measured with `pytest -v` and `python3 -m cloud_preflight.bench`:
- Commands from clean clone to audit result: `1` (`python3 -m cloud_preflight.cli audit-conversational-ai ./conv-bundle.json`)
- Conversational AI controls caught before -> after: `0 / 6 -> 6 / 6` (`flawed_conv_score: 0`, `hardened_conv_score: 100`, `conv_p95_ms: 0.051 ms`, `91 / 91` pytest suite passing in `1.08s`)

### Limits
- Audits declarative conversational runtime and connector manifests offline without calling live speech-to-text providers, enterprise APIs, or hosted LLMs.

## Cloud Architecture Governance & Migration Preflight (`cloud_governance`)

`cloud_preflight.cloud_governance` (`audit_cloud_governance`, `extract_cloud_governance_spec`, CLI `audit-cloud-governance`) validates enterprise cloud landing-zone policy enforcement (`policyMode == "enforce"`, no wildcard RBAC, PIM JIT + MFA), FinOps cost-allocation tagging (`owner`, `environment`, `cost_center`) with `50%-100%` budget alerts and rightsizing, migration wave dependency/cutover/rollback checks (`0 < rpoMinutes <= rtoMinutes`), zero-trust private-endpoint & TLS >= 1.2 segmentation, ZRS/GRS/GZRS/multi-region DR drill recency (`<= 180` days), and signed Architecture Decision Records (ADRs) with `>= 99.0%` SLOs against [packs/cloud_governance/rules.json](packs/cloud_governance/rules.json).

Measured with `pytest -v` and `python3 -m cloud_preflight.bench`:
- Commands from clean clone to audit result: `1` (`python3 -m cloud_preflight.cli audit-cloud-governance ./cloud-gov.json`)
- Governance & migration controls caught before -> after: `0 / 6 -> 6 / 6` (`flawed_cloud_gov_score: 0`, `hardened_cloud_gov_score: 100`, `cloud_gov_p95_ms: 0.192 ms`, `98 / 98` pytest suite passing in `2.72s`)

```bash
python3 -m cloud_preflight.cli audit-cloud-governance ./cloud-gov.json --ledger ./cgov-ledger.jsonl
```

### Limits
- Validates normalized JSON architecture, FinOps, and migration manifests offline without querying Azure Resource Graph, AWS Cost Explorer, or live DR runbooks.

## Snowflake & dbt Warehouse Migration Preflight (`snowflake_dbt`)

`cloud_preflight.snowflake_dbt` (`audit_snowflake_dbt`, `extract_snowflake_dbt_spec`, CLI `audit-snowflake-dbt`) validates Snowflake/dbt target warehouse metadata and clustering keys on >= 10M-row tables, `unique`/`not_null` primary-key tests and enforced mart contracts, T-SQL-to-Snowflake dialect completion with exact row conservation (`rowsIn == rowsOut + rowsRejected`) and aggregate delta tolerance checks, Azure DevOps / GitHub Actions CI gates (`sqlLintEnabled`, `dbtTestOnPr`, `branchProtection`), source freshness bounds (`<= 24h`) with lineage docs, and Snowflake RBAC/auto-suspend/resource-monitor/PII masking controls against [packs/snowflake_dbt/rules.json](packs/snowflake_dbt/rules.json).

Measured with `pytest -v` and `python3 -m cloud_preflight.bench`:
- Commands from clean clone to audit result: `1` (`python3 -m cloud_preflight.cli audit-snowflake-dbt ./snowflake-dbt.json`)
- Warehouse migration controls caught before -> after: `0 / 6 -> 6 / 6` (`flawed_snowflake_dbt_score: 0`, `hardened_snowflake_dbt_score: 100`, `snowflake_dbt_p95_ms: 0.057 ms`, `111 / 111` pytest suite passing in `1.83s`)

```bash
python3 -m cloud_preflight.cli audit-snowflake-dbt ./snowflake-dbt.json --ledger ./sdb-ledger.jsonl
```

### Limits
- Validates normalized Snowflake, dbt, Azure DevOps CI, and reconciliation JSON manifests offline without connecting to live Snowflake warehouses, SQL Server instances, or Azure DevOps REST APIs.
- AST parsing of arbitrary `.sql` procedural stored-procedure cursors is not covered yet.

## Service Engineering, Delivery & AI Governance Standards Preflight (`service_standards`)

`cloud_preflight.service_standards` (`audit_service_standards`, `extract_service_standards_spec`, CLI `audit-service-standards`) validates code review & ADR/runbook policies (`minApprovals >= 2`, `codeownersRequired`, `adrRequired`, `runbookUpdated`), minor-unit integer ledger zero-sum invariants with idempotency keys and versioned events, explicit API versioning (`uri`/`header`/`semver`) with schema validation and `100-30000 ms` timeouts, CI/CD automated unit/integration test and DORA metrics gates, AI-assisted engineering review/redaction/eval guardrails, and structured logging, distributed tracing, SLOs, and post-incident reviews against [packs/service_standards/rules.json](packs/service_standards/rules.json).

Measured with `pytest -v` and `python3 -m cloud_preflight.bench`:
- Commands from clean clone to audit result: `1` (`python3 -m cloud_preflight.cli audit-service-standards ./service-standards.json`)
- Engineering & delivery standards controls caught before -> after: `0 / 6 -> 6 / 6` (`flawed_service_standards_score: 0`, `hardened_service_standards_score: 100`, `service_standards_p95_ms: 0.076 ms`, `118 / 118` pytest suite passing in `3.32s`)

```bash
python3 -m cloud_preflight.cli audit-service-standards ./service-standards.json --ledger ./std-ledger.jsonl
```

```python
from cloud_preflight import audit_service_standards
from cloud_preflight.bench import HARDENED_SERVICE_STANDARDS_BUNDLE

report = audit_service_standards(HARDENED_SERVICE_STANDARDS_BUNDLE, target_name="core-lending-api")
print(report.passed, report.score, report.evaluated_rules_count)  # True 100 6
```

### Limits
- Evaluates normalized service standards, ledger minor-unit invariants, and CI/DORA configuration bundles offline without calling GitHub/Azure DevOps APIs, APM backends, or live message brokers.
- Static AST parsing of TypeScript/Vue source repositories is not covered yet.

## Database Operations Sentinel Integration

Together, `cloud-workspace-preflight` and [`database-operations-sentinel`](https://github.com/itsoumya-d/database-operations-sentinel) gate infrastructure changes across both Kubernetes/Terraform/AWS posture (`audit_gitops_infra`) and PostgreSQL HA/RPO/residency promises (`python3 -m sentinel.promise_preflight`).
Run: `python3 integrations/database-operations-sentinel/run_example.py --sentinel-dir ../database-operations-sentinel`
Measured before -> after: `0 / 2 -> 2 / 2` release cases matched (`126.73 ms`, `6 / 6` integration tests passing in `0.74s`).

## Combined Workspace + Surface Rollout Gate (`surface-karya`)
Together, `cloud-workspace-preflight` and `surface-karya` combine multi-cloud AWS/Docker/privacy workspace preflight checks (`audit_workspace`) with Generative UI surface payload verification via `python3 -m surface_karya.cli verify` ([integrations/surface-karya/](integrations/surface-karya/)).
Run the combined example: `python3 integrations/surface-karya/run_example.py --surface-karya-dir ../surface-karya`
Measured before -> after: `0 / 2 -> 2 / 2` rollout cases matched (`237.32 ms`, `6 / 6` integration tests passing in `0.79s`).

## Combined Workspace + Semantic Retrieval Gate (`entity-embed-eval`)
Together, `cloud-workspace-preflight` and `entity-embed-eval` gate AI search deployments on both cloud infrastructure security (`audit_workspace`) and calibrated embedding retrieval metrics (`python3 -m entity_embed_eval.cli benchmark`) in [integrations/entity-embed-eval/](integrations/entity-embed-eval/).
Run the combined example: `python3 integrations/entity-embed-eval/run_example.py --entity-embed-eval-dir ../entity-embed-eval`
Measured before -> after: workspace-only `2 / 3` (misses degraded RAG recall) -> combined **`3 / 3` cases matched** (`6 / 6` integration tests passing in `tests/test_entity_embed_eval_integration.py`).

## Combined Workspace + Commerce ERP Ledger Gate (`commerce-erp-sync`)
Together, `cloud-workspace-preflight` and `commerce-erp-sync` gate commerce deployments on both cloud workspace security (`audit_workspace`) and REST ERP catalog/order/reconciliation verification (`GET /health`, `POST /products/sync`, `POST /orders`, `POST /reconcile`) in [integrations/commerce-erp-sync/](integrations/commerce-erp-sync/).
Run the combined example: `python3 integrations/commerce-erp-sync/run_example.py --commerce-url http://127.0.0.1:8000`
Measured before -> after on `rollout_cases.json`: workspace-only `2 / 3` -> combined **`3 / 3` cases matched (`6 / 6` integration tests passing in `tests/test_commerce_erp_sync_integration.py`)**.

## Agent Instructions & Skill Quality Preflight (`agent_instructions`)

`cloud_preflight.agent_instructions` (`audit_agent_instructions`, `audit_agent_instruction_file`, `evaluate_agent_instructions_suite`, CLI `audit-agent-instructions`) validates repository coding-agent instructions (`AGENTS.md`, `CLAUDE.md`, `SKILL.md`) and normalized skill manifests against [packs/agent_instructions/rules.json](packs/agent_instructions/rules.json): YAML frontmatter (`name` + `description`), explicit trigger/scope boundaries, runnable verification commands with expected outcomes, human-approval and no-bypass safety rules (`--no-verify`/`--force`), conflict/ambiguity checks, ordered workflow steps with live local link verification, and a `<= 400` line context budget.

Measured on the 12-case evaluation suite with `pytest -v` and `python3 -m cloud_preflight.bench`:
- Repository instruction/skill cases matched before -> after: `6 / 12 -> 12 / 12` (`agent_instructions_eval_ms: 0.948 ms`, `124 / 124` pytest suite passing in `1.97s`)

```bash
python3 -m cloud_preflight.cli audit-agent-instructions skills/cloud-workspace-preflight/SKILL.md --repo-root .
```

### Limits
- Checks markdown structure, trigger/safety markers, line budget, and local file links statically without invoking a live LLM judge or executing shell commands inside the target file.
- Multi-file `@import` transclusion trees across nested monorepo subdirectories are not resolved recursively yet.

## RAG, Guardrails & Cost/Latency Routing Preflight (`rag_llm_ops`)

`cloud_preflight.rag_llm_ops` (`audit_rag_llm_ops`, `extract_rag_llm_ops_spec`, `evaluate_rag_llm_ops_suite`, CLI `audit-rag-llm-ops`) validates production RAG and agent deployment manifests against [packs/rag_llm_ops/rules.json](packs/rag_llm_ops/rules.json): bounded retrieval parameters (`topK` 1–20, `chunkTokens <= 1024`, `similarityThreshold >= 0.60`, pinned non-latest `embeddingModel`), pinned prompt versions with delimited retrieved context and enforced structured output schemas, prompt-injection screening with explicit tool allowlists and `maxToolSteps <= 12`, semantic caching and tiered small/large model routing (`p95LatencyBudgetMs <= 15000`, `maxCostPerTaskUsd > 0`), deterministic golden eval gates (`goldenCaseCount >= 12`, `minFaithfulnessScore >= 0.85`, integer `seed`), and TLS-only vector endpoints.

Measured with `python3 -m pytest -v tests/test_rag_llm_ops.py`:
- Commands from clean clone to audit result: `1` (`python3 -m cloud_preflight.cli audit-rag-llm-ops ./rag-bundle.json`)
- Fixed 12-case RAG/LLM-ops eval suite matched before -> after: `0 / 12` (`ImportError` before module existed) -> `12 / 12` (`6 passed in 0.04s`; `136 / 136` full suite passing in `2.42s`)

```bash
python3 -m cloud_preflight.cli audit-rag-llm-ops ./rag-bundle.json --ledger ./rag-ledger.jsonl
```

### Limits
- Audits declarative RAG, prompt, guardrail, and routing configuration bundles offline without querying live vector databases, model provider endpoints, or judge LLMs.

## Customer Identity Mesh & GDPR Data Contract Preflight (`customer_identity_mesh`)

`cloud_preflight.customer_identity_mesh` (`audit_identity_mesh`, `extract_identity_mesh_spec`, `evaluate_identity_mesh_suite`, CLI `audit-identity-mesh`) validates cross-source customer identity unification and supplier data-contract bundles against [packs/customer_identity_mesh/rules.json](packs/customer_identity_mesh/rules.json): enforced multi-system supplier contracts with pinned schemas, deterministic match keys and survivorship deduplication, GDPR consent, PII masking, erasure propagation, and scoped RBAC, explicit allowlisted units on every metric sample (refusing unit-less or negative values), positive warehouse cost budgets with dbt contracts, and TLS-only activation sync endpoints.

Measured with `python3 -m pytest -v tests/test_customer_identity_mesh.py`:
- Commands from clean clone to audit result: `1` (`python3 -m cloud_preflight.cli audit-identity-mesh ./identity-mesh.json`)
- Fixed 20-case contract/GDPR/unit suite matched before -> after: `0 / 20` (`ImportError` before module existed) -> `20 / 20` (`16 / 16` bad inputs rejected cleanly, `6 passed in 0.10s`, CLI runtime `0.11 ms`)

```bash
python3 -m cloud_preflight.cli audit-identity-mesh ./identity-mesh.json --ledger ./idm-ledger.jsonl
```

### Limits
- Validates normalized JSON customer-identity and supplier-contract manifests offline without querying live warehouses, identity-graph databases, or CRM APIs directly.

## Governance & Compliance Preflight Bridge (`certiflow-ai`)

Together, `cloud-workspace-preflight` and `certiflow-ai` combine AWS/Kubernetes/Docker/privacy preflight checks (`audit_workspace`) with live `certiflow-ai` control verification (`/api/verify`, `/api/health`) and framework audit scores (`/api/export`) via [`integrations/certiflow-ai`](integrations/certiflow-ai/README.md) (`7/12` workspace-only baseline -> `12/12` governed decisions, `6/6` integration tests green).
Run: `CERTIFLOW_URL=http://127.0.0.1:3000 python3 integrations/certiflow-ai/run_example.py` (or `python3 -m pytest -v tests/test_certiflow_ai_integration.py`).
Limits: Integration tests use a local Python `http.server` matching `certiflow-ai` routes; live runs require an active `certiflow-ai` HTTP instance.

## Event-Driven API & Production Rollout Preflight (`production_readiness`)

`cloud_preflight.production_readiness` (`audit_production_readiness`, `audit_production_readiness_file`, `extract_production_readiness_spec`, `evaluate_production_readiness_suite`, CLI `audit-production-readiness`) scores event-driven backend deployments against [packs/production_readiness/rules.json](packs/production_readiness/rules.json): DLQ/retry/idempotency bounds, multi-replica canary auto-rollback thresholds (bps), structured tracing & error-budget synthetic probes with redacted runbook URLs, encrypted backups with 90-day restore verification and 2190-day audit retention, and GraphQL/REST depth & payload rate limits.

Measured with `python3 -m pytest -v tests/test_production_readiness.py`:
- Commands from clean clone to audit result: `1` (`python3 -m cloud_preflight.cli audit-production-readiness ./prod-bundle.json --ledger ./prod-ledger.jsonl`)
- Fixed 6-case production readiness suite before -> after: `0 / 6` (`ImportError` before module existed) -> `6 / 6` tests passing, `flawed_score: 0` -> `hardened_score: 100` (`5 / 5` rules caught)

### Limits
- Validates declarative production configuration JSON offline without calling cloud provider, message broker, or APM APIs directly.

## Telemetry & Cloud Preflight Bridge (`industrial-telemetry-sentinel`)

Together, `cloud-workspace-preflight` and `industrial-telemetry-sentinel` combine AWS/Kubernetes infrastructure preflight checks (`audit_workspace`) with OT device stream verification (`telemetry_sentinel.cli verify`) across silent, late, and garbage sensor failures via [`integrations/industrial-telemetry-sentinel`](integrations/industrial-telemetry-sentinel/README.md) (`7/12` infra-only baseline -> `12/12` combined decisions, `1` command, `6/6` integration tests passing).
Run: `python3 integrations/industrial-telemetry-sentinel/run_example.py` (or `python3 -m pytest -v tests/test_industrial_telemetry_integration.py`).
Limits: Enforces bounded queue batches (`max_queue_size`) and interacts exclusively via the `telemetry_sentinel.cli verify --input` JSON interface or an injected deterministic test runner.

## Container Orchestration & Platform Pipeline Preflight (`platform_pipeline`)

`cloud_preflight.platform_pipeline` (`audit_platform_pipeline`, `audit_platform_pipeline_file`, `extract_platform_pipeline_spec`, `evaluate_platform_pipeline_suite`, CLI `audit-platform-pipeline`) scores container runtime isolation (`privileged: false`, `runAsNonRoot`, read-only rootfs, pinned digest/tags), GitHub Actions SHA pinning + OIDC + minimal permissions, Kubernetes/Helm PDB & probes, Ansible/IaC state-lock & check-mode idempotency, and cluster observability with redacted runbook URLs against [packs/platform_pipeline/rules.json](packs/platform_pipeline/rules.json).

Measured with `python3 -m pytest -v tests/test_platform_pipeline.py`:
- Commands from clean clone to audit result: `1` (`python3 -m cloud_preflight.cli audit-platform-pipeline ./plat.json --ledger ./plat-ledger.jsonl`)
- Fixed 6-case platform pipeline suite before -> after: `0 / 6` (`ImportError` before module existed) -> `6 / 6` tests passing, `flawed_score: 0` -> `hardened_score: 100` (`5 / 5` rules caught)

### Limits
- Validates declarative platform JSON specs offline without running `helm template`, `ansible-playbook --check`, or live Kubernetes cluster queries.

## Application Framework & Agent Sandbox Preflight (`application_framework`)

`cloud_preflight.application_framework` (`audit_application_framework`, `audit_application_framework_file`, `extract_application_framework_spec`, `evaluate_application_framework_suite`, CLI `audit-app-framework`) evaluates polyglot service templates (`spring-boot`, `nodejs`, `python`), cloud coding-agent sandbox isolation (`isolatedExecution`, `readOnlyRepoMount`, non-wildcard IAM, human PR approval), AWS ECS/Fargate & Lambda runtime resource/health bounds, CI quality + eval fixture gates, canary/rollback migration plans (`canaryStepPct` 1..50, `errorBudgetAbortBps` <= 200), and per-PR cost/trace governance against [packs/application_framework/rules.json](packs/application_framework/rules.json).

Measured with `python3 -m pytest -v tests/test_application_framework.py`:
- Commands from clean clone to audit result: `1` (`python3 -m cloud_preflight.cli audit-app-framework ./framework.json --ledger ./fw-ledger.jsonl`)
- Fixed 12-case eval suite before -> after: `{'has_app_framework': False}` (`0 / 12` evaluated) -> `matched: 12 / 12`, `accuracy_pct: 100.0`, `elapsed_ms: 0.759` (`6 / 6` tests in `tests/test_application_framework.py`; `186 / 186` total pytest tests passing)

### Limits
- Validates exported JSON template and migration manifests offline without invoking live AWS ECS/Lambda control-plane APIs or spinning up agent containers.

## Governance & Compliance Bridge (`aeo_geo`)

Together, `cloud-workspace-preflight` and `aeo_geo` combine AWS/Kubernetes workspace preflight checks (`audit_workspace`) with `aeo_geo` Singapore PDPA DPO/privacy/72h-breach and IRAS GST display rule packs (`packs/sg/rules.json`) plus `watch/latest.json` source-freshness checks via [`integrations/aeo_geo`](integrations/aeo_geo/README.md) (`7 / 12` infra-only baseline -> `12 / 12` combined decisions, `6 / 6` integration tests passing in `0.13s`).
Run: `python3 integrations/aeo_geo/run_example.py --eval` (or `python3 -m pytest -v tests/test_aeo_geo_integration.py`).
Limits: Evaluates declarative workspace manifests and `aeo_geo` public pack/watch JSON files offline without querying live AWS APIs or hosted compliance endpoints.

## Mobile Release Performance, Accessibility & Security Preflight (`mobile_release`)

`cloud_preflight.mobile_release` (`audit_mobile_release`, `audit_mobile_release_file`, `evaluate_mobile_release_suite`, CLI `audit-mobile-release`) audits mobile release bundles against [packs/mobile_release/rules.json](packs/mobile_release/rules.json): cold start (`<= 2000ms`), frames over `16ms` (`<= 2.0%`), bundle cap (`<= 50MB`), OWASP MASVS security (TLS pinning, Keystore/Keychain encryption, PKCE/biometric auth, embedded secret scan), WCAG accessibility (`100%` labels, `>= 4.5` contrast, dynamic text scaling), encrypted offline cache/sync intervals, and CI coverage (`>= 80%`) + canary rollouts (`1–25%`).

```bash
python3 -m cloud_preflight.cli audit-mobile-release ./mobile-release.json
```

Measured with `python3 -m pytest -v tests/test_mobile_release.py`: `flawed_score: 0` -> `hardened_score: 100` (`0 / 1 -> 1 / 1` passing release gate; `6 / 6` module specs and `198 / 198` total pytest tests passing in `10.85s`).
Limits: Evaluates exported JSON release manifests offline without profiling live iOS/Android simulators or signing production app binaries.

## Agentic Coworker & Multi-Agent Production Preflight (`agentic_coworker`)

Platform engineers promoting knowledge-worker agents from prototype to Kubernetes production can audit LangGraph/ADK checkpointing & recursion limits (`1..25`), signed A2A & version-pinned MCP tool boundaries, human-in-the-loop/tenant guardrails, React + FastAPI/Flask Kubernetes probe/resource bounds, OpenTelemetry + offline eval gates (`>= 90%` across `>= 10` cases), and TLS-only endpoints with one command against [packs/agentic_coworker/rules.json](packs/agentic_coworker/rules.json).

```bash
python3 -m cloud_preflight.cli audit-agentic-coworker ./coworker-bundle.json --ledger ./coworker-ledger.jsonl
```

Measured with `python3 -m cloud_preflight.agentic_coworker` and `python3 -m pytest -v tests/test_agentic_coworker.py`:
- Before (presence-only `orchestrator`/`runtime` check): `3 / 12` fixed cases scored accurately
- After (`audit_agentic_coworker` enabled): **`12 / 12`** cases scored accurately (`7 / 7` tests passing in `0.15s`)

### Limits
- Validates normalized coworker JSON manifests offline without calling live Kubernetes APIs, executing live LLM evaluations, or probing remote MCP/A2A endpoints over the network.

## Integration: `cloud-workspace-preflight` + `survey-analytics-privacy-runtime`

Together, `cloud-workspace-preflight` and `survey-analytics-privacy-runtime` combine infrastructure security audits (`audit_workspace`) with jurisdiction privacy-runtime rules (`k_anonymity`, `log_retention_days`, `minor_age_years`, plus optional `watch/latest.json` freshness) over `survey-analytics-privacy-runtime`'s public `data/packs/<country>/rules.json` files via [`integrations/survey-analytics-privacy-runtime`](integrations/survey-analytics-privacy-runtime/README.md) (`7/12` infra-only -> `12/12` combined).
Run: `python3 integrations/survey-analytics-privacy-runtime/run_example.py --eval` (`python3 -m pytest -v tests/test_survey_privacy_runtime_integration.py`).

## Azure Kubernetes Service & Docker Workload Readiness Preflight (`aks_workloads`)

`cloud_preflight.aks_workloads` (`audit_aks_workloads`, `extract_aks_workloads_spec`, CLI `audit-aks-workloads`) validates Azure Container Registry (ACR) Managed Identity pulls (`acrAdminUserEnabled: false`), immutable non-`:latest` container digests with `runAsNonRoot` / `allowPrivilegeEscalation: false`, Kubernetes liveness/readiness probes and CPU/memory bounds, multi-zone replica + PodDisruptionBudget configuration, Service Bus/Redis async worker bounded retries + dead-lettering + idempotency keys, and Container Insights Log Analytics retention against [packs/aks_workloads/rules.json](packs/aks_workloads/rules.json).

Measured with `python3 -m cloud_preflight.bench` and `pytest tests/test_aks_workloads.py -v`:
- AKS workload controls caught before -> after: `0 / 6` (`flawed_aks_score: 0`) -> `6 / 6` (`hardened_aks_score: 100`, `aks_p95_ms: 0.053`, `6 / 6` tests passing in `0.18s`)

```bash
python3 -m cloud_preflight.cli audit-aks-workloads ./aks-release-bundle.json --ledger ./audit-ledger.jsonl
```

### Limits
- Audits normalized ACR, AKS workload, and async-worker JSON release bundles offline without querying live `az aks` / Kubernetes control planes or inspecting raw Helm chart YAML files.

## Durable Agent Runtime & Memory Lifecycle Audit (`durable_agent_runtime`)

`cloud_preflight.durable_agent_runtime` (`audit_durable_runtime`, `load_runtime_spec`, `run_durable_runtime_eval`) validates agent runtime configurations across checkpointing, bounded retries with backoff, finite per-step timeouts, deterministic replay, idempotency keys, state retention bounds, PII redaction, encryption at rest, and optional fail-closed `state_store_probe` health checks.

```bash
python3 -m cloud_preflight.durable_agent_runtime && pytest tests/test_durable_agent_runtime.py -v
```

Measured on the 12-case fixed suite: checkpoint-only baseline **4 / 12** -> `audit_durable_runtime` **12 / 12** (`7 / 7` tests passing). Limits: validates declarative JSON runtime specs offline with an injectable probe; does not connect to live object stores, KMS keys, or workflow schedulers.

## Integration: `cloud-workspace-preflight` + `llm-control-plane`

Together, `cloud-workspace-preflight` and [`llm-control-plane`](https://github.com/itsoumya-d/llm-control-plane) enforce both cloud infrastructure controls (`audit_workspace`) and LLM gateway compliance/audit-chain governance (`python3 -m llm_control_plane.cli health` and `verify --input`) via [`integrations/llm-control-plane`](integrations/llm-control-plane/README.md) (`5/10` infra-only -> `10/10` combined across the 10-case eval suite, `6/6` tests passing).
Run: `python3 integrations/llm-control-plane/run_example.py --eval` (`pytest -v tests/test_llm_control_plane_integration.py`).

## Responsible AI & OpenTelemetry GenAI Tracing Preflight (`responsible_ai_tracing`)

`cloud_preflight.responsible_ai_tracing` (`audit_responsible_ai_tracing`, `extract_responsible_ai_spec`, `evaluate_responsible_ai_suite`, CLI `audit-responsible-ai`) validates OpenTelemetry GenAI span attribute coverage (`gen_ai.system`, `gen_ai.request.model`, `gen_ai.usage.input_tokens`, `gen_ai.usage.output_tokens`), pre-export PII redaction (`redactBeforeExport`, `blockedPatterns`, `rawPromptLogging: false`), toxicity/bias/human-approval thresholds, non-wildcard copilot tool allowlists, fixed-seed golden evaluation gates, and TLS collector endpoints against [packs/responsible_ai_tracing/rules.json](packs/responsible_ai_tracing/rules.json).

Measured with `python3 -m cloud_preflight.bench` and `pytest tests/test_responsible_ai_tracing.py -v`:
- Responsible-AI & tracing controls caught before -> after: `0 / 6` (`flawed_responsible_ai_score: 0`) -> `6 / 6` (`hardened_responsible_ai_score: 100`, `responsible_ai_p95_ms: 0.066`, `12 / 12` eval cases matched, `6 / 6` tests passing)

```bash
python3 -m cloud_preflight.cli audit-responsible-ai ./rai-bundle.json --ledger ./audit-ledger.jsonl
```

### Limits
- Validates normalized JSON tracing, safety, copilot, and eval manifests offline without exporting live OTLP spans or running live LLM judges.

## Combined Integration: `cloud-workspace-preflight` + `factory-monitor`

Together, `cloud-workspace-preflight` and `factory-monitor` gate Azure deployments on both ARM/Bicep security controls (`audit_azure_deployment`) and `factory-monitor`'s public HTTP endpoints (`/healthz`, `/readyz`, `/api/v1/lifecycle`, `/api/v1/ops/metrics`), exiting `0` only when infra and live outbox/reconciliation checks both pass.
Run: `python3 integrations/factory-monitor/run_example.py --measure-p95 20`
Measured on `integrations/factory-monitor/fixtures/deployment_cases.json`: `0 / 3 -> 3 / 3` combined deployment gates matched (`p95_ms: 1.07 ms`, `7 / 7` pytest integration tests passing).

## How it stays current

After this, platform engineers can detect upstream documentation drift across all 21 official URLs in `sources.lock.json` without editing rule packs automatically using `python3 scripts/watch.py`.

- **What is watched:** Every `source_url` listed in `sources.lock.json` (AWS, GCP, Azure, Kubernetes, Docker, OWASP, dbt, PyTorch, OpenTelemetry, DORA, and privacy sources).
- **When it runs:** Daily at `06:00 UTC` via `.github/workflows/watch.yml` (`on: schedule` + `workflow_dispatch`).
- **Human-in-the-loop:** When normalized text hashes change, `scripts/watch.py` writes `watch/<topic>/<YYYY-MM-DD>.json` and updates `watch/latest.json`; the workflow commits only `watch/` and opens a `Source changed: <topic>` issue. A human approves every rule-pack edit.
- **Fail-safe exits:** Transient timeouts or blocked pages are captured in `watch/latest.json` (`errors`) and summarized, while the script always exits `0` so scheduled CI never turns red.
- **Runtime freshness check:** `cloud_preflight/watch_freshness.py` reads `CLOUD_PREFLIGHT_COUNTRY` and `CLOUD_PREFLIGHT_TZ` (defaulting to the local system timezone) and attaches `freshness_warnings` in CLI output when `sources.lock.json` `verified_at` is older than a recorded upstream change.

Measured offline with `pytest tests/test_watch.py -v`: `0` automated drift checks before -> `1` command (`python3 scripts/watch.py`, `4 / 4` offline tests passing: unchanged fixture writes nothing, 1-line edit writes exactly 1 dated file, fetch failure exits `0`, runtime warning respects timezone).

### Limits
- Diffs normalized HTML text snapshots (capped at 4,000 chars per snapshot); does not render client-side JavaScript documentation portals or automatically update `packs/*/rules.json`.

## Native core (Go)

`go/evaluateobservability` is the Go version of `evaluate_observability` in `cloud_preflight/platform_observability.py`. It validates service observability manifests across required pillars, retention, alert thresholds, trace correlation, and AI agent auditing with sentinel errors and round-half-to-even scoring.

Why native: It runs with only the Go standard library without a Python runtime, rejects missing required fields and non-finite numbers explicitly, and shares parity fixtures with the Python validator.

Run its tests: `cd go && go test -race ./...`

Parity: the Go code and the original give the same answer on all 12 cases of `fixtures/evaluateobservability.json`, which `scripts/native_fixtures.py` writes by running the original.

## Risk-Based Test Planner & Coverage-Gap Detector

`cloud_preflight.risk_test_planner` (`plan_risk_tests`, `plan_risk_tests_file`, `run_risk_plan_eval_suite`) computes integer risk scores (`impact * likelihood`, `1..25`), assigns tiers (`low`/`medium`/`high`/`critical`), selects required testing methods per tier and phase (`unit`, `integration`, `scenario`, `exploratory`, `automated`, `regression`), lists coverage gaps, and flags repeated manual checks (`manual_repeats >= 3`) as automation candidates with typed `RiskTestPlanError` handling.

```bash
python3 -m cloud_preflight.risk_test_planner && python3 -m pytest tests/test_risk_test_planner.py -v
```

Measured on the fixed 12-case eval suite: unit-only baseline **`3 / 12`** -> `plan_risk_tests` **`12 / 12`** (`8 / 8` pytest tests passing). Limits: analyzes declarative feature JSON manifests offline without parsing AST coverage XML or invoking external test runners.

## Analytics Model Lineage & Row-Conservation Gate (`analytics_model_lineage`)

`cloud_preflight.analytics_model_lineage` (`validate_model_dag`, `validate_model_dag_file`, `run_lineage_benchmark`) topologically validates analytics model DAGs for duplicate names, missing upstream dependencies, and cycles; enforces downstream `required_columns` against upstream `output_columns`; checks hop-by-hop row conservation (`rows_in == rows_out + rows_rejected`); and emits a deterministic SHA-256 manifest digest.

```bash
python3 -m cloud_preflight.analytics_model_lineage && pytest -v tests/test_analytics_model_lineage.py
```

Measured on the built-in 3-hop 10,000-row DAG: `rows_in = 29,820` (`rows_out = 29,720`, `rows_rejected = 100`) in `0.129 ms`, `7 / 7` tests passing (`0.06 s`), deterministic SHA-256 across repeated runs. Limits: validates declarative JSON DAG manifests offline without connecting to Snowflake, dbt Cloud, or live warehouses.

## Agentic Pod Workflow & Parallel Verification Gate (`agentic_pod_gate`)

`cloud_preflight.agentic_pod_gate` (`validate_pod_workflow`, `validate_pod_workflow_file`, `run_pod_eval_suite`) gates parallel coding-agent runs across pods of `3–5` engineers by enforcing spec contracts (`spec_id` + `acceptance_criteria`), disjoint `write_paths` within each `parallel_group`, per-task `max_context_tokens`, non-empty `verification_checks` with `exit_code == 0`, exact batch conservation (`total == approved + blocked`), and a deterministic SHA-256 manifest digest.

```bash
python3 -m cloud_preflight.agentic_pod_gate && pytest -v tests/test_agentic_pod_gate.py
```

Measured on the fixed 12-case eval suite: allow-all baseline **`5 / 12`** (`0.4167`) -> `validate_pod_workflow` **`12 / 12`** (`1.0000`, `7 / 7` pytest tests passing, zero external dependencies). Limits: validates declarative JSON manifests offline without spawning live coding agents or parsing git diff globs.

## ML Pipeline Identity & Workspace Preflight Bridge (`gcp-workspace-identity-governor`)
Together, `cloud-workspace-preflight` and `gcp-workspace-identity-governor` gate ML rollouts on both workspace security (`audit_workspace`) and `governor.ml_cicd_gate` (IAM, `@sha256` digests, secret refs, eval score, GPU budget, rollback) via [`integrations/gcp-workspace-identity-governor/`](integrations/gcp-workspace-identity-governor/README.md).
Run: `python3 integrations/gcp-workspace-identity-governor/run_example.py --governor-dir ../gcp-workspace-identity-governor` (or `--use-fixture-runner` offline).
Measured before -> after on `rollout_cases.json`: workspace-only **`3 / 6`** -> combined **`6 / 6` matched** (`6 / 6` integration tests passing).

## Document Approval & Conversational-AI Release Gate (`document-control-api`)
Together, `cloud-workspace-preflight` and `document-control-api` gate conversational-AI releases on both workspace security (`audit_workspace`, `conversational_ai` pack) and approved grounding document versions (`GET /documents/:id/approval`) via [`integrations/document-control-api/`](integrations/document-control-api/README.md).
Run: `python3 integrations/document-control-api/run_example.py --use-fixture-runner && pytest -v tests/test_document_control_api_integration.py`
Measured before -> after on `approval_cases.json`: workspace-only **`3 / 6`** -> combined **`6 / 6` matched** (`7 / 7` integration tests passing).

## Hybrid & On-Premises Infrastructure Preflight (`hybrid_infra_preflight`)

After this, infrastructure engineers can validate on-premises and multi-cloud architecture manifests covering `OpenStack`, `Kubernetes`, `Ceph`, `Hadoop`, and `Spark` (across `on_prem`, `aws`, `azure`, and `gcp`) against 9 operational controls — odd HA control-plane quorum (`>= 3`), Ceph replication and failure domains (`>= 3`), Hadoop/Spark data-node capacity (`>= 2`), encryption at rest, TLS in transit, network isolation, tested backups, HTTPS handover runbooks, and Python automation — with a deterministic SHA-256 digest using `python3 -m cloud_preflight.hybrid_infra_preflight --eval`.

```bash
python3 -m cloud_preflight.hybrid_infra_preflight --eval && pytest -v tests/test_hybrid_infra_preflight.py
```

Measured on the fixed 12-case suite (`4` valid, `8` unsafe): node-count baseline (`control_plane_nodes >= 1`) classifies **`4 / 12`** cases correctly -> `validate_hybrid_architecture` classifies **`12 / 12`** (`7 / 7` tests passing, zero new dependencies, exit `0` approved / `2` blocked). Limits: validates declarative JSON architecture manifests offline without probing live OpenStack, Ceph, or Kubernetes clusters.

## Multi-Currency Payment Flows Preflight (`money_flows`)

After this, platform and payments engineers can validate multi-currency accounts, incoming fund collections, and cross-border outgoing payment manifests with `python3 -B -m pytest tests/test_money_flows.py -v` (or `audit_money_flows(bundle)`).

Covers 5 declarative controls in [packs/money_flows/rules.json](packs/money_flows/rules.json): ISO 4217 currency codes with integer minor-unit zero-sum ledger (`debits == credits`), idempotent/signed incoming collections with suspense queue handling, bounded outgoing settlement rails (`fps`, `chaps`, `sepa`, `swift`, `ach`, `bacs`) with dual approval and UTC cutoffs, locked FX quotes (`<= 300s`) with explicit rounding/fee attribution, and multi-region failover with zero-drift alerting and TLS `1.2`/`1.3`.

Measured on the 12-case eval suite (`evaluate_money_flows_suite`): `0 / 12` before (`ImportError`) -> **`12 / 12` matched** (`hardened_score: 100`, `flawed_score: 0`, `max_degraded_score: 80`, `6 / 6` tests passing, zero new dependencies). Limits: validates declarative JSON manifests offline without calling bank rails, FX quote APIs, or live ledger databases.
