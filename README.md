# cloud-workspace-preflight

**Single-command preflight validator for multi-cloud developer workspaces and AI coding-agent sandboxes across AWS, GCP, Azure, and Kubernetes.**

## Who It Is For & The Problem
Platform engineering and solutions teams onboarding enterprise customers across AWS, Google Cloud, Azure, and Kubernetes waste days manually checking workspace manifests for wildcard IAM actions, unencrypted disks, open `0.0.0.0/0` ingress, missing container CPU bounds, privileged containers, and unauthenticated LLM proxy routes. Because policies are usually buried in wiki docs, misconfigurations reach live pilots and delay rollout.

## Capability & Measured Impact
One core engine (`cloud_preflight/`) evaluates workspace manifests against declarative JSON rule packs (`packs/<provider>/rules.json`, each rule pinned to an official vendor doc URL in `sources.lock.json`) and exits non-zero (`2`) on critical failures. Adding another cloud provider or compliance baseline only adds a new `rules.json` file under `packs/`.

Measured on this repository with `python3 -m cloud_preflight.bench`:
- **Commands from clean clone to audit result:** `1` (`python3 -m cloud_preflight.cli audit examples/flawed-pilot.json --pack aws --pack k8s`)
- **Misconfigurations caught before preflight:** `0 / 10` (`flawed_score: 0`)
- **Misconfigurations caught after preflight:** `10 / 10` (`compliant_score: 100`, `elapsed_ms: 1.028 ms`, `7/7` pytest tests passing)

## Provider Coverage Table

| Pack | Rules File | Rules Count | Official Source Reference |
|---|---|---|---|
| `aws` | [packs/aws/rules.json](packs/aws/rules.json) | 3 | [AWS IAM Best Practices](https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html) |
| `gcp` | [packs/gcp/rules.json](packs/gcp/rules.json) | 2 | [GKE Security Overview](https://cloud.google.com/kubernetes-engine/docs/concepts/security-overview) |
| `azure` | [packs/azure/rules.json](packs/azure/rules.json) | 2 | [AKS Cluster Security Best Practices](https://learn.microsoft.com/en-us/azure/aks/operator-best-practices-cluster-security) |
| `k8s` | [packs/k8s/rules.json](packs/k8s/rules.json) | 3 | [Kubernetes Resource Management](https://kubernetes.io/docs/concepts/configuration/manage-resources-containers/) |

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
- Raw `.tf` HCL / multi-document YAML AST parsing and live cluster `kubectl` inspection are not covered in this initial release.
