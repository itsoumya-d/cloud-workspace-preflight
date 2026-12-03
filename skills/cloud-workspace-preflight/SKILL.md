---
name: cloud-workspace-preflight
description: Audit multi-cloud developer workspace and coding-agent sandbox manifests against pinned AWS, GCP, Azure, and Kubernetes security rule packs.
---

# Cloud Workspace Preflight Skill

1. Run a non-destructive preflight audit against target packs:
   ```bash
   python -m cloud_preflight.cli audit path/to/workspace.json --pack aws --pack gcp --pack azure --pack k8s --ledger logs/preflight.jsonl
   ```
2. Inspect failing `findings` and `remediation` guidance alongside `source_url`.
3. Present proposed manifest fixes to a human reviewer before modifying Terraform or Kubernetes files. Never bypass critical IAM, ingress, or model-proxy failures.
