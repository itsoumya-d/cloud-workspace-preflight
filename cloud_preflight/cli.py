"""CLI entrypoint for single-command cloud workspace preflight checks."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .agent_instructions import audit_agent_instruction_file, audit_agent_instructions
from .agentic_coworker import audit_agentic_coworker
from .ai_platform import audit_ai_platform
from .aks_workloads import audit_aks_workloads
from .application_framework import audit_application_framework
from .api_gateway_qa import audit_api_gateway_qa
from .aws_landing_zone import audit_aws_landing_zone
from .azure_deploy import audit_azure_deployment
from .capacity_preflight import audit_capacity
from .cloud_governance import audit_cloud_governance
from .conversational_ai import audit_conversational_ai
from .customer_identity_mesh import audit_identity_mesh
from .dataform_warehouse import audit_warehouse_transform
from .gitops_k8s import audit_gitops_infra
from .media_inference import audit_media_inference
from .mobile_release import audit_mobile_release
from .platform_pipeline import audit_platform_pipeline
from .preflight import DEFAULT_PACKS_DIR, PreflightConfigError, audit_workspace, load_rule_pack, load_workspace_spec
from .production_readiness import audit_production_readiness
from .rag_llm_ops import audit_rag_llm_ops
from .responsible_ai_tracing import audit_responsible_ai_tracing
from .service_preflight import audit_dockerfile_service
from .service_standards import audit_service_standards
from .snowflake_dbt import audit_snowflake_dbt
from .verify_repair import repair_and_verify
from .watch_freshness import check_watch_freshness


def _list_rule_packs(packs_dir: Path) -> dict[str, object]:
    """Return sorted pack metadata from packs_dir without mutating state."""
    if not packs_dir.is_dir():
        raise PreflightConfigError("PACKS_DIR_NOT_FOUND", f"Packs directory not found: {packs_dir}")
    entries: list[dict[str, object]] = []
    for pack_dir in sorted(p for p in packs_dir.iterdir() if p.is_dir()):
        loaded = load_rule_pack(pack_dir.name, packs_dir=packs_dir)
        entries.append({
            "pack": loaded.pack,
            "version": loaded.version,
            "rules_count": len(loaded.rules),
            "source_urls": sorted({r.source_url for r in loaded.rules}),
        })
    return {"packs_count": len(entries), "packs": entries}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cloud-workspace-preflight")
    sub = parser.add_subparsers(dest="command", required=True)
    lp_cmd = sub.add_parser("list-packs", help="List available rule packs and official source pins")
    lp_cmd.add_argument("--packs-dir", type=Path, default=DEFAULT_PACKS_DIR, help="Directory containing pack subdirectories")
    audit_cmd = sub.add_parser("audit", help="Audit a workspace JSON manifest against rule packs")
    audit_cmd.add_argument("manifest", type=Path, help="Path to workspace manifest JSON")
    audit_cmd.add_argument("--pack", action="append", dest="packs", required=True, help="Rule pack name (aws, gcp, azure, k8s, docker, privacy, azure_deploy)")
    audit_cmd.add_argument("--min-score", type=int, default=80, help="Minimum passing compliance score (0-100)")
    audit_cmd.add_argument("--ledger", type=Path, default=None, help="Optional JSONL audit ledger path")

    svc_cmd = sub.add_parser("audit-service", help="Audit a Dockerfile + runtime config JSON against docker and privacy packs")
    svc_cmd.add_argument("dockerfile", type=Path, help="Path to Dockerfile")
    svc_cmd.add_argument("--runtime", type=Path, required=True, help="Path to web service runtime JSON config")
    svc_cmd.add_argument("--pack", action="append", dest="packs", default=None, help="Optional pack list (defaults to docker + privacy)")
    svc_cmd.add_argument("--min-score", type=int, default=80, help="Minimum passing compliance score (0-100)")
    svc_cmd.add_argument("--ledger", type=Path, default=None, help="Optional JSONL audit ledger path")

    az_cmd = sub.add_parser("audit-azure", help="Audit an Azure ARM/Bicep JSON deployment template against azure_deploy")
    az_cmd.add_argument("template", type=Path, help="Path to Azure ARM/Bicep JSON deployment template")
    az_cmd.add_argument("--pack", action="append", dest="packs", default=None, help="Optional pack list (defaults to azure_deploy)")
    az_cmd.add_argument("--min-score", type=int, default=80, help="Minimum passing compliance score (0-100)")
    az_cmd.add_argument("--ledger", type=Path, default=None, help="Optional JSONL audit ledger path")

    vr_cmd = sub.add_parser("verify-repair", help="Score a preflight report against rubric.json and run bounded mechanical repair")
    vr_cmd.add_argument("report", type=Path, help="Path to preflight report JSON")
    vr_cmd.add_argument("--rubric", type=Path, default=None, help="Optional rubric.json path")
    vr_cmd.add_argument("--ledger", type=Path, default=None, help="Optional JSONL verify-repair ledger path")

    cap_cmd = sub.add_parser("audit-capacity", help="Audit a capacity/autoscaling JSON spec against capacity pack")
    cap_cmd.add_argument("spec", type=Path, help="Path to capacity JSON spec")
    cap_cmd.add_argument("--pack", action="append", dest="packs", default=None, help="Optional pack list (defaults to capacity)")
    cap_cmd.add_argument("--min-score", type=int, default=80, help="Minimum passing compliance score (0-100)")
    cap_cmd.add_argument("--ledger", type=Path, default=None, help="Optional JSONL audit ledger path")

    gk_cmd = sub.add_parser("audit-gitops", help="Audit a Kubernetes/GitOps/Terraform/DB JSON bundle against gitops_k8s")
    gk_cmd.add_argument("bundle", type=Path, help="Path to infrastructure bundle JSON")
    gk_cmd.add_argument("--pack", action="append", dest="packs", default=None, help="Optional pack list (defaults to gitops_k8s)")
    gk_cmd.add_argument("--min-score", type=int, default=80, help="Minimum passing compliance score (0-100)")
    gk_cmd.add_argument("--ledger", type=Path, default=None, help="Optional JSONL audit ledger path")

    ai_cmd = sub.add_parser("audit-ai-platform", help="Audit an AI gateway, model routing, and MCP runtime bundle against ai_platform")
    ai_cmd.add_argument("bundle", type=Path, help="Path to AI platform bundle JSON")
    ai_cmd.add_argument("--pack", action="append", dest="packs", default=None, help="Optional pack list (defaults to ai_platform)")
    ai_cmd.add_argument("--min-score", type=int, default=80, help="Minimum passing compliance score (0-100)")
    ai_cmd.add_argument("--ledger", type=Path, default=None, help="Optional JSONL audit ledger path")

    dw_cmd = sub.add_parser("audit-warehouse", help="Audit a Dataform medallion warehouse bundle against dataform_warehouse")
    dw_cmd.add_argument("bundle", type=Path, help="Path to warehouse bundle JSON")
    dw_cmd.add_argument("--pack", action="append", dest="packs", default=None, help="Optional pack list (defaults to dataform_warehouse)")
    dw_cmd.add_argument("--min-score", type=int, default=80, help="Minimum passing compliance score (0-100)")
    dw_cmd.add_argument("--ledger", type=Path, default=None, help="Optional JSONL audit ledger path")

    mi_cmd = sub.add_parser("audit-media-inference", help="Audit a TTS/avatar ML serving bundle against media_inference")
    mi_cmd.add_argument("bundle", type=Path, help="Path to media inference bundle JSON")
    mi_cmd.add_argument("--pack", action="append", dest="packs", default=None, help="Optional pack list (defaults to media_inference)")
    mi_cmd.add_argument("--min-score", type=int, default=80, help="Minimum passing compliance score (0-100)")
    mi_cmd.add_argument("--ledger", type=Path, default=None, help="Optional JSONL audit ledger path")

    lz_cmd = sub.add_parser("audit-aws-landing-zone", help="Audit a multi-account AWS landing zone and SRE bundle against aws_landing_zone")
    lz_cmd.add_argument("bundle", type=Path, help="Path to AWS landing zone bundle JSON")
    lz_cmd.add_argument("--pack", action="append", dest="packs", default=None, help="Optional pack list (defaults to aws_landing_zone)")
    lz_cmd.add_argument("--min-score", type=int, default=80, help="Minimum passing compliance score (0-100)")
    lz_cmd.add_argument("--ledger", type=Path, default=None, help="Optional JSONL audit ledger path")

    aq_cmd = sub.add_parser("audit-api-qa", help="Audit an AWS API Gateway QA & X-Ray bundle against api_gateway_qa")
    aq_cmd.add_argument("bundle", type=Path, help="Path to API Gateway QA bundle JSON")
    aq_cmd.add_argument("--pack", action="append", dest="packs", default=None, help="Optional pack list (defaults to api_gateway_qa)")
    aq_cmd.add_argument("--min-score", type=int, default=80, help="Minimum passing compliance score (0-100)")
    aq_cmd.add_argument("--ledger", type=Path, default=None, help="Optional JSONL audit ledger path")

    cv_cmd = sub.add_parser("audit-conversational-ai", help="Audit a speech/text NLP chatbot bundle against conversational_ai")
    cv_cmd.add_argument("bundle", type=Path, help="Path to conversational AI bundle JSON")
    cv_cmd.add_argument("--pack", action="append", dest="packs", default=None, help="Optional pack list (defaults to conversational_ai)")
    cv_cmd.add_argument("--min-score", type=int, default=80, help="Minimum passing compliance score (0-100)")
    cv_cmd.add_argument("--ledger", type=Path, default=None, help="Optional JSONL audit ledger path")

    cg_cmd = sub.add_parser("audit-cloud-governance", help="Audit an enterprise cloud governance, FinOps, and migration bundle against cloud_governance")
    cg_cmd.add_argument("bundle", type=Path, help="Path to cloud governance bundle JSON")
    cg_cmd.add_argument("--pack", action="append", dest="packs", default=None, help="Optional pack list (defaults to cloud_governance)")
    cg_cmd.add_argument("--min-score", type=int, default=80, help="Minimum passing compliance score (0-100)")
    cg_cmd.add_argument("--ledger", type=Path, default=None, help="Optional JSONL audit ledger path")

    sb_cmd = sub.add_parser("audit-snowflake-dbt", help="Audit a Snowflake + dbt migration and CI/CD bundle against snowflake_dbt")
    sb_cmd.add_argument("bundle", type=Path, help="Path to Snowflake/dbt bundle JSON")
    sb_cmd.add_argument("--pack", action="append", dest="packs", default=None, help="Optional pack list (defaults to snowflake_dbt)")
    sb_cmd.add_argument("--min-score", type=int, default=80, help="Minimum passing compliance score (0-100)")
    sb_cmd.add_argument("--ledger", type=Path, default=None, help="Optional JSONL audit ledger path")

    es_cmd = sub.add_parser("audit-service-standards", help="Audit service engineering, DORA CI/CD, API/event contracts, and AI governance standards")
    es_cmd.add_argument("bundle", type=Path, help="Path to service engineering standards bundle JSON")
    es_cmd.add_argument("--pack", action="append", dest="packs", default=None, help="Optional pack list (defaults to service_standards)")
    es_cmd.add_argument("--min-score", type=int, default=80, help="Minimum passing compliance score (0-100)")
    es_cmd.add_argument("--ledger", type=Path, default=None, help="Optional JSONL audit ledger path")

    ai_doc_cmd = sub.add_parser("audit-agent-instructions", help="Audit repository agent instructions (AGENTS.md/CLAUDE.md/SKILL.md) or JSON spec against agent_instructions")
    ai_doc_cmd.add_argument("target", type=Path, help="Path to markdown instruction/skill file or JSON bundle")
    ai_doc_cmd.add_argument("--repo-root", type=Path, default=None, help="Repository root used to verify local path links in markdown")
    ai_doc_cmd.add_argument("--pack", action="append", dest="packs", default=None, help="Optional pack list (defaults to agent_instructions)")
    ai_doc_cmd.add_argument("--min-score", type=int, default=80, help="Minimum passing compliance score (0-100)")
    ai_doc_cmd.add_argument("--ledger", type=Path, default=None, help="Optional JSONL audit ledger path")

    rl_cmd = sub.add_parser("audit-rag-llm-ops", help="Audit a RAG, guardrail, and cost/latency routing bundle against rag_llm_ops")
    rl_cmd.add_argument("bundle", type=Path, help="Path to RAG/LLM-ops bundle JSON")
    rl_cmd.add_argument("--pack", action="append", dest="packs", default=None, help="Optional pack list (defaults to rag_llm_ops)")
    rl_cmd.add_argument("--min-score", type=int, default=80, help="Minimum passing compliance score (0-100)")
    rl_cmd.add_argument("--ledger", type=Path, default=None, help="Optional JSONL audit ledger path")

    idm_cmd = sub.add_parser("audit-identity-mesh", help="Audit cross-source customer identity unification and supplier data contracts against customer_identity_mesh")
    idm_cmd.add_argument("bundle", type=Path, help="Path to customer identity mesh bundle JSON")
    idm_cmd.add_argument("--pack", action="append", dest="packs", default=None, help="Optional pack list (defaults to customer_identity_mesh)")
    idm_cmd.add_argument("--min-score", type=int, default=80, help="Minimum passing compliance score (0-100)")
    idm_cmd.add_argument("--ledger", type=Path, default=None, help="Optional JSONL audit ledger path")

    pr_cmd = sub.add_parser("audit-production-readiness", help="Audit API boundaries, queue DLQs, auto-rollback rollouts, tracing, and backup recovery against production_readiness")
    pr_cmd.add_argument("bundle", type=Path, help="Path to production readiness bundle JSON")
    pr_cmd.add_argument("--pack", action="append", dest="packs", default=None, help="Optional pack list (defaults to production_readiness)")
    pr_cmd.add_argument("--min-score", type=int, default=80, help="Minimum passing compliance score (0-100)")
    pr_cmd.add_argument("--ledger", type=Path, default=None, help="Optional JSONL audit ledger path")

    pp_cmd = sub.add_parser("audit-platform-pipeline", help="Audit container runtime, GitHub Actions, Kubernetes/Helm, and IaC bundles against platform_pipeline")
    pp_cmd.add_argument("bundle", type=Path, help="Path to platform pipeline bundle JSON")
    pp_cmd.add_argument("--pack", action="append", dest="packs", default=None, help="Optional pack list (defaults to platform_pipeline)")
    pp_cmd.add_argument("--min-score", type=int, default=80, help="Minimum passing compliance score (0-100)")
    pp_cmd.add_argument("--ledger", type=Path, default=None, help="Optional JSONL audit ledger path")

    af_cmd = sub.add_parser("audit-app-framework", help="Audit a polyglot application framework & cloud-agent workflow JSON bundle")
    af_cmd.add_argument("bundle", type=Path, help="Path to application framework JSON bundle")
    af_cmd.add_argument("--pack", action="append", dest="packs", default=None, help="Optional pack list (defaults to application_framework)")
    af_cmd.add_argument("--min-score", type=int, default=85, help="Minimum passing compliance score (0-100)")
    af_cmd.add_argument("--ledger", type=Path, default=None, help="Optional JSONL audit ledger path")

    mob_cmd = sub.add_parser("audit-mobile-release", help="Audit mobile app performance, OWASP MASVS security, accessibility, offline, and CI release bundles")
    mob_cmd.add_argument("bundle", type=Path, help="Path to mobile release JSON bundle")
    mob_cmd.add_argument("--pack", action="append", dest="packs", default=None, help="Optional pack list (defaults to mobile_release)")
    mob_cmd.add_argument("--min-score", type=int, default=80, help="Minimum passing compliance score (0-100)")
    mob_cmd.add_argument("--ledger", type=Path, default=None, help="Optional JSONL audit ledger path")

    acw_cmd = sub.add_parser("audit-agentic-coworker", help="Audit multi-agent coworker orchestration (LangGraph/MCP/A2A), FastAPI/React, and Kubernetes readiness")
    acw_cmd.add_argument("bundle", type=Path, help="Path to agentic coworker JSON bundle")
    acw_cmd.add_argument("--pack", action="append", dest="packs", default=None, help="Optional pack list (defaults to agentic_coworker)")
    acw_cmd.add_argument("--min-score", type=int, default=100, help="Minimum passing compliance score (0-100)")
    acw_cmd.add_argument("--ledger", type=Path, default=None, help="Optional JSONL audit ledger path")

    aks_cmd = sub.add_parser("audit-aks-workloads", help="Audit Azure ACR, AKS Kubernetes container workloads, and async workers against aks_workloads")
    aks_cmd.add_argument("bundle", type=Path, help="Path to AKS workload release bundle JSON")
    aks_cmd.add_argument("--pack", action="append", dest="packs", default=None, help="Optional pack list (defaults to aks_workloads)")
    aks_cmd.add_argument("--min-score", type=int, default=80, help="Minimum passing compliance score (0-100)")
    aks_cmd.add_argument("--ledger", type=Path, default=None, help="Optional JSONL audit ledger path")

    rai_cmd = sub.add_parser("audit-responsible-ai", help="Audit OpenTelemetry GenAI tracing, responsible-AI guardrails, and copilot scope")
    rai_cmd.add_argument("bundle", type=Path, help="Path to responsible-AI tracing JSON bundle")
    rai_cmd.add_argument("--pack", action="append", dest="packs", default=None, help="Optional pack list (defaults to responsible_ai_tracing)")
    rai_cmd.add_argument("--min-score", type=int, default=80, help="Minimum passing compliance score (0-100)")
    rai_cmd.add_argument("--ledger", type=Path, default=None, help="Optional JSONL audit ledger path")

    args = parser.parse_args(argv)
    try:
        if args.command == "list-packs":
            print(json.dumps(_list_rule_packs(args.packs_dir), indent=2))
            return 0
        if args.command == "verify-repair":
            raw_report = load_workspace_spec(args.report)
            outcome = repair_and_verify(raw_report, rubric_path=args.rubric, ledger_path=args.ledger)
            print(json.dumps(outcome, indent=2))
            return 0 if outcome["passed"] else 2
        if args.command == "audit-service":
            if not args.dockerfile.is_file():
                raise PreflightConfigError("DOCKERFILE_NOT_FOUND", f"Dockerfile not found: {args.dockerfile}")
            df_text = args.dockerfile.read_text(encoding="utf-8")
            rt = load_workspace_spec(args.runtime)
            report = audit_dockerfile_service(df_text, rt, target_name=args.dockerfile.name, packs=args.packs, min_score=args.min_score)
        elif args.command == "audit-azure":
            tpl = load_workspace_spec(args.template)
            report = audit_azure_deployment(tpl, target_name=args.template.name, packs=args.packs, min_score=args.min_score)
        elif args.command == "audit-capacity":
            capacity_spec = load_workspace_spec(args.spec)
            report = audit_capacity(capacity_spec, target_name=args.spec.name, packs=args.packs, min_score=args.min_score)
        elif args.command == "audit-gitops":
            bundle = load_workspace_spec(args.bundle)
            report = audit_gitops_infra(bundle, target_name=args.bundle.name, packs=args.packs, min_score=args.min_score)
        elif args.command == "audit-ai-platform":
            bundle = load_workspace_spec(args.bundle)
            report = audit_ai_platform(bundle, target_name=args.bundle.name, packs=args.packs, min_score=args.min_score)
        elif args.command == "audit-warehouse":
            bundle = load_workspace_spec(args.bundle)
            report = audit_warehouse_transform(bundle, target_name=args.bundle.name, packs=args.packs, min_score=args.min_score)
        elif args.command == "audit-media-inference":
            bundle = load_workspace_spec(args.bundle)
            report = audit_media_inference(bundle, target_name=args.bundle.name, packs=args.packs, min_score=args.min_score)
        elif args.command == "audit-aws-landing-zone":
            bundle = load_workspace_spec(args.bundle)
            report = audit_aws_landing_zone(bundle, target_name=args.bundle.name, packs=args.packs, min_score=args.min_score)
        elif args.command == "audit-api-qa":
            bundle = load_workspace_spec(args.bundle)
            report = audit_api_gateway_qa(bundle, target_name=args.bundle.name, packs=args.packs, min_score=args.min_score)
        elif args.command == "audit-conversational-ai":
            bundle = load_workspace_spec(args.bundle)
            report = audit_conversational_ai(bundle, target_name=args.bundle.name, packs=args.packs, min_score=args.min_score)
        elif args.command == "audit-cloud-governance":
            bundle = load_workspace_spec(args.bundle)
            report = audit_cloud_governance(bundle, target_name=args.bundle.name, packs=args.packs, min_score=args.min_score)
        elif args.command == "audit-snowflake-dbt":
            bundle = load_workspace_spec(args.bundle)
            report = audit_snowflake_dbt(bundle, target_name=args.bundle.name, packs=args.packs, min_score=args.min_score)
        elif args.command == "audit-service-standards":
            bundle = load_workspace_spec(args.bundle)
            report = audit_service_standards(bundle, target_name=args.bundle.name, packs=args.packs, min_score=args.min_score)
        elif args.command == "audit-agent-instructions":
            if args.target.suffix.lower() == ".json":
                bundle = load_workspace_spec(args.target)
                report = audit_agent_instructions(bundle, target_name=args.target.name, packs=args.packs, min_score=args.min_score)
            else:
                report = audit_agent_instruction_file(args.target, repo_root=args.repo_root, min_score=args.min_score)
        elif args.command == "audit-rag-llm-ops":
            bundle = load_workspace_spec(args.bundle)
            report = audit_rag_llm_ops(bundle, target_name=args.bundle.name, packs=args.packs, min_score=args.min_score)
        elif args.command == "audit-identity-mesh":
            bundle = load_workspace_spec(args.bundle)
            report = audit_identity_mesh(bundle, target_name=args.bundle.name, packs=args.packs, min_score=args.min_score)
        elif args.command == "audit-production-readiness":
            bundle = load_workspace_spec(args.bundle)
            report = audit_production_readiness(bundle, target_name=args.bundle.name, packs=args.packs, min_score=args.min_score)
        elif args.command == "audit-platform-pipeline":
            bundle = load_workspace_spec(args.bundle)
            report = audit_platform_pipeline(bundle, target_name=args.bundle.name, packs=args.packs, min_score=args.min_score)
        elif args.command == "audit-mobile-release":
            bundle = load_workspace_spec(args.bundle)
            report = audit_mobile_release(bundle, target_name=args.bundle.name, packs=args.packs, min_score=args.min_score)
        elif args.command == "audit-app-framework":
            bundle = load_workspace_spec(args.bundle)
            report = audit_application_framework(bundle, target_name=args.bundle.name, packs=args.packs, min_score=args.min_score)
        elif args.command == "audit-agentic-coworker":
            bundle = load_workspace_spec(args.bundle)
            report = audit_agentic_coworker(bundle, target_name=args.bundle.name, packs=args.packs, min_score=args.min_score)
        elif args.command == "audit-aks-workloads":
            bundle = load_workspace_spec(args.bundle)
            report = audit_aks_workloads(bundle, target_name=args.bundle.name, packs=args.packs, min_score=args.min_score)
        elif args.command == "audit-responsible-ai":
            bundle = load_workspace_spec(args.bundle)
            report = audit_responsible_ai_tracing(bundle, target_name=args.bundle.name, packs=args.packs, min_score=args.min_score)
        else:
            spec = load_workspace_spec(args.manifest)
            report = audit_workspace(
                spec,
                args.packs,
                target_name=args.manifest.name,
                min_score=args.min_score,
            )
    except PreflightConfigError as exc:
        print(json.dumps({"error": exc.code, "message": str(exc)}), file=sys.stderr)
        return 1

    payload = report.to_dict()
    freshness_warnings = check_watch_freshness()
    if freshness_warnings:
        payload["freshness_warnings"] = freshness_warnings
    print(json.dumps(payload, indent=2))
    if args.ledger is not None:
        args.ledger.parent.mkdir(parents=True, exist_ok=True)
        with args.ledger.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(payload) + "\n")
    return 0 if report.passed else 2


if __name__ == "__main__":
    raise SystemExit(main())
