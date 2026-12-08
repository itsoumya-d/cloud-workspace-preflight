"""End-to-end tests executing the documented cloud-workspace-preflight agent skill workflow."""

from __future__ import annotations

import json
import re
import time
from pathlib import Path

from cloud_preflight.bench import (
    BROKEN_MECHANICAL_REPORT,
    HARDENED_AI_PLATFORM_BUNDLE,
    HARDENED_MEDIA_INFERENCE_BUNDLE,
)
from cloud_preflight.cli import main

REPO_ROOT = Path(__file__).resolve().parent.parent
SKILL_MD = REPO_ROOT / "skills" / "cloud-workspace-preflight" / "SKILL.md"
README_MD = REPO_ROOT / "README.md"
FLAWED_PILOT = REPO_ROOT / "examples" / "flawed-pilot.json"


def _write_json(path: Path, payload: object) -> Path:
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


def test_skill_doc_has_when_paragraph_numbered_steps_and_human_gate() -> None:
    text = SKILL_MD.read_text(encoding="utf-8")
    assert "## When to Use" in text
    steps = re.findall(r"^\d+\.\s+.+", text, flags=re.MULTILINE)
    assert len(steps) >= 5
    for cmd in ("list-packs", "audit", "audit-ai-platform", "audit-media-inference", "verify-repair"):
        assert f"cloud_preflight.cli {cmd}" in text
    assert "human approval" in text.lower()
    readme_text = README_MD.read_text(encoding="utf-8")
    assert "## Use it from an agent" in readme_text


def test_skill_workflow_normal_end_to_end_on_fixtures(tmp_path: Path, capsys) -> None:
    # Step 1: discover packs without reading README
    assert main(["list-packs"]) == 0
    packs_payload = json.loads(capsys.readouterr().out)
    pack_names = {entry["pack"] for entry in packs_payload["packs"]}
    assert {"aws", "gcp", "azure", "k8s", "ai_platform", "media_inference"} <= pack_names

    # Step 2: audit flawed baseline fixture
    ledger = tmp_path / "preflight.jsonl"
    assert main(["audit", str(FLAWED_PILOT), "--pack", "aws", "--pack", "gcp", "--pack", "azure", "--pack", "k8s", "--ledger", str(ledger)]) == 2
    audit_report = json.loads(capsys.readouterr().out)
    assert audit_report["score"] == 0
    assert audit_report["critical_failures"] >= 1
    assert len(ledger.read_text(encoding="utf-8").splitlines()) == 1

    # Step 3 & 4: AI platform + media inference audits on hardened bundles
    ai_file = _write_json(tmp_path / "ai.json", HARDENED_AI_PLATFORM_BUNDLE)
    assert main(["audit-ai-platform", str(ai_file), "--ledger", str(ledger)]) == 0
    assert json.loads(capsys.readouterr().out)["score"] == 100

    media_file = _write_json(tmp_path / "media.json", HARDENED_MEDIA_INFERENCE_BUNDLE)
    assert main(["audit-media-inference", str(media_file), "--ledger", str(ledger)]) == 0
    assert json.loads(capsys.readouterr().out)["score"] == 100

    # Step 5: verify-repair on broken mechanical report
    broken_file = _write_json(tmp_path / "broken-report.json", BROKEN_MECHANICAL_REPORT)
    repair_ledger = tmp_path / "repair-ledger.jsonl"
    assert main(["verify-repair", str(broken_file), "--ledger", str(repair_ledger)]) == 0
    repaired = json.loads(capsys.readouterr().out)
    assert repaired["before_score"] == 20
    assert repaired["after_score"] == 100
    assert repaired["passed"] is True
    assert len(repair_ledger.read_text(encoding="utf-8").splitlines()) >= 1


def test_skill_empty_input_rejected_cleanly(tmp_path: Path, capsys) -> None:
    empty_file = _write_json(tmp_path / "empty.json", {})
    code = main(["audit-media-inference", str(empty_file)])
    err = json.loads(capsys.readouterr().err)
    assert code == 1
    assert err["error"] == "EMPTY_SPEC"


def test_skill_malformed_json_input_rejected_cleanly(tmp_path: Path, capsys) -> None:
    bad_file = tmp_path / "bad.json"
    bad_file.write_text("{invalid json", encoding="utf-8")
    code = main(["audit", str(bad_file), "--pack", "aws"])
    err = json.loads(capsys.readouterr().err)
    assert code == 1
    assert err["error"] == "MALFORMED_SPEC"


def test_skill_boundary_and_human_review_escalation_untouched(tmp_path: Path, capsys) -> None:
    policy_fail = dict(BROKEN_MECHANICAL_REPORT)
    policy_fail["findings"] = [
        {
            "rule_id": "AWS-IAM-001",
            "pack": "aws",
            "severity": "critical",
            "passed": False,
            "field": "iam_actions",
            "message": "Wildcard IAM actions must not be used.",
            "remediation": "Replace wildcard actions with least-privilege actions.",
            "source_url": "https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html",
        }
    ]
    policy_fail["critical_failures"] = 1
    report_file = _write_json(tmp_path / "policy-fail.json", policy_fail)
    original_text = report_file.read_text(encoding="utf-8")
    assert main(["verify-repair", str(report_file)]) == 2
    outcome = json.loads(capsys.readouterr().out)
    assert outcome["passed"] is False
    assert "AWS-IAM-001" in str(outcome["human_review_required"])
    assert report_file.read_text(encoding="utf-8") == original_text


def test_skill_dependency_missing_file_and_p95_load_invariant(tmp_path: Path, capsys) -> None:
    missing = tmp_path / "does-not-exist.json"
    assert main(["audit", str(missing), "--pack", "aws"]) == 1
    err = json.loads(capsys.readouterr().err)
    assert err["error"] == "SPEC_NOT_FOUND"
    assert main(["list-packs", "--packs-dir", str(tmp_path / "missing-packs")]) == 1
    packs_err = json.loads(capsys.readouterr().err)
    assert packs_err["error"] == "PACKS_DIR_NOT_FOUND"

    media_file = _write_json(tmp_path / "media.json", HARDENED_MEDIA_INFERENCE_BUNDLE)
    latencies_ms: list[float] = []
    scores: set[int] = set()
    for _ in range(100):
        t0 = time.perf_counter()
        rc = main(["audit-media-inference", str(media_file)])
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)
        assert rc == 0
        scores.add(json.loads(capsys.readouterr().out)["score"])
    latencies_ms.sort()
    p95_ms = latencies_ms[94]
    assert scores == {100}
    assert p95_ms < 25.0
