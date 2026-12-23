"""Offline fixture tests for daily upstream source watching and freshness warnings."""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import date
from pathlib import Path

from cloud_preflight.watch_freshness import check_watch_freshness
from scripts.watch import hash_text, run_watch, strip_markup


def _seed_repo(tmp_path: Path, verified_at: str = "2026-12-01") -> Path:
    lock = {
        "schema_version": "1.0.0",
        "verified_at": verified_at,
        "packs": {
            "gcp": {
                "file": "packs/gcp/rules.json",
                "source_url": "https://example.invalid/gcp-security",
            }
        },
    }
    (tmp_path / "sources.lock.json").write_text(json.dumps(lock), encoding="utf-8")
    return tmp_path


def test_watch_unchanged_fixture_writes_nothing(tmp_path: Path) -> None:
    repo = _seed_repo(tmp_path)
    page_v1 = "<html><body><h1>GKE Security</h1><p>Use workload identity.</p></body></html>"
    digest = hash_text(strip_markup(page_v1))
    watch_dir = repo / "watch"
    watch_dir.mkdir()
    (watch_dir / "latest.json").write_text(
        json.dumps(
            {
                "updated_at": "2026-12-20",
                "sources": {
                    "gcp": {
                        "url": "https://example.invalid/gcp-security",
                        "hash": digest,
                        "last_changed_at": "2026-12-01",
                        "last_change_file": None,
                    }
                },
                "errors": [],
            }
        ),
        encoding="utf-8",
    )

    result = run_watch(repo, fetcher=lambda _url: page_v1, today=date(2026, 12, 23))

    assert result["exit_code"] == 0
    assert result["changed"] == []
    assert not list((repo / "watch" / "gcp").glob("*.json"))


def test_watch_single_line_change_writes_one_dated_file(tmp_path: Path) -> None:
    repo = _seed_repo(tmp_path)
    page_v1 = "<html><body><h1>GKE Security</h1><p>Use workload identity.</p></body></html>"
    page_v2 = "<html><body><h1>GKE Security</h1><p>Use workload identity v2.</p></body></html>"
    old_hash = hash_text(strip_markup(page_v1))
    watch_dir = repo / "watch"
    watch_dir.mkdir()
    (watch_dir / "latest.json").write_text(
        json.dumps(
            {
                "updated_at": "2026-12-20",
                "sources": {
                    "gcp": {
                        "url": "https://example.invalid/gcp-security",
                        "hash": old_hash,
                        "last_changed_at": "2026-12-01",
                        "last_change_file": None,
                        "text_snapshot": strip_markup(page_v1),
                    }
                },
                "errors": [],
            }
        ),
        encoding="utf-8",
    )

    result = run_watch(repo, fetcher=lambda _url: page_v2, today=date(2026, 12, 23))
    dated = list((repo / "watch" / "gcp").glob("*.json"))

    assert result["exit_code"] == 0
    assert result["changed"] == ["gcp"]
    assert len(dated) == 1
    assert dated[0].name == "2026-12-23.json"
    record = json.loads(dated[0].read_text(encoding="utf-8"))
    assert record["old_hash"] == old_hash
    assert record["new_hash"] == hash_text(strip_markup(page_v2))
    assert any("workload identity v2" in line for line in record["changed_lines"])
    latest = json.loads((repo / "watch" / "latest.json").read_text(encoding="utf-8"))
    assert latest["sources"]["gcp"]["last_changed_at"] == "2026-12-23"


def test_watch_network_failure_exits_zero_and_records_error(tmp_path: Path) -> None:
    repo = _seed_repo(tmp_path)

    def failing_fetch(_url: str) -> str:
        raise TimeoutError("upstream timed out")

    result = run_watch(repo, fetcher=failing_fetch, today=date(2026, 12, 23))
    assert result["exit_code"] == 0
    assert len(result["errors"]) == 1
    assert "upstream timed out" in result["errors"][0]["error"]

    script = Path(__file__).resolve().parents[1] / "scripts" / "watch.py"
    proc = subprocess.run(
        [sys.executable, str(script), "--repo-root", str(repo), "--offline-fail-test"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0


def test_runtime_freshness_warning_with_timezone(tmp_path: Path, monkeypatch) -> None:
    repo = _seed_repo(tmp_path, verified_at="2026-12-01")
    watch_dir = repo / "watch"
    watch_dir.mkdir()
    (watch_dir / "latest.json").write_text(
        json.dumps(
            {
                "updated_at": "2026-12-23",
                "sources": {
                    "gcp": {
                        "url": "https://example.invalid/gcp-security",
                        "hash": "abc",
                        "last_changed_at": "2026-12-22",
                        "last_change_file": "watch/gcp/2026-12-22.json",
                    }
                },
                "errors": [],
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("CLOUD_PREFLIGHT_COUNTRY", "gcp")
    monkeypatch.setenv("CLOUD_PREFLIGHT_TZ", "UTC")

    stale = check_watch_freshness(repo)
    assert len(stale) == 1
    assert "gcp" in stale[0]
    assert "2026-12-22" in stale[0]
    assert "UTC" in stale[0]

    # Updating verified_at clears the warning
    _seed_repo(tmp_path, verified_at="2026-12-23")
    assert check_watch_freshness(repo) == []
