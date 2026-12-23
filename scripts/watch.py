#!/usr/bin/env python3
"""Daily upstream source watcher for sources.lock.json.

Fetches each official source URL, strips markup, hashes the normalized text,
records dated diff files under watch/<topic>/<YYYY-MM-DD>.json when changed,
and updates watch/latest.json. Never modifies rule packs and always exits 0
so transient network outages never turn scheduled CI red.
"""

from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import os
import re
import sys
import urllib.error
import urllib.request
from datetime import date, datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Callable
from zoneinfo import ZoneInfo

Fetcher = Callable[[str], str]
_SKIP_TAGS = frozenset({"script", "style", "noscript"})
_WS_RE = re.compile(r"[ \t]+")


class _MarkupStripper(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self._skip_depth = 0
        self._parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() in _SKIP_TAGS:
            self._skip_depth += 1

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() in _SKIP_TAGS and self._skip_depth > 0:
            self._skip_depth -= 1
        elif tag.lower() in {"p", "div", "li", "br", "h1", "h2", "h3", "h4", "tr"}:
            self._parts.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0:
            self._parts.append(data)

    def get_text(self) -> str:
        raw = "".join(self._parts)
        lines = [_WS_RE.sub(" ", ln).strip() for ln in raw.splitlines()]
        return "\n".join(ln for ln in lines if ln)


def strip_markup(html_text: str) -> str:
    """Strip HTML markup, scripts, and styles and normalize line whitespace."""
    parser = _MarkupStripper()
    parser.feed(html_text)
    parser.close()
    return parser.get_text()


def hash_text(text: str) -> str:
    """Return deterministic SHA-256 hex digest of UTF-8 normalized text."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _resolve_today(tz_name: str | None) -> date:
    if tz_name:
        return datetime.now(ZoneInfo(tz_name)).date()
    return datetime.now().astimezone().date()


def _default_fetch(url: str, timeout: float = 15.0) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "cloud-workspace-preflight-watch/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")


def _load_json(path: Path, default: dict[str, Any]) -> dict[str, Any]:
    if not path.is_file():
        return default
    return json.loads(path.read_text(encoding="utf-8"))


def run_watch(
    repo_root: Path,
    *,
    fetcher: Fetcher | None = None,
    today: date | None = None,
    tz_name: str | None = None,
    offline_fail_test: bool = False,
) -> dict[str, Any]:
    """Check every source_url in sources.lock.json and write dated diffs on change."""
    lock_path = repo_root / "sources.lock.json"
    watch_dir = repo_root / "watch"
    latest_path = watch_dir / "latest.json"
    run_date = today or _resolve_today(tz_name or os.environ.get("CLOUD_PREFLIGHT_TZ"))
    date_str = run_date.isoformat()

    lock_data = _load_json(lock_path, {"packs": {}})
    packs = lock_data.get("packs") or {}
    latest = _load_json(latest_path, {"updated_at": date_str, "sources": {}, "errors": []})
    prev_sources: dict[str, Any] = dict(latest.get("sources") or {})
    new_sources: dict[str, Any] = dict(prev_sources)
    changed: list[str] = []
    errors: list[dict[str, str]] = []

    fetch = fetcher
    if fetch is None:
        if offline_fail_test:
            def _fail(_url: str) -> str:
                raise urllib.error.URLError("offline fail test")
            fetch = _fail
        else:
            fetch = _default_fetch

    for topic, meta in sorted(packs.items()):
        url = str(meta.get("source_url") or "").strip()
        if not url:
            continue
        try:
            body = fetch(url)
            normalized = strip_markup(body)
            new_hash = hash_text(normalized)
        except Exception as exc:
            errors.append({"topic": topic, "url": url, "error": str(exc)})
            continue

        prev = prev_sources.get(topic) or {}
        old_hash = prev.get("hash")
        old_text = str(prev.get("text_snapshot") or "")

        if old_hash is None:
            new_sources[topic] = {
                "url": url,
                "hash": new_hash,
                "last_changed_at": prev.get("last_changed_at") or date_str,
                "last_change_file": prev.get("last_change_file"),
                "text_snapshot": normalized[:4000],
            }
            continue

        if new_hash != old_hash:
            diff_lines = [
                ln
                for ln in difflib.unified_diff(
                    old_text.splitlines(),
                    normalized[:4000].splitlines(),
                    fromfile="previous",
                    tofile="current",
                    lineterm="",
                )
                if ln.startswith(("+", "-")) and not ln.startswith(("+++", "---"))
            ][:80]
            topic_dir = watch_dir / topic
            topic_dir.mkdir(parents=True, exist_ok=True)
            rel_file = f"watch/{topic}/{date_str}.json"
            change_record = {
                "topic": topic,
                "url": url,
                "old_hash": old_hash,
                "new_hash": new_hash,
                "changed_lines": diff_lines,
                "detected_at": datetime.now(timezone.utc).isoformat(),
            }
            (repo_root / rel_file).write_text(json.dumps(change_record, indent=2) + "\n", encoding="utf-8")
            changed.append(topic)
            new_sources[topic] = {
                "url": url,
                "hash": new_hash,
                "last_changed_at": date_str,
                "last_change_file": rel_file,
                "text_snapshot": normalized[:4000],
            }

    watch_dir.mkdir(parents=True, exist_ok=True)
    updated = {"updated_at": date_str, "sources": new_sources, "errors": errors}
    latest_path.write_text(json.dumps(updated, indent=2) + "\n", encoding="utf-8")
    return {
        "date": date_str,
        "checked": len(packs),
        "changed": changed,
        "errors": errors,
        "exit_code": 0,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check official rule-pack sources for upstream drift.")
    parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--tz", default=None, help="IANA timezone name (defaults to CLOUD_PREFLIGHT_TZ or system TZ)")
    parser.add_argument("--offline-fail-test", action="store_true", help="Simulate fetch failure without network")
    args = parser.parse_args(argv)
    summary = run_watch(args.repo_root, tz_name=args.tz, offline_fail_test=args.offline_fail_test)
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
