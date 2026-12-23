"""Runtime freshness check comparing sources.lock.json against watch/latest.json."""

from __future__ import annotations

import json
import os
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo


def _current_tz_label(tz_name: str | None) -> str:
    if tz_name:
        return ZoneInfo(tz_name).key
    return datetime.now().astimezone().tzname() or "local"


def check_watch_freshness(
    repo_root: Path | None = None,
    *,
    topic: str | None = None,
    tz_name: str | None = None,
) -> list[str]:
    """Return warning strings when rule-pack verified_at predates watch/latest.json changes."""
    root = repo_root or Path(__file__).resolve().parents[1]
    lock_path = root / "sources.lock.json"
    latest_path = root / "watch" / "latest.json"
    if not lock_path.is_file() or not latest_path.is_file():
        return []

    selected_topic = (topic or os.environ.get("CLOUD_PREFLIGHT_COUNTRY") or "").strip()
    tz_label = _current_tz_label(tz_name or os.environ.get("CLOUD_PREFLIGHT_TZ"))

    lock_data = json.loads(lock_path.read_text(encoding="utf-8"))
    verified_at = str(lock_data.get("verified_at") or "").strip()
    if not verified_at:
        return []

    latest_data = json.loads(latest_path.read_text(encoding="utf-8"))
    sources = latest_data.get("sources") or {}
    warnings: list[str] = []

    for name, meta in sorted(sources.items()):
        if selected_topic and name != selected_topic:
            continue
        last_changed_at = str(meta.get("last_changed_at") or "").strip()
        if last_changed_at and last_changed_at > verified_at:
            warnings.append(
                f"Source '{name}' changed on {last_changed_at} ({tz_label}), "
                f"newer than sources.lock.json verified_at={verified_at}; human review required."
            )
    return warnings
