"""Append-only event log — the data behind the dashboard activity feed.

Stored as JSON Lines in `data/events.log`, trimmed to the last MAX_EVENTS
entries so it can never grow without bound. Writes are best-effort: a failing
log must never break a scan or a shield.
"""

from __future__ import annotations

import json
import threading
from dataclasses import dataclass
from datetime import datetime, timezone

from aegis.config import LOG_PATH

MAX_EVENTS = 300
_lock = threading.Lock()

# Event kinds -> (icon, tone). Kept here so the GUI stays free of mapping logic.
KINDS = {
    "threat": ("virus", "bad"),
    "quarantine": ("archive", "warn"),
    "restore": ("restore", "info"),
    "delete": ("trash", "neutral"),
    "scan": ("search", "ok"),
    "update": ("download", "info"),
    "shield_on": ("shield-check", "ok"),
    "shield_off": ("shield-off", "warn"),
    "ransom": ("alert", "bad"),
    "error": ("alert", "warn"),
}


@dataclass
class Event:
    at: str
    kind: str
    title: str
    detail: str = ""

    @property
    def icon(self) -> str:
        return KINDS.get(self.kind, ("info", "neutral"))[0]

    @property
    def tone(self) -> str:
        return KINDS.get(self.kind, ("info", "neutral"))[1]

    @property
    def when(self) -> datetime | None:
        return parse_when(self.at)


def parse_when(value) -> datetime | None:
    """ISO string -> aware local datetime; None for anything unparsable.

    Shared by every place that renders a stored timestamp, so a non-string
    value smuggled in through a hand-edited JSON file degrades to "—" instead
    of a TypeError in a paint path.
    """
    if not isinstance(value, str) or not value:
        return None
    try:
        return datetime.fromisoformat(value).astimezone()
    except ValueError:
        return None


def log(kind: str, title: str, detail: str = "") -> None:
    entry = {
        "at": datetime.now(timezone.utc).isoformat(),
        "kind": kind,
        "title": title,
        "detail": detail,
    }
    with _lock:
        try:
            LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
            with open(LOG_PATH, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(entry, ensure_ascii=False) + "\n")
        except OSError:
            return
        _trim()


def _read_lines() -> list[str]:
    """Read the log, tolerating damage.

    A single bad byte (interrupted write, disk glitch) must not make the whole
    feed unreadable: decoding leniently keeps every intact line, the broken one
    simply fails to parse as JSON and is skipped — and the next trim drops it.
    """
    try:
        return LOG_PATH.read_bytes().decode("utf-8", errors="replace").splitlines()
    except OSError:
        return []


def _trim() -> None:
    lines = _read_lines()
    if not lines:
        return
    if len(lines) <= MAX_EVENTS * 2:
        return
    try:
        LOG_PATH.write_text("\n".join(lines[-MAX_EVENTS:]) + "\n", encoding="utf-8")
    except OSError:
        pass


def recent(limit: int = 6) -> list[Event]:
    """Newest first. Never raises — the dashboard refreshes through this."""
    lines = _read_lines()
    events: list[Event] = []
    for line in reversed(lines):
        if not line.strip():
            continue
        try:
            data = json.loads(line)
            if not isinstance(data, dict):
                continue
            events.append(Event(**{k: str(data.get(k, "") or "") for k in ("at", "kind", "title", "detail")}))
        except (json.JSONDecodeError, TypeError):
            continue
        if len(events) >= limit:
            break
    return events


def clear() -> None:
    with _lock:
        try:
            LOG_PATH.write_text("", encoding="utf-8")
        except OSError:
            pass
