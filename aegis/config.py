"""Application configuration: JSON file persisted under data/config.json."""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data"
YARA_DIR = DATA_DIR / "yara"
QUARANTINE_DIR = DATA_DIR / "quarantine"
DB_PATH = DATA_DIR / "signatures.db"
CONFIG_PATH = DATA_DIR / "config.json"
LOG_PATH = DATA_DIR / "events.log"


def _default_watched_folders() -> list[str]:
    home = Path.home()
    folders = [home / "Downloads", home / "Desktop"]
    temp = os.environ.get("TEMP")
    if temp:
        folders.append(Path(temp))
    return [str(f) for f in folders if f.exists()]


def _default_protected_folders() -> list[str]:
    home = Path.home()
    folders = [home / "Documents", home / "Pictures"]
    return [str(f) for f in folders if f.exists()]


DEFAULTS: dict[str, Any] = {
    "file_shield_enabled": True,
    "ransomware_shield_enabled": True,
    "watched_folders": _default_watched_folders(),
    "protected_folders": _default_protected_folders(),
    "exclusions": [],
    "virustotal_api_key": "",
    "abusech_auth_key": "",
    "auto_quarantine": True,
    "heuristics_enabled": True,
    "heuristic_threshold": 60,
    "max_file_size_mb": 256,
    "last_update": "",
    "last_scan": "",
    "stats_files_scanned": 0,
    "stats_threats_found": 0,
}


class Config:
    """Thread-safe JSON-backed settings store."""

    def __init__(self, path: Path = CONFIG_PATH) -> None:
        self._path = path
        self._lock = threading.RLock()
        self._data: dict[str, Any] = dict(DEFAULTS)
        self.load()

    def load(self) -> None:
        with self._lock:
            if not self._path.exists():
                return
            try:
                stored = json.loads(self._path.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, OSError, UnicodeDecodeError):
                return
            # A valid JSON document that is not an object (`[]`, `null`) must
            # not take the whole app down at start-up.
            if isinstance(stored, dict):
                self._data.update(stored)

    def save(self) -> None:
        """Atomic: write a sibling temp file, then rename over the target.

        A crash or power loss halfway through a plain write_text() leaves a
        truncated JSON file; load() then silently falls back to the defaults
        and the user loses API keys, folders and exclusions in one go.
        """
        with self._lock:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            payload = json.dumps(self._data, indent=2, ensure_ascii=False)
            tmp = self._path.with_suffix(self._path.suffix + ".tmp")
            with open(tmp, "w", encoding="utf-8") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, self._path)

    def get(self, key: str, default: Any = None) -> Any:
        with self._lock:
            return self._data.get(key, default)

    def set(self, key: str, value: Any) -> None:
        with self._lock:
            self._data[key] = value
            self.save()

    def increment(self, key: str, amount: int = 1) -> None:
        with self._lock:
            self._data[key] = int(self._data.get(key, 0)) + amount
            self.save()


def ensure_data_dirs() -> None:
    for d in (DATA_DIR, YARA_DIR, QUARANTINE_DIR):
        d.mkdir(parents=True, exist_ok=True)
