"""SHA-256 signature database backed by SQLite."""

from __future__ import annotations

import hashlib
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path

from aegis.config import DB_PATH

# EICAR standard antivirus test file (harmless, industry-wide test signature).
EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"


class HashDB:
    """Thread-safe store of known-malware SHA-256 hashes."""

    def __init__(self, path: Path = DB_PATH) -> None:
        self._path = path
        self._lock = threading.RLock()
        self._closed = False
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(path), check_same_thread=False)
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS signatures (
                sha256   TEXT PRIMARY KEY,
                family   TEXT NOT NULL DEFAULT '',
                source   TEXT NOT NULL DEFAULT '',
                added_at TEXT NOT NULL
            )
            """
        )
        self._conn.commit()
        self._seed()

    def _seed(self) -> None:
        self.add_many([(EICAR_SHA256, "EICAR-Test-File", "builtin")])

    def lookup(self, sha256: str) -> str | None:
        """Return the malware family name if the hash is known, else None.

        Shield worker threads can still be mid-scan when the app shuts down —
        after close() every reader degrades to "unknown" instead of raising
        sqlite3.ProgrammingError from a background thread.
        """
        with self._lock:
            if self._closed:
                return None
            row = self._conn.execute(
                "SELECT family FROM signatures WHERE sha256 = ?",
                (sha256.lower(),),
            ).fetchone()
        if row is None:
            return None
        return row[0] or "Known.Malware"

    def add_many(self, entries: list[tuple[str, str, str]]) -> int:
        """Insert (sha256, family, source) tuples; returns number of new rows."""
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            if self._closed:
                return 0
            cursor = self._conn.executemany(
                "INSERT OR IGNORE INTO signatures (sha256, family, source, added_at) "
                "VALUES (?, ?, ?, ?)",
                [(h.lower(), fam, src, now) for h, fam, src in entries],
            )
            self._conn.commit()
            # rowcount counts only rows actually inserted (ignored ones are
            # not modifications) — no need for two COUNT(*) scans per batch.
            return max(cursor.rowcount, 0)

    def count(self) -> int:
        with self._lock:
            if self._closed:
                return 0
            return self._conn.execute("SELECT COUNT(*) FROM signatures").fetchone()[0]

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._conn.close()


def sha256_of_file(path: str | Path, chunk_size: int = 1024 * 1024) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(chunk_size):
            h.update(chunk)
    return h.hexdigest()
