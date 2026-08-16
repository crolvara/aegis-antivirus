"""File Shield: real-time scanning of new/changed files in watched folders.

Uses watchdog (user-mode filesystem events). New files are tracked until
their size is stable (finished download/copy), then scanned; detections are
auto-quarantined (configurable) and reported via callback.
"""

from __future__ import annotations

import logging
import os
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from aegis.config import Config, DATA_DIR
from aegis.core import events
from aegis.core.paths import is_under_any, norm, norm_all
from aegis.core.quarantine import Quarantine
from aegis.core.scanner import ScanResult, Scanner, Verdict

log = logging.getLogger(__name__)

# Browser/OS partial-transfer artifacts: scanned once the final rename happens.
IGNORED_SUFFIXES = {".crdownload", ".part", ".partial", ".tmp", ".download"}
STABLE_CHECK_INTERVAL = 0.5
STABLE_CHECKS_REQUIRED = 3
MAX_STABILITY_WAIT = 30.0
# Same bytes (size + mtime) seen again within this window are not re-scanned:
# a copy emits dozens of modified events for one file.
RESCAN_WINDOW = 10.0
STOP_JOIN_TIMEOUT = 5.0


@dataclass
class _Tracked:
    path: str            # as reported by the OS — the key is case-folded
    first_seen: float
    last_size: int = -1
    stable_checks: int = 0


class _ShieldHandler(FileSystemEventHandler):
    def __init__(self, shield: "FileShield") -> None:
        self._shield = shield

    def on_created(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._shield.enqueue(str(event.src_path))

    def on_moved(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._shield.enqueue(str(event.dest_path))

    def on_modified(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._shield.enqueue(str(event.src_path))


class FileShield:
    def __init__(
        self,
        config: Config,
        scanner: Scanner,
        quarantine: Quarantine,
        on_detection: Callable[[ScanResult, str], None],
    ) -> None:
        """on_detection(result, action) — action is 'quarantined' or 'detected'."""
        self._config = config
        self._scanner = scanner
        self._quarantine = quarantine
        self._on_detection = on_detection
        self._observer: Observer | None = None
        self._watched: list[str] = []
        self._exclusions: list[str] = []
        self._lock = threading.Lock()
        self._pending: dict[str, _Tracked] = {}
        self._worker: threading.Thread | None = None
        # Replaced on every start(): a worker only ever watches the event it
        # was born with, so a stop()/start() pair cannot revive an old thread
        # that was still winding down (it used to keep looping after the
        # shared flag was cleared — two workers draining one queue).
        self._stop = threading.Event()
        self._recently_scanned: dict[str, tuple[float, int, int]] = {}
        self._suppressed: dict[str, float] = {}

    # ---------------------------------------------------------------- state

    @property
    def running(self) -> bool:
        """The observer exists — the shield is switched on."""
        return self._observer is not None

    @property
    def watched(self) -> list[str]:
        """Folders actually being watched (missing/unreadable ones are skipped)."""
        return list(self._watched)

    @property
    def active(self) -> bool:
        """Switched on *and* watching at least one folder.

        `running` alone lied on the dashboard: with an empty or unavailable
        folder list the observer starts happily, watches nothing, and the UI
        said "Protected".
        """
        return self.running and bool(self._watched)

    def suppress(self, filepath: str, seconds: float = 60.0) -> None:
        """Ignore a path for a while.

        Restoring a file from quarantine writes it back into a watched folder,
        which the shield would see as a new file and immediately quarantine
        again — the user could never get their false positive back.
        """
        with self._lock:
            self._suppressed[norm(filepath)] = time.monotonic() + seconds

    # ------------------------------------------------------------ lifecycle

    def start(self) -> list[str]:
        """Start watching; returns the list of folders actually watched."""
        if self._observer is not None:
            # No join here: this runs on the GUI thread (toggle, folder edit)
            # and a worker mid-hash would freeze the window for seconds. The
            # old threads see their own stop event and exit on their own.
            self.stop(wait=False)
        stop = threading.Event()
        self._stop = stop
        self._exclusions = norm_all(self._config.get("exclusions", []))
        self._exclusions.append(norm(DATA_DIR))

        observer = Observer()
        handler = _ShieldHandler(self)
        watched: list[str] = []
        for folder in self._config.get("watched_folders", []):
            if os.path.isdir(folder):
                try:
                    observer.schedule(handler, folder, recursive=True)
                    watched.append(folder)
                except OSError:
                    continue
        observer.daemon = True
        observer.start()
        self._observer = observer
        self._watched = watched
        self._worker = threading.Thread(
            target=self._process_loop, args=(stop,), name="FileShieldWorker", daemon=True
        )
        self._worker.start()
        return watched

    def stop(self, wait: bool = True, timeout: float = STOP_JOIN_TIMEOUT) -> None:
        """Stop watching. `wait=True` joins the threads (use at shutdown)."""
        self._stop.set()
        observer, worker = self._observer, self._worker
        self._observer = None
        self._worker = None
        self._watched = []
        if observer is not None:
            observer.stop()
            if wait:
                observer.join(timeout=timeout)
        if worker is not None and wait:
            worker.join(timeout=timeout)
        with self._lock:
            self._pending.clear()

    # ---------------------------------------------------------------- intake

    def enqueue(self, filepath: str) -> None:
        path = Path(filepath)
        if path.suffix.lower() in IGNORED_SUFFIXES:
            return
        key = norm(path)
        if is_under_any(key, self._exclusions):
            return
        try:
            stat = os.stat(filepath)
        except OSError:
            return  # vanished before we looked (temp file, atomic rename)
        signature = (stat.st_size, stat.st_mtime_ns)
        now = time.monotonic()
        with self._lock:
            until = self._suppressed.get(key)
            if until is not None:
                if now < until:
                    return
                del self._suppressed[key]
            seen = self._recently_scanned.get(key)
            # Same path *and* same bytes: the tail of a copy storm. Different
            # bytes (a file created empty and filled later, or replaced) go
            # through — dedup by path alone let those slip past unscanned.
            if seen is not None and now - seen[0] < RESCAN_WINDOW and seen[1:] == signature:
                return
            if key not in self._pending:
                self._pending[key] = _Tracked(path=str(path), first_seen=now)

    # ---------------------------------------------------------------- worker

    def _process_loop(self, stop: threading.Event) -> None:
        while not stop.wait(STABLE_CHECK_INTERVAL):
            for filepath in self._poll_pending():
                if stop.is_set():
                    return
                try:
                    self._scan_one(filepath)
                except Exception:  # noqa: BLE001 - one bad file must not end the shield
                    log.exception("File Shield failed on %s", filepath)
                    events.log(
                        "error", f"File Shield could not check {os.path.basename(filepath)}",
                        filepath,
                    )

    def _poll_pending(self) -> list[str]:
        """Advance every tracked file one step; return the ones that settled.

        All pending files are polled together, so one slow multi-minute
        download no longer blocks the scanning of everything that arrives
        after it (the old loop waited up to 30 s per file, in sequence).
        """
        now = time.monotonic()
        ready: list[str] = []
        with self._lock:
            for key, tracked in list(self._pending.items()):
                try:
                    size = os.path.getsize(tracked.path)
                except OSError:
                    del self._pending[key]  # gone
                    continue
                if size == tracked.last_size:
                    tracked.stable_checks += 1
                else:
                    tracked.last_size = size
                    tracked.stable_checks = 0
                if tracked.stable_checks >= STABLE_CHECKS_REQUIRED:
                    ready.append(tracked.path)
                    del self._pending[key]
                elif now - tracked.first_seen > MAX_STABILITY_WAIT:
                    # Still growing after 30 s: give up for now. The write's
                    # final modified event re-enqueues it with new bytes.
                    del self._pending[key]
        return ready

    def _prune_seen(self, now: float) -> None:
        """`_recently_scanned` gains an entry per file and never loses one;
        over a long-running session that is an unbounded dict. Caller holds the lock."""
        if len(self._recently_scanned) < 4096:
            return
        self._recently_scanned = {
            path: seen for path, seen in self._recently_scanned.items()
            if now - seen[0] < 60
        }

    def _scan_one(self, filepath: str) -> None:
        try:
            stat = os.stat(filepath)
        except OSError:
            return
        now = time.monotonic()
        with self._lock:
            self._prune_seen(now)
            self._recently_scanned[norm(filepath)] = (now, stat.st_size, stat.st_mtime_ns)
        result = self._scanner.scan_file(filepath)
        if result.verdict not in (Verdict.INFECTED, Verdict.SUSPICIOUS):
            return
        self._config.increment("stats_threats_found")
        action = "detected"
        if result.verdict == Verdict.INFECTED and self._config.get("auto_quarantine", True):
            try:
                self._quarantine.add(filepath, result.detection, result.sha256)
                action = "quarantined"
            except OSError:
                action = "detected"
        self._on_detection(result, action)
