"""Ransomware Shield: behavioral monitoring of protected folders.

User-mode detection of ransomware symptoms inside protected folders:
  1. Files renamed/created with known ransomware extensions.
  2. Mass modification burst: many distinct files changed within a short window.
  3. Ransom-note filenames appearing.

On alert the shield reports which process is the most likely culprit — the
one writing the most to disk *right now* (measured as a delta over a short
window, not the lifetime counter) so the user can terminate it.
"""

from __future__ import annotations

import os
import threading
import time
from collections import deque
from pathlib import Path
from typing import Callable

import psutil
from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from aegis.config import Config

# Extensions that are (near) exclusively ransomware artefacts. Deliberately
# *not* here despite appearing on some lists: .enc, .wallet, .locked, .micro,
# .stop, .thor, .sage, .hive, .odin — all have everyday legitimate uses
# (crypto wallets, Hive DB files, generic "encoded" data…) and one such file
# copied into Documents raised a red alert.
RANSOM_EXTENSIONS = {
    ".encrypted", ".locky", ".crypt", ".crypted", ".cryp1",
    ".zepto", ".cerber", ".wcry", ".wncry", ".osiris",
    ".aesir", ".zzzzz", ".ryk", ".ryuk", ".conti",
    ".lockbit", ".makop", ".phobos", ".dharma", ".djvu",
}

RANSOM_NOTE_NAMES = {
    "readme_for_decrypt", "how_to_decrypt", "decrypt_instructions",
    "your_files_are_encrypted", "restore_my_files", "read_me_for_decrypt",
    "how_to_back_files", "recovery_information", "!!readme!!",
}

MASS_MOD_WINDOW_SECONDS = 15
MASS_MOD_THRESHOLD = 25  # distinct files created/modified inside the window
ALERT_COOLDOWN_SECONDS = 60
CULPRIT_SAMPLE_SECONDS = 1.5
STOP_JOIN_TIMEOUT = 5.0


class _ProtectHandler(FileSystemEventHandler):
    """Creates, renames and modifications feed the detector.

    Deletions deliberately do not: ransomware that matters writes encrypted
    copies (counted), while a plain delete burst is what *we* produce when
    quarantining findings out of a protected folder, or what the user
    produces by emptying a directory — both used to trigger a red alert.
    """

    def __init__(self, shield: "RansomwareShield") -> None:
        self._shield = shield

    def on_created(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._shield.note_event(str(event.src_path), created=True)

    def on_moved(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._shield.note_event(str(event.dest_path), created=True)

    def on_modified(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._shield.note_event(str(event.src_path), created=False)


class RansomwareShield:
    def __init__(
        self,
        config: Config,
        on_alert: Callable[[str, str], None],
    ) -> None:
        """on_alert(title, details) — fired from a background thread."""
        self._config = config
        self._on_alert = on_alert
        self._observer: Observer | None = None
        self._watched: list[str] = []
        self._events: deque[tuple[float, str]] = deque()
        self._lock = threading.Lock()
        self._last_alert = 0.0

    # ---------------------------------------------------------------- state

    @property
    def running(self) -> bool:
        return self._observer is not None

    @property
    def watched(self) -> list[str]:
        return list(self._watched)

    @property
    def active(self) -> bool:
        """Switched on and guarding at least one existing folder."""
        return self.running and bool(self._watched)

    # ------------------------------------------------------------ lifecycle

    def start(self) -> list[str]:
        if self._observer is not None:
            self.stop(wait=False)  # GUI thread — never block on a join here
        observer = Observer()
        handler = _ProtectHandler(self)
        watched: list[str] = []
        for folder in self._config.get("protected_folders", []):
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
        return watched

    def stop(self, wait: bool = True, timeout: float = STOP_JOIN_TIMEOUT) -> None:
        observer = self._observer
        self._observer = None
        self._watched = []
        if observer is not None:
            observer.stop()
            if wait:
                observer.join(timeout=timeout)
        with self._lock:
            self._events.clear()

    # ------------------------------------------------------------- analysis

    def note_event(self, filepath: str, created: bool) -> None:
        path = Path(filepath)
        suffix = path.suffix.lower()
        stem = path.stem.lower()

        if created and suffix in RANSOM_EXTENSIONS:
            self._alert("File with a ransomware extension detected", f"File: {filepath}")
            return

        if created and any(marker in stem for marker in RANSOM_NOTE_NAMES):
            self._alert("Likely ransom note file detected", f"File: {filepath}")
            return

        now = time.monotonic()
        with self._lock:
            self._events.append((now, str(path).lower()))
            cutoff = now - MASS_MOD_WINDOW_SECONDS
            while self._events and self._events[0][0] < cutoff:
                self._events.popleft()
            distinct = len({p for _, p in self._events})
        if distinct >= MASS_MOD_THRESHOLD:
            self._alert(
                "Mass file modification in a protected folder",
                f"{distinct} files changed within {MASS_MOD_WINDOW_SECONDS} s",
            )

    def _alert(self, title: str, details: str) -> None:
        now = time.monotonic()
        with self._lock:
            if now - self._last_alert < ALERT_COOLDOWN_SECONDS:
                return
            self._last_alert = now
        self._config.increment("stats_threats_found")
        # Naming the culprit takes a ~1.5 s measurement; do it off the watchdog
        # thread so filesystem events keep flowing meanwhile.
        threading.Thread(
            target=self._deliver, args=(title, details), name="RansomAlert", daemon=True
        ).start()

    def _deliver(self, title: str, details: str) -> None:
        hint = self._culprit_hint()
        self._on_alert(title, f"{details}\n{hint}" if hint else details)

    @staticmethod
    def _culprit_hint() -> str:
        """Best-effort: the processes writing the most to disk *right now*.

        `io_counters().write_bytes` is cumulative since process start, so a
        single reading always names long-lived heavy writers (browsers, other
        AV services) — observed live: a false alarm blamed AVGSvc/Firefox.
        Two samples a moment apart and ranking by the delta names whoever is
        actually busy during the incident.
        """
        first = RansomwareShield._sample_writes()
        time.sleep(CULPRIT_SAMPLE_SECONDS)
        second = RansomwareShield._sample_writes()
        deltas = [
            (second[pid][1] - first[pid][1], second[pid][0], pid)
            for pid in second.keys() & first.keys()
            if second[pid][1] > first[pid][1]
        ]
        deltas.sort(reverse=True)
        top = ", ".join(f"{name} (PID {pid})" for _, name, pid in deltas[:3])
        return f"Processes writing the most to disk right now: {top}" if top else ""

    @staticmethod
    def _sample_writes() -> dict[int, tuple[str, int]]:
        sample: dict[int, tuple[str, int]] = {}
        for proc in psutil.process_iter(["pid", "name", "io_counters"]):
            io = proc.info.get("io_counters")
            if io is None:
                continue
            sample[proc.info["pid"]] = (proc.info["name"] or "?", io.write_bytes)
        return sample
