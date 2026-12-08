"""Scan orchestration: walks targets and runs every detection engine per file.

Detection order per file (cheapest first, first definitive hit wins):
  1. SHA-256 lookup against the signature DB  -> infected
  2. YARA rule match                          -> infected (or test)
  3. PE heuristics                            -> suspicious above threshold
"""

from __future__ import annotations

import os
import threading
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Callable, Iterable

import psutil

from aegis.config import Config, DATA_DIR, PROJECT_ROOT
from aegis.core import heuristics
from aegis.core.hashdb import HashDB, sha256_of_file
from aegis.core.paths import is_under_any, norm, norm_all
from aegis.core.yara_engine import YaraEngine


class Verdict(Enum):
    CLEAN = "clean"
    INFECTED = "infected"
    SUSPICIOUS = "suspicious"
    ERROR = "error"


@dataclass
class ScanResult:
    path: str
    verdict: Verdict
    detection: str = ""
    detail: str = ""
    sha256: str = ""
    engine: str = ""


@dataclass
class ScanSummary:
    scanned: int = 0
    infected: int = 0
    suspicious: int = 0
    errors: int = 0
    findings: list[ScanResult] = field(default_factory=list)
    cancelled: bool = False


# Directories never worth walking, wherever they sit (build/tool caches).
SKIP_DIR_NAMES = {
    "$recycle.bin", "system volume information",
    "node_modules", ".git", "__pycache__", ".venv", "venv",
}
# Skipped only directly under a drive root: `C:\Windows` is the OS (huge and
# Defender's job), but `D:\projects\windows` is just a folder called windows.
SKIP_ROOT_DIR_NAMES = {"windows"}

SCANNABLE_ONLY_EXTENSIONS: set[str] | None = None  # None = scan every extension


class Scanner:
    def __init__(self, config: Config, hashdb: HashDB, yara_engine: YaraEngine) -> None:
        self._config = config
        self._hashdb = hashdb
        self._yara = yara_engine
        self._cancel = threading.Event()

    def cancel(self) -> None:
        self._cancel.set()

    def reset_cancel(self) -> None:
        """Arm a new scan. Called by the *starter* before the worker thread runs.

        scan_paths() used to clear the flag itself, which raced with the
        Stop button: a cancel issued before the thread reached that line was
        wiped, the scan ran to completion and the (already disabled) button
        could not stop it any more.
        """
        self._cancel.clear()

    # ---------------------------------------------------------- file checks

    def scan_file(self, filepath: str) -> ScanResult:
        """Run all engines against a single file."""
        path = Path(filepath)
        try:
            size = path.stat().st_size
        except OSError as exc:
            return ScanResult(filepath, Verdict.ERROR, detail=str(exc))

        max_bytes = int(self._config.get("max_file_size_mb", 256)) * 1024 * 1024
        if size == 0 or size > max_bytes:
            return ScanResult(filepath, Verdict.CLEAN, detail="skipped by size")

        try:
            digest = sha256_of_file(path)
        except OSError as exc:
            return ScanResult(filepath, Verdict.ERROR, detail=str(exc))

        family = self._hashdb.lookup(digest)
        if family:
            return ScanResult(
                filepath, Verdict.INFECTED, detection=family,
                detail="Match in the signature database", sha256=digest, engine="hash",
            )

        yara_hits = self._yara.match(str(path))
        if yara_hits:
            return ScanResult(
                filepath, Verdict.INFECTED, detection=", ".join(yara_hits),
                detail="Match against a YARA rule", sha256=digest, engine="yara",
            )

        if (
            self._config.get("heuristics_enabled", True)
            and path.suffix.lower() in heuristics.PE_EXTENSIONS
        ):
            score, reasons = heuristics.analyze_pe(str(path))
            if score >= int(self._config.get("heuristic_threshold", 60)):
                return ScanResult(
                    filepath, Verdict.SUSPICIOUS,
                    detection=f"Heur.Suspicious.PE (score {score})",
                    detail="; ".join(reasons), sha256=digest, engine="heuristics",
                )

        return ScanResult(filepath, Verdict.CLEAN, sha256=digest)

    # ---------------------------------------------------------- scan drives

    def scan_paths(
        self,
        targets: Iterable[str],
        on_progress: Callable[[int, str], None] | None = None,
        on_finding: Callable[[ScanResult], None] | None = None,
    ) -> ScanSummary:
        """Scan files/folders. Callbacks fire from the scanning thread."""
        summary = ScanSummary()
        exclusions = norm_all(self._config.get("exclusions", []))
        exclusions.append(norm(DATA_DIR))
        exclusions.append(norm(PROJECT_ROOT / ".venv"))

        for filepath in self._iter_files(targets, exclusions):
            if self._cancel.is_set():
                summary.cancelled = True
                break
            result = self.scan_file(filepath)
            summary.scanned += 1
            if on_progress:
                on_progress(summary.scanned, filepath)
            if result.verdict == Verdict.INFECTED:
                summary.infected += 1
            elif result.verdict == Verdict.SUSPICIOUS:
                summary.suspicious += 1
            elif result.verdict == Verdict.ERROR:
                summary.errors += 1
            if result.verdict in (Verdict.INFECTED, Verdict.SUSPICIOUS):
                summary.findings.append(result)
                if on_finding:
                    on_finding(result)

        self._config.increment("stats_files_scanned", summary.scanned)
        self._config.increment("stats_threats_found", summary.infected + summary.suspicious)
        return summary

    def _iter_files(self, targets: Iterable[str], exclusions: list[str]):
        seen: set[str] = set()
        for target in targets:
            target_path = Path(target)
            if target_path.is_file():
                key = norm(target_path)
                # Single-file targets (e.g. running process binaries in a quick
                # scan) honour the exclusion list like everything else.
                if key not in seen and not is_under_any(key, exclusions):
                    seen.add(key)
                    yield str(target_path)
                continue
            for root, dirs, files in os.walk(target, topdown=True):
                root_key = norm(root)
                if is_under_any(root_key, exclusions):
                    dirs[:] = []
                    continue
                at_drive_root = os.path.dirname(root_key) == root_key  # "c:\" is its own parent
                dirs[:] = [
                    d for d in dirs
                    if d.lower() not in SKIP_DIR_NAMES
                    and not (at_drive_root and d.lower() in SKIP_ROOT_DIR_NAMES)
                ]
                for name in files:
                    full = os.path.join(root, name)
                    key = norm(full)
                    if key in seen:
                        continue
                    seen.add(key)
                    yield full

    # ---------------------------------------------------------- target sets

    @staticmethod
    def quick_scan_targets() -> list[str]:
        """Hot spots: user folders, temp, startup, running process binaries."""
        home = Path.home()
        candidates = [home / "Downloads", home / "Desktop", home / "Documents"]
        # `Path("")` is `.` and exists - an unset variable must not turn into
        # "scan the current working directory".
        if os.environ.get("TEMP"):
            candidates.append(Path(os.environ["TEMP"]))
        if os.environ.get("APPDATA"):
            candidates.append(
                Path(os.environ["APPDATA"]) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
            )
        if os.environ.get("PROGRAMDATA"):
            candidates.append(
                Path(os.environ["PROGRAMDATA"]) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "StartUp"
            )
        targets = [str(c) for c in candidates if c.exists()]
        for proc in psutil.process_iter(["exe"]):
            exe = proc.info.get("exe")
            if exe and os.path.isfile(exe):
                targets.append(exe)
        return targets

    @staticmethod
    def full_scan_targets() -> list[str]:
        """All fixed drives."""
        targets = []
        for part in psutil.disk_partitions(all=False):
            if "fixed" in part.opts.lower() or part.fstype:
                targets.append(part.mountpoint)
        return targets or ["C:\\"]
