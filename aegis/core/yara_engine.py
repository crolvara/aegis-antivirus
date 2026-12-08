"""YARA rule compilation and matching."""

from __future__ import annotations

import threading
from pathlib import Path

import yara

from aegis.config import YARA_DIR

MATCH_TIMEOUT_SECONDS = 20


class YaraEngine:
    """Compiles all .yar files from data/yara and matches files against them."""

    def __init__(self, rules_dir: Path = YARA_DIR) -> None:
        self._rules_dir = rules_dir
        self._lock = threading.RLock()
        self._rules: yara.Rules | None = None
        self._rule_count = 0
        self._errors: dict[str, str] = {}
        self.reload()

    def reload(self) -> None:
        """Compile every .yar file; a broken one is skipped and reported.

        One syntax error used to raise out of the constructor and abort the
        whole app at start-up - invisibly, since start.bat runs pythonw. Each
        file is now validated on its own so the good rules still load, and
        `errors` tells the UI what was left out.
        """
        with self._lock:
            sources: dict[str, str] = {}
            errors: dict[str, str] = {}
            for path in sorted(self._rules_dir.glob("*.yar")):
                try:
                    text = path.read_text(encoding="utf-8")
                except (OSError, UnicodeDecodeError) as exc:
                    errors[path.name] = f"unreadable: {exc}"
                    continue
                try:
                    yara.compile(source=text)
                except yara.Error as exc:
                    errors[path.name] = str(exc)
                    continue
                sources[path.stem] = text
            self._errors = errors
            if not sources:
                self._rules = None
                self._rule_count = 0
                return
            try:
                self._rules = yara.compile(sources=sources)
            except yara.Error as exc:
                # Files compile alone but clash together (duplicate rule names).
                self._errors["*"] = f"rule set does not compile as a whole: {exc}"
                self._rules = None
                self._rule_count = 0
                return
            self._rule_count = sum(
                src.count("rule ") for src in sources.values()
            )

    @property
    def rule_count(self) -> int:
        return self._rule_count

    @property
    def errors(self) -> dict[str, str]:
        """file name -> compile error for rules that were skipped."""
        with self._lock:
            return dict(self._errors)

    def match(self, filepath: str) -> list[str]:
        """Return names of matching rules (empty list = clean)."""
        with self._lock:
            rules = self._rules
        if rules is None:
            return []
        try:
            matches = rules.match(filepath, timeout=MATCH_TIMEOUT_SECONDS)
        except yara.Error:
            return []
        return [m.rule for m in matches]
