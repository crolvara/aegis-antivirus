"""Quarantine: neutralize detected files so they cannot execute.

Files are XOR-obfuscated (breaks signatures and PE headers, cannot run),
renamed to an opaque id and described by a JSON metadata file. Restore
reverses the transformation.
"""

from __future__ import annotations

import json
import os
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from aegis.config import QUARANTINE_DIR

XOR_KEY = 0xA7
# Byte-for-byte XOR as a translation table: bytes.translate() runs in C, where
# `bytes(b ^ KEY for b in chunk)` is a Python-level loop over every byte and
# caps out around 10 MB/s — slow enough to freeze the UI on a bulk quarantine.
_XOR_TABLE = bytes(byte ^ XOR_KEY for byte in range(256))


@dataclass
class QuarantineItem:
    item_id: str
    original_path: str
    detection: str
    sha256: str
    quarantined_at: str
    size: int


def _xor_transform(src: Path, dst: Path) -> None:
    with open(src, "rb") as fin, open(dst, "wb") as fout:
        while chunk := fin.read(1024 * 1024):
            fout.write(chunk.translate(_XOR_TABLE))


def _remove_quietly(path: Path) -> None:
    try:
        if path.exists():
            os.remove(path)
    except OSError:
        pass


def _free_path(target: Path) -> Path:
    """Never overwrite: `name` → `restored_name` → `restored_2_name` → …"""
    if not target.exists():
        return target
    candidate = target.with_name(f"restored_{target.name}")
    counter = 2
    while candidate.exists():
        candidate = target.with_name(f"restored_{counter}_{target.name}")
        counter += 1
    return candidate


class Quarantine:
    def __init__(self, root: Path = QUARANTINE_DIR) -> None:
        self._root = root
        self._root.mkdir(parents=True, exist_ok=True)

    def add(self, filepath: str, detection: str, sha256: str) -> QuarantineItem:
        src = Path(filepath)
        item_id = uuid.uuid4().hex
        blob = self._root / f"{item_id}.aqf"
        size = src.stat().st_size
        try:
            _xor_transform(src, blob)
            os.remove(src)
        except OSError:
            # A locked source (browser still holding the handle, read-only
            # attribute) or a partial write would otherwise leave an orphan
            # blob with no metadata — invisible in the UI, never cleaned up.
            _remove_quietly(blob)
            raise
        item = QuarantineItem(
            item_id=item_id,
            original_path=str(src),
            detection=detection,
            sha256=sha256,
            quarantined_at=datetime.now(timezone.utc).isoformat(),
            size=size,
        )
        meta = self._root / f"{item_id}.json"
        meta.write_text(
            json.dumps(item.__dict__, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        return item

    def list_items(self) -> list[QuarantineItem]:
        items = []
        for meta in sorted(self._root.glob("*.json")):
            try:
                data = json.loads(meta.read_text(encoding="utf-8"))
                items.append(QuarantineItem(**data))
            except (json.JSONDecodeError, TypeError, OSError):
                continue
        items.sort(key=lambda i: i.quarantined_at, reverse=True)
        return items

    def restore(
        self,
        item_id: str,
        to_path: str | None = None,
        before_write: Callable[[str], None] | None = None,
    ) -> str:
        """Restore the original file; returns the restored path.

        `before_write(final_path)` runs once the destination is decided and
        before a single byte lands there — the File Shield hooks in here to
        suppress the path, and the destination is *not* always the original
        one (an occupied path gets a `restored_` prefix).
        """
        item = self._get(item_id)
        blob = self._root / f"{item_id}.aqf"
        target = _free_path(Path(to_path or item.original_path))
        target.parent.mkdir(parents=True, exist_ok=True)
        if before_write is not None:
            before_write(str(target))
        try:
            _xor_transform(blob, target)
        except OSError:
            _remove_quietly(target)  # no half-restored executable left behind
            raise
        self._remove_files(item_id)
        return str(target)

    def delete(self, item_id: str) -> None:
        """Permanently delete the quarantined file."""
        self._get(item_id)  # raises if missing
        self._remove_files(item_id)

    def _get(self, item_id: str) -> QuarantineItem:
        meta = self._root / f"{item_id}.json"
        if not meta.exists():
            raise KeyError(f"Unknown quarantine item: {item_id}")
        return QuarantineItem(**json.loads(meta.read_text(encoding="utf-8")))

    def _remove_files(self, item_id: str) -> None:
        for suffix in (".aqf", ".json"):
            path = self._root / f"{item_id}{suffix}"
            if path.exists():
                os.remove(path)
