"""Signature updates from the MalwareBazaar (abuse.ch) public hash feed."""

from __future__ import annotations

import io
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterable, Iterator

import requests

from aegis.config import Config
from aegis.core.hashdb import HashDB

RECENT_SHA256_URL = "https://bazaar.abuse.ch/export/txt/sha256/recent/"
FULL_SHA256_URL = "https://bazaar.abuse.ch/export/txt/sha256/full/"
TIMEOUT = 60
# The full export is ~1M lines; insert in slices so a single executemany does
# not hold one giant parameter list (and the DB lock) for the whole import.
BATCH_SIZE = 50_000
_HEX = frozenset("0123456789abcdefABCDEF")


@dataclass
class UpdateResult:
    ok: bool
    new_signatures: int = 0
    total_signatures: int = 0
    message: str = ""


def _hash_lines(text: str) -> Iterator[str]:
    for line in text.splitlines():
        line = line.strip().strip('"')
        if not line or line.startswith("#"):
            continue
        if len(line) == 64 and all(c in _HEX for c in line):
            yield line


def _feed_text(payload: bytes) -> Iterator[str]:
    """Yield the text of the feed.

    The recent feed is plain text; the *full* export is a ZIP archive holding
    a single .txt (spotted the hard way: parsing it as text found zero hashes
    and the UI blamed a missing Auth-Key). Sniff the magic, not the URL.
    """
    if payload.startswith(b"PK\x03\x04"):
        with zipfile.ZipFile(io.BytesIO(payload)) as archive:
            for name in archive.namelist():
                if name.lower().endswith(".txt"):
                    with archive.open(name) as member:
                        yield member.read().decode("utf-8", errors="replace")
        return
    yield payload.decode("utf-8", errors="replace")


def _batched(items: Iterable[str], size: int) -> Iterator[list[str]]:
    batch: list[str] = []
    for item in items:
        batch.append(item)
        if len(batch) >= size:
            yield batch
            batch = []
    if batch:
        yield batch


def update_signatures(config: Config, hashdb: HashDB, full: bool = False) -> UpdateResult:
    """Download the recent (last 48h) or full SHA-256 dump and merge into the DB."""
    url = FULL_SHA256_URL if full else RECENT_SHA256_URL
    headers = {"User-Agent": "AegisAV/1.0"}
    auth_key = config.get("abusech_auth_key", "")
    if auth_key:
        headers["Auth-Key"] = auth_key
    try:
        response = requests.get(url, headers=headers, timeout=TIMEOUT)
        response.raise_for_status()
        payload = response.content
    except requests.RequestException as exc:
        return UpdateResult(ok=False, message=f"Could not reach abuse.ch: {exc}")

    try:
        hashes = (h for text in _feed_text(payload) for h in _hash_lines(text))
        added = 0
        seen_any = False
        for batch in _batched(hashes, BATCH_SIZE):
            seen_any = True
            added += hashdb.add_many(
                [(h, "MalwareBazaar.Known", "malwarebazaar") for h in batch]
            )
    except zipfile.BadZipFile:
        return UpdateResult(
            ok=False, total_signatures=hashdb.count(),
            message="The feed archive is damaged. Please try again later.",
        )

    if not seen_any:
        return UpdateResult(
            ok=False,
            total_signatures=hashdb.count(),
            message="The feed returned no valid hashes (it may require an abuse.ch Auth-Key).",
        )

    config.set("last_update", datetime.now(timezone.utc).isoformat())
    return UpdateResult(
        ok=True,
        new_signatures=added,
        total_signatures=hashdb.count(),
        message=f"Added {added} new signatures.",
    )
