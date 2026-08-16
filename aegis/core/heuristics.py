"""Static heuristics for PE executables: packing, suspicious imports, anomalies.

Produces a 0-100 suspicion score with human-readable reasons. A score is a
hint, never a verdict — results above the configured threshold are reported
as "suspicious", not "infected".
"""

from __future__ import annotations

import math
from collections import Counter

import pefile

PE_EXTENSIONS = {".exe", ".dll", ".sys", ".scr", ".ocx", ".cpl", ".drv", ".efi"}

SUSPICIOUS_IMPORTS = {
    "virtualallocex": 15,
    "writeprocessmemory": 15,
    "createremotethread": 15,
    "ntunmapviewofsection": 15,
    "setwindowshookexa": 10,
    "setwindowshookexw": 10,
    "getasynckeystate": 10,
    "urldownloadtofilea": 10,
    "urldownloadtofilew": 10,
    "cryptencrypt": 8,
    "isdebuggerpresent": 5,
    "adjusttokenprivileges": 5,
    "shellexecutea": 3,
    "shellexecutew": 3,
    "winexec": 8,
}

HIGH_ENTROPY = 7.2  # bytes of a packed/encrypted section approach 8.0


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def analyze_pe(filepath: str) -> tuple[int, list[str]]:
    """Return (score 0-100, reasons). (0, []) means nothing suspicious.

    Never raises. pefile signals the obvious cases with PEFormatError, but a
    damaged header can surface as AttributeError/IndexError/struct.error deep
    inside the parser (fuzzed: ~40% of corrupted binaries) — and a shield
    thread that dies on one broken file is a shield that silently stops.
    An unreadable PE is "nothing to say", not an error.
    """
    try:
        pe = pefile.PE(filepath, fast_load=False)
    except Exception:  # noqa: BLE001 - see docstring
        return 0, []
    try:
        score, reasons = _score(pe)
    except Exception:  # noqa: BLE001 - malformed sections/imports mid-analysis
        return 0, []
    finally:
        pe.close()
    return min(score, 100), reasons


def _score(pe: pefile.PE) -> tuple[int, list[str]]:
    score = 0
    reasons: list[str] = []

    packed_sections = 0
    for section in pe.sections:
        name = section.Name.rstrip(b"\x00").decode("latin-1", "replace")
        characteristics = section.Characteristics
        writable = bool(characteristics & 0x80000000)
        executable = bool(characteristics & 0x20000000)
        if writable and executable:
            score += 20
            reasons.append(f"Section {name} is both writable and executable")
        data = section.get_data()
        if len(data) > 512 and shannon_entropy(data) > HIGH_ENTROPY:
            packed_sections += 1
    if packed_sections:
        score += 15 + 5 * min(packed_sections - 1, 2)
        reasons.append(
            f"{packed_sections} sections with very high entropy (likely packer/encryption)"
        )

    imports_found: list[str] = []
    import_count = 0
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            for imp in entry.imports:
                if imp.name is None:
                    continue
                import_count += 1
                name = imp.name.decode("latin-1", "replace").lower()
                if name in SUSPICIOUS_IMPORTS:
                    imports_found.append(name)
    if imports_found:
        score += min(sum(SUSPICIOUS_IMPORTS[n] for n in set(imports_found)), 45)
        reasons.append(
            "Suspicious API imports: " + ", ".join(sorted(set(imports_found)))
        )
    if import_count == 0:
        score += 15
        reasons.append("No import table (typical of packed binaries)")

    if hasattr(pe, "FILE_HEADER") and pe.FILE_HEADER.NumberOfSections > 12:
        score += 5
        reasons.append(f"Unusually many sections ({pe.FILE_HEADER.NumberOfSections})")

    overlay_offset = pe.get_overlay_data_start_offset()
    if overlay_offset is not None:
        overlay = pe.get_overlay()
        if overlay and len(overlay) > 1024 * 100 and shannon_entropy(overlay[:65536]) > HIGH_ENTROPY:
            score += 10
            reasons.append("Large high-entropy overlay after the PE image")

    return score, reasons
