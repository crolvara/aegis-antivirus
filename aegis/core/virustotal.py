"""VirusTotal v3 lookup by file hash (requires a free API key)."""

from __future__ import annotations

from dataclasses import dataclass

import requests

API_URL = "https://www.virustotal.com/api/v3/files/{sha256}"
TIMEOUT = 30


@dataclass
class VTResult:
    ok: bool
    known: bool = False
    malicious: int = 0
    suspicious: int = 0
    harmless: int = 0
    undetected: int = 0
    label: str = ""
    message: str = ""


def check_hash(api_key: str, sha256: str) -> VTResult:
    if not api_key:
        return VTResult(ok=False, message="No VirusTotal API key is set (see Settings).")
    try:
        response = requests.get(
            API_URL.format(sha256=sha256),
            headers={"x-apikey": api_key},
            timeout=TIMEOUT,
        )
    except requests.RequestException as exc:
        return VTResult(ok=False, message=f"Could not reach VirusTotal: {exc}")

    if response.status_code == 404:
        return VTResult(ok=True, known=False, message="VirusTotal does not know this file.")
    if response.status_code == 401:
        return VTResult(ok=False, message="Invalid VirusTotal API key.")
    if response.status_code == 429:
        return VTResult(ok=False, message="VirusTotal API rate limit reached (the free tier allows 4 requests/min).")
    if not response.ok:
        return VTResult(ok=False, message=f"VirusTotal returned HTTP {response.status_code}.")

    try:
        body = response.json()
    except ValueError:  # captive portal / proxy page instead of JSON
        return VTResult(ok=False, message="VirusTotal returned an unreadable response.")
    if not isinstance(body, dict):
        return VTResult(ok=False, message="VirusTotal returned an unexpected response.")
    attrs = body.get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})
    label = attrs.get("popular_threat_classification", {}).get("suggested_threat_label", "")
    return VTResult(
        ok=True,
        known=True,
        malicious=stats.get("malicious", 0),
        suspicious=stats.get("suspicious", 0),
        harmless=stats.get("harmless", 0),
        undetected=stats.get("undetected", 0),
        label=label,
        message="",
    )
