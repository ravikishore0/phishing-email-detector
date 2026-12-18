"""Optional VirusTotal lookup, using the current v3 API.

The original guide sent a v3-style key header to the old v2 address, which
does not work. v3 looks a URL up by its base64 id:
    GET https://www.virustotal.com/api/v3/urls/{id}
    header  x-apikey: <your key>

The free public API allows 4 lookups a minute and 500 a day, so we only look
up a few links per email.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass

import requests

VT_URL = "https://www.virustotal.com/api/v3/urls/{}"


@dataclass
class VTResult:
    url: str
    status: str  # "malicious", "suspicious", "clean", "unknown", "error"
    malicious: int = 0
    suspicious: int = 0
    harmless: int = 0
    detail: str = ""


def url_id(url: str) -> str:
    return base64.urlsafe_b64encode(url.encode()).decode().strip("=")


def check_url(url: str, api_key: str, timeout: float = 15) -> VTResult:
    try:
        resp = requests.get(VT_URL.format(url_id(url)), headers={"x-apikey": api_key}, timeout=timeout)
    except requests.RequestException as exc:
        return VTResult(url, "error", detail=f"Could not reach VirusTotal: {exc.__class__.__name__}")

    if resp.status_code == 404:
        return VTResult(url, "unknown", detail="VirusTotal has never scanned this link.")
    if resp.status_code == 401:
        return VTResult(url, "error", detail="VirusTotal rejected the API key.")
    if resp.status_code == 429:
        return VTResult(url, "error", detail="VirusTotal rate limit hit (free keys allow 4 lookups a minute).")
    if not resp.ok:
        return VTResult(url, "error", detail=f"VirusTotal answered HTTP {resp.status_code}.")

    stats = resp.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
    mal, sus, harm = stats.get("malicious", 0), stats.get("suspicious", 0), stats.get("harmless", 0)
    status = "malicious" if mal > 0 else "suspicious" if sus > 0 else "clean"
    return VTResult(url, status, mal, sus, harm, f"{mal} engines say malicious, {sus} suspicious, {harm} harmless.")
