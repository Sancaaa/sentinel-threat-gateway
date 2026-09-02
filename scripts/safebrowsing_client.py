"""
Google Safe Browsing v4 Client for SENTINEL Threat Gateway
Author: Anggota 3 (API Researcher)
"""

import os
import requests
from typing import Dict, Any, List, Optional

GSB_URL = "https://safebrowsing.googleapis.com/v4/threatMatches:find"

def check_url_safebrowsing(url_to_check: str, api_key: Optional[str] = None) -> Dict[str, Any]:
    """
    Memeriksa reputasi URL menggunakan Google Safe Browsing API v4
    """
    api_key = api_key or os.getenv("GOOGLE_SAFEBROWSING_API_KEY", "")
    if not api_key:
        return {"status": "SKIPPED", "reason": "No GSB API Key configured"}

    payload = {
        "client": {
            "clientId": "sentinel-threat-gateway",
            "clientVersion": "1.0.0"
        },
        "threatInfo": {
            "threatTypes": [
                "MALWARE", 
                "SOCIAL_ENGINEERING", 
                "UNWANTED_SOFTWARE", 
                "POTENTIALLY_HARMFUL_APPLICATION"
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url_to_check}]
        }
    }

    try:
        response = requests.post(f"{GSB_URL}?key={api_key}", json=payload, timeout=5)
        response.raise_for_status()
        data = response.json()

        matches = data.get("matches", [])
        if matches:
            threat_type = matches[0].get("threatType", "UNKNOWN")
            return {
                "is_threat": True,
                "threat_type": threat_type,
                "details": f"Terdeteksi sebagai {threat_type} oleh Google Safe Browsing."
            }
        else:
            return {
                "is_threat": False,
                "threat_type": "CLEAN",
                "details": "Tidak ditemukan ancaman pada Google Safe Browsing."
            }
    except Exception as e:
        return {"status": "ERROR", "error": str(e)}
