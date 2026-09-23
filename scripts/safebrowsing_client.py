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
        # Kunci dikirim lewat HEADER, bukan query string.
        #
        # Sebelumnya: f"{GSB_URL}?key={api_key}". `requests` menyertakan URL
        # lengkap di dalam teks exception-nya, sehingga setiap kegagalan
        # menghasilkan pesan berisi kunci API. Pesan itu dikembalikan sebagai
        # {"error": str(e)}, lalu ikut dikirim ke LLM sebagai output tool dan
        # tersimpan di agent_trace — artinya kunci Google bocor ke penyedia LLM
        # pihak ketiga. Header tidak pernah muncul di teks exception.
        response = requests.post(
            GSB_URL,
            json=payload,
            headers={"X-Goog-Api-Key": api_key},
            timeout=5,
        )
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
        # Pertahanan berlapis: meskipun kunci sudah tidak ada di URL, tetap
        # bersihkan nilainya dari pesan error. Pesan ini mengalir ke
        # agent_trace dan ke LLM, jadi satu kebocoran di sini langsung berarti
        # kunci terkirim ke pihak ketiga.
        pesan = str(e)
        if api_key:
            pesan = pesan.replace(api_key, "***")

        # Sertakan status code kalau ada — inilah yang membedakan "kunci
        # ditolak" dari "jaringan mati", dan sebelumnya informasi itu hilang.
        status = getattr(getattr(e, "response", None), "status_code", None)
        if status:
            return {"status": "ERROR", "http_status": status, "error": pesan}
        return {"status": "ERROR", "error": pesan}
