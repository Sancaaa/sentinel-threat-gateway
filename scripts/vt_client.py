"""
VirusTotal v3 Client for SENTINEL Threat Gateway
Author: Anggota 3 (API Researcher)
Target: Anggota 1 (Integration) & Anggota 2 (Testing)
"""

import os
import hashlib
import time
import requests
from typing import Dict, Any, Optional

VT_BASE_URL = "https://www.virustotal.com/api/v3"

def calculate_sha256(file_path_or_bytes) -> str:
    """Menghitung SHA-256 hash dari file atau bytes"""
    sha256 = hashlib.sha256()
    if isinstance(file_path_or_bytes, (bytes, bytearray)):
        sha256.update(file_path_or_bytes)
    else:
        with open(file_path_or_bytes, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                sha256.update(chunk)
    return sha256.hexdigest()

def check_file_hash_vt(sha256: str, api_key: Optional[str] = None) -> Dict[str, Any]:
    """
    Langkah 1: Cek Hash ke VirusTotal v3 (0 Byte Bandwidth, Instan)
    Returns dictionary hasil analisis atau None jika hash 404 (file baru).
    """
    api_key = api_key or os.getenv("VIRUSTOTAL_API_KEY", "")
    if not api_key:
        raise ValueError("VIRUSTOTAL_API_KEY tidak ditemukan di environment variable.")

    headers = {
        "x-apikey": api_key,
        "Accept": "application/json"
    }

    url = f"{VT_BASE_URL}/files/{sha256}"
    response = requests.get(url, headers=headers, timeout=10)

    if response.status_code == 200:
        res_data = response.json().get("data", {})
        attributes = res_data.get("attributes", {})
        stats = attributes.get("last_analysis_stats", {})
        results = attributes.get("last_analysis_results", {})

        malicious_names = []
        for engine, report in results.items():
            if report.get("category") == "malicious" and report.get("result"):
                malicious_names.append(f"{engine}: {report.get('result')}")

        return {
            "found": True,
            "sha256": sha256,
            "positives": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "total_engines": sum(stats.values()),
            "top_malware_names": malicious_names[:5],
            "type_description": attributes.get("type_description", "Unknown")
        }
    elif response.status_code == 404:
        return {
            "found": False,
            "sha256": sha256,
            "message": "File belum pernah diindeks oleh VirusTotal."
        }
    else:
        response.raise_for_status()

def upload_and_scan_file_vt(file_path: str, api_key: Optional[str] = None) -> Dict[str, Any]:
    """
    Langkah 2 (Fallback): Upload fisik file biner ke VirusTotal jika Hash 404
    """
    api_key = api_key or os.getenv("VIRUSTOTAL_API_KEY", "")
    headers = {"x-apikey": api_key}
    
    with open(file_path, "rb") as f:
        files = {"file": (os.path.basename(file_path), f)}
        response = requests.post(f"{VT_BASE_URL}/files", headers=headers, files=files, timeout=30)
    
    response.raise_for_status()
    analysis_data = response.json().get("data", {})
    return analysis_data
