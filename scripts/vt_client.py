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

def _pesan_kegagalan(status_code: Optional[int], teks: str = "") -> str:
    """
    Terjemahkan status HTTP VirusTotal menjadi sebab yang bisa ditindaklanjuti.

    Sebelumnya ketiga keadaan ini tidak bisa dibedakan di log: key salah, kuota
    habis, dan VirusTotal sedang mati semuanya berakhir sebagai teks exception
    mentah — atau, lebih buruk, sebagai crash yang membatalkan seluruh analisis.
    """
    sebab = {
        401: "API key VirusTotal ditolak — periksa VIRUSTOTAL_API_KEY di .env",
        403: "API key tidak punya izin untuk endpoint ini (kemungkinan paket gratis)",
        404: "Endpoint tidak ditemukan",
        429: "Kuota API VirusTotal habis — tunggu, atau pakai hash yang sudah dikenal",
        500: "VirusTotal sedang bermasalah di sisi mereka",
        502: "VirusTotal sedang bermasalah di sisi mereka",
        503: "VirusTotal sedang bermasalah di sisi mereka",
    }.get(status_code)
    if sebab is None:
        sebab = f"VirusTotal membalas HTTP {status_code}"
    if teks:
        sebab = f"{sebab} — {teks[:160]}"
    return sebab


def check_file_hash_vt(sha256: str, api_key: Optional[str] = None) -> Dict[str, Any]:
    """
    Langkah 1: Cek Hash ke VirusTotal v3 (0 Byte Bandwidth, Instan).

    Tidak pernah melempar exception. Kegagalan dikembalikan sebagai
    `{"status": "ERROR", ...}` dengan `found` tidak diset, supaya pemanggil
    tidak salah membacanya sebagai "file belum diindeks" (yang akan memicu
    upload — dan membakar kuota — padahal pemeriksaannya yang gagal).

    Tiga keadaan dibedakan tegas:
      - `found: True`  -> hash dikenal, ada hasil pemindaian
      - `found: False` -> hash BELUM PERNAH diindeks (bukan kegagalan)
      - `status: ERROR`/`SKIPPED` -> TIDAK DIPERIKSA; jangan simpulkan apa pun
    """
    api_key = api_key or os.getenv("VIRUSTOTAL_API_KEY", "")
    if not api_key:
        return {
            "status": "SKIPPED",
            "checked": False,
            "error": "VIRUSTOTAL_API_KEY tidak diset — hash tidak diperiksa.",
        }

    headers = {
        "x-apikey": api_key,
        "Accept": "application/json"
    }

    url = f"{VT_BASE_URL}/files/{sha256}"
    try:
        response = requests.get(url, headers=headers, timeout=10)
    except Exception as e:
        pesan = str(e)
        # Pertahanan berlapis: kunci dikirim lewat header, jadi URL tidak
        # memuatnya — tetapi kalau suatu saat berubah, jangan sampai bocor.
        if api_key:
            pesan = pesan.replace(api_key, "***")
        return {"status": "ERROR", "checked": False,
                "error": f"VirusTotal tidak bisa dihubungi — {pesan[:200]}"}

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
            "checked": True,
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
            "checked": True,
            "sha256": sha256,
            "message": "File belum pernah diindeks oleh VirusTotal."
        }

    return {
        "status": "ERROR",
        "checked": False,
        "http_status": response.status_code,
        "error": _pesan_kegagalan(response.status_code),
    }

def upload_and_scan_file_vt(file_path: str, api_key: Optional[str] = None) -> Dict[str, Any]:
    """
    Langkah 2 (Fallback): Upload fisik file biner ke VirusTotal jika Hash 404.

    Sama seperti check_file_hash_vt: tidak melempar. Upload memakan kuota, jadi
    kegagalannya justru paling penting untuk dilaporkan — bukan dibiarkan
    membatalkan seluruh analisis.
    """
    api_key = api_key or os.getenv("VIRUSTOTAL_API_KEY", "")
    if not api_key:
        return {
            "status": "SKIPPED",
            "checked": False,
            "error": "VIRUSTOTAL_API_KEY tidak diset — file tidak diunggah.",
        }

    headers = {"x-apikey": api_key}

    try:
        with open(file_path, "rb") as f:
            files = {"file": (os.path.basename(file_path), f)}
            response = requests.post(f"{VT_BASE_URL}/files", headers=headers,
                                     files=files, timeout=30)
    except Exception as e:
        pesan = str(e)
        if api_key:
            pesan = pesan.replace(api_key, "***")
        return {"status": "ERROR", "checked": False,
                "error": f"Upload ke VirusTotal gagal — {pesan[:200]}"}

    if response.status_code in (200, 201):
        analysis_data = response.json().get("data", {})
        # ⚠️  `checked` HARUS False di sini.
        #
        # Respons unggah hanya TANDA TERIMA (`{"id": ..., "type": "analysis"}`),
        # bukan hasil pindai. Dulu nilainya `checked: True`, dan main.py membaca
        # `positives` yang tidak ada sebagai 0 — lalu mencetak "VirusTotal:
        # bersih di semua mesin" untuk berkas yang BELUM dianalisis. Akibatnya
        # APK berbahaya yang masih baru (belum dikenal VT), modus paling umum,
        # justru yang paling mungkin lolos.
        #
        # Hasil sebenarnya diambil lewat `get_analysis_vt(analysis_id)`.
        return {"status": "SUCCESS", "checked": False, "pending": True,
                "analysis_id": analysis_data.get("id"), **analysis_data}

    return {
        "status": "ERROR",
        "checked": False,
        "http_status": response.status_code,
        "error": _pesan_kegagalan(response.status_code),
    }


def get_analysis_vt(analysis_id: str, api_key: Optional[str] = None) -> Dict[str, Any]:
    """
    Ambil hasil analisis dari unggahan sebelumnya. Tiga keadaan, sama seperti
    fungsi lain di berkas ini, dan TIDAK PERNAH melempar:

      checked=True,  completed=True   -> hasil final: `positives`, `suspicious`
      checked=True,  completed=False  -> masih antre/berjalan di VirusTotal
      checked=False                   -> TIDAK bisa diperiksa (key/kuota/jaringan)
    """
    api_key = api_key or os.getenv("VIRUSTOTAL_API_KEY", "")
    if not api_key:
        return {"status": "SKIPPED", "checked": False,
                "error": "VIRUSTOTAL_API_KEY tidak diset."}
    if not analysis_id:
        return {"status": "ERROR", "checked": False, "error": "analysis_id kosong"}

    try:
        response = requests.get(f"{VT_BASE_URL}/analyses/{analysis_id}",
                                headers={"x-apikey": api_key, "Accept": "application/json"},
                                timeout=10)
    except Exception as e:
        pesan = str(e).replace(api_key, "***")
        return {"status": "ERROR", "checked": False,
                "error": f"VirusTotal tidak bisa dihubungi — {pesan[:200]}"}

    if response.status_code != 200:
        return {"status": "ERROR", "checked": False,
                "http_status": response.status_code,
                "error": _pesan_kegagalan(response.status_code)}

    attr = (response.json().get("data") or {}).get("attributes") or {}
    stats = attr.get("stats") or {}
    selesai = attr.get("status") == "completed"
    hasil = {"status": "SUCCESS", "checked": True, "completed": selesai}
    if selesai:
        hasil["positives"] = int(stats.get("malicious", 0) or 0)
        hasil["suspicious"] = int(stats.get("suspicious", 0) or 0)
    return hasil
