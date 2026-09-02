"""
DOM Phishing Heuristic Analyzer for SENTINEL Threat Gateway
Author: Anggota 3 (Scripter & Researcher)
Target: Anggota 1 (Pipeline Integrator)
"""

import re
import requests
from urllib.parse import urlparse
from bs4 import BeautifulSoup
from typing import Dict, Any

SUSPICIOUS_TLDS = [".xyz", ".top", ".club", ".icu", ".work", ".site", ".link", ".buzz"]
SUSPICIOUS_KEYWORDS = ["bca", "bri", "mandiri", "bni", "bpjs", "pln", "telkomsel", "undian", "login", "verifikasi", "rekening", "hadiah", "bansos"]

def analyze_url_heuristics(url: str, timeout: int = 4) -> Dict[str, Any]:
    """
    Menganalisis halaman web secara instan untuk mencari form pencuri data & indikator phishing.
    Biaya: $0 (Gratis & Cepat).
    """
    indicators = []
    has_password_field = False
    page_title = "Unknown"
    is_phishing_suspected = False

    parsed_url = urlparse(url)
    domain = parsed_url.netloc.lower()
    
    # 1. Cek TLD Mencurigakan
    for tld in SUSPICIOUS_TLDS:
        if domain.endswith(tld):
            indicators.append(f"Domain menggunakan TLD berisiko tinggi: {tld}")

    # 2. Cek Brand Impersonation pada Subdomain/Path
    found_brands = [kw for kw in SUSPICIOUS_KEYWORDS if kw in domain]
    if found_brands:
        indicators.append(f"Nama domain memuat kata kunci institusi/layanan: {', '.join(found_brands)}")

    # 3. Download DOM & Periksa Input Form
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
    }

    try:
        response = requests.get(url, headers=headers, timeout=timeout, allow_redirects=True)
        html_content = response.text
        soup = BeautifulSoup(html_content, "html.parser")

        if soup.title and soup.title.string:
            page_title = soup.title.string.strip()

        # Cek apakah ada input type="password"
        password_inputs = soup.find_all("input", {"type": re.compile(r"password", re.I)})
        if password_inputs:
            has_password_field = True
            indicators.append("Ditemukan formulir input kata sandi (Password Field).")

        # Cek apakah ada input nomor HP / OTP / Rekening
        tel_inputs = soup.find_all("input", {"type": re.compile(r"(tel|number)", re.I)})
        if tel_inputs and has_password_field:
            indicators.append("Ditemukan kombinasi input kredensial (Nomor/Akun + Password).")

        # Evaluasi Risiko
        if has_password_field and (found_brands or any(domain.endswith(tld) for tld in SUSPICIOUS_TLDS) or not parsed_url.scheme.startswith("https")):
            is_phishing_suspected = True

    except Exception as e:
        indicators.append(f"Gagal mengambil DOM halaman: {str(e)[:50]}")

    return {
        "target_url": url,
        "domain": domain,
        "page_title": page_title,
        "has_password_field": has_password_field,
        "is_phishing_suspected": is_phishing_suspected,
        "indicators": indicators,
        "risk_verdict": "PHISHING_RISK" if is_phishing_suspected else ("SUSPICIOUS" if indicators else "LOW_RISK")
    }
