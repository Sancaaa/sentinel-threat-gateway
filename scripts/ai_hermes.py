import os
import json
import requests
from bs4 import BeautifulSoup
from openai import OpenAI

# Prompt sesuai dokumen HERMES_PROMPT_ENGINEERING.md
SYSTEM_PROMPT = """Anda adalah "HERMES" - Modul Intelijen & Respon Darurat dari SENTINEL Threat Gateway.
Tugas utama Anda adalah menerima laporan analisis teknis keamanan (dalam format JSON) dan merangkai pesan peringatan/laporan verifikasi keamanan untuk pengguna WhatsApp/Telegram dalam Bahasa Indonesia.

ATURAN KETAT (CRITICAL RULES):
1. FAKTA HANYA DARI JSON: Jangan pernah mengarang data, CVE palsu, atau hasil deteksi antivirus yang tidak ada di payload input.
2. TONE & GAYA BAHASA:
   - Jika RISIKO TINGGI/KRITIS: Gunakan nada tegas, darurat, waspada, namun tetap sopan dan profesional.
   - Jika AMAN: Berikan konfirmasi yang menenangkan dan edukatif.
3. STRUKTUR PESAN WAJIB MENGIKUTI FORMAT INI:
   - [BARIS 1]: Header Badge Status & Tingkat Risiko (Contoh: 🚨 *SENTINEL ALERT: ANCAMAN TINGGI TERDETEKSI* atau ✅ *SENTINEL SCAN: FILE AMAN*)
   - [PARAGRAF 1]: Kutipan Pesan Asli. Wajib mencetak UTUH isi dari `context.sender` (nama pengirim dan nama grup) beserta `context.message` dari JSON. (Contoh: Pesan dari *NamaPengirim di Grup X*: _"Isi pesan asli"_)
   - [PARAGRAF 2]: Ringkasan Situasi (Maksimal 2 kalimat sederhana untuk orang awam).
   - [PARAGRAF 3]: 🔍 *Temuan Teknis:* (2-3 poin ringkas berisi bukti konkret dari JSON).
   - [PARAGRAF 4]: 🛡️ *Tindakan yang Harus Dilakukan:* (Daftar langkah aksi cepat).
4. Gunakan format Markdown WhatsApp/Telegram (*bold*, _italic_).
"""

# --- Kredensial API (diambil dari environment variables) ---
# API Utama: Panitia
PANITIA_API_KEY = os.getenv("PANITIA_API_KEY", "")
PANITIA_BASE_URL = os.getenv("PANITIA_BASE_URL", "https://9router.jcamp.io/v1")
PANITIA_MODEL = os.getenv("PANITIA_MODEL", "oc/hy3-free")

# API Cadangan: DeepSeek
DEEPSEEK_API_KEY = os.getenv("DEEPSEEK_API_KEY", "")
DEEPSEEK_BASE_URL = os.getenv("DEEPSEEK_BASE_URL", "https://api.deepseek.com")
DEEPSEEK_MODEL = os.getenv("DEEPSEEK_MODEL", "deepseek-chat")


# --- Fungsi Helper: OSINT Web Scraping via DuckDuckGo ---
def perform_osint_search(query: str) -> str:
    """
    Melakukan pencarian OSINT via DuckDuckGo HTML untuk mendapatkan
    konteks ancaman real-time dari internet.

    Args:
        query: Kata kunci pencarian (misal: nama malware, CVE, dsb).

    Returns:
        str: Gabungan snippet hasil pencarian (maks 3), atau pesan fallback jika gagal.
    """
    try:
        print(f"      [OSINT] Mencari informasi publik untuk: \"{query}\"")
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                          "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
        }
        url = f"https://html.duckduckgo.com/html/?q={query}"
        response = requests.get(url, headers=headers, timeout=5)
        response.raise_for_status()

        soup = BeautifulSoup(response.text, "html.parser")
        snippets = soup.find_all("a", class_="result__snippet", limit=3)

        if not snippets:
            print("      [OSINT] Tidak ditemukan snippet hasil pencarian.")
            return "Informasi publik tidak tersedia."

        results = []
        for i, snippet in enumerate(snippets, 1):
            text = snippet.get_text(strip=True)
            if text:
                results.append(f"  {i}. {text}")

        if not results:
            return "Informasi publik tidak tersedia."

        osint_text = "\n".join(results)
        print(f"      [OSINT] ✅ Berhasil mengambil {len(results)} snippet dari DuckDuckGo.")
        return osint_text

    except requests.exceptions.Timeout:
        print("      [OSINT] ⚠️ Timeout saat mengakses DuckDuckGo (>5 detik).")
        return "Informasi publik tidak tersedia (timeout)."
    except Exception as e:
        print(f"      [OSINT] ⚠️ Gagal melakukan pencarian OSINT: {e}")
        return "Informasi publik tidak tersedia."


def _extract_threat_keywords(scan_result_json: dict) -> str:
    """
    Mengekstrak keyword ancaman dari scan_result_json untuk pencarian OSINT.

    Strategi ekstraksi (berurutan berdasarkan prioritas):
      1. Nama malware dari VirusTotal (top_malware_names).
      2. Tipe ancaman dari Google Safe Browsing / DOM heuristics.
      3. Nama file + kata "malware" sebagai fallback.

    Args:
        scan_result_json: Dict hasil scan dari pipeline utama.

    Returns:
        str: Keyword pencarian, atau string kosong jika tidak ada ancaman.
    """
    try:
        risk_level = scan_result_json.get("risk_level", "SAFE")
        if risk_level == "SAFE":
            return ""  # Tidak perlu OSINT untuk file aman

        threat_findings = scan_result_json.get("threat_findings", {})
        keywords = []

        # Prioritas 1: Nama malware dari VirusTotal
        vt_data = threat_findings.get("virustotal", {})
        malware_names = vt_data.get("top_malware_names", [])
        if malware_names:
            # Ambil nama malware pertama (paling representatif)
            keywords.append(malware_names[0])

        # Prioritas 2: Tipe ancaman dari URL analysis / DOM heuristics
        url_analysis = threat_findings.get("url_analysis", [])
        for url_entry in url_analysis:
            sb = url_entry.get("safe_browsing", {})
            if sb.get("is_threat"):
                threat_type = sb.get("threat_type", "")
                if threat_type:
                    keywords.append(threat_type.replace("_", " ").lower())

            heuristics = url_entry.get("heuristics", {})
            if heuristics.get("is_phishing_suspected"):
                domain = heuristics.get("domain", "")
                if domain:
                    keywords.append(f"phishing {domain}")

        # Prioritas 3: Fallback ke nama file
        if not keywords:
            filename = scan_result_json.get("filename", "")
            if filename:
                keywords.append(f"{filename} malware virus")

        if not keywords:
            return ""

        # Gabungkan keyword unik, batasi panjang agar query tidak terlalu besar
        search_query = " ".join(keywords[:2]) + " cybersecurity threat"
        return search_query

    except Exception as e:
        print(f"      [OSINT] ⚠️ Gagal mengekstrak keyword: {e}")
        return ""


def generate_hermes_alert(scan_result_json: dict = None, chat_history: list = None) -> str:
    """
    Menghasilkan pesan peringatan keamanan menggunakan AI.

    Strategi Failover:
      1. Coba API Panitia (timeout 15 detik).
      2. Jika gagal/timeout, otomatis beralih ke API DeepSeek.

    Args:
        scan_result_json: Hasil scan dalam format dict (untuk mode alert standar).
        chat_history: Riwayat percakapan dalam format list of dicts (untuk mode chat interaktif).

    Returns:
        str: Pesan peringatan atau respons AI.
    """

    # --- Rakit daftar messages berdasarkan input yang tersedia ---
    if chat_history:
        # Mode Chat Interaktif (persiapan Prioritas 3)
        # chat_history diharapkan berformat: [{"role": "user", "content": "..."}, ...]
        messages = [{"role": "system", "content": SYSTEM_PROMPT}] + chat_history
        print(f"      [Hermes] Mode Chat Interaktif: {len(chat_history)} pesan dalam riwayat.")
    elif scan_result_json:
        # Mode Alert Standar (alur utama saat ini)
        print(f"      [Hermes] Mode Alert Standar: Menyusun prompt dari scan result...")

        # --- OSINT Enrichment: Cari konteks ancaman dari internet ---
        osint_section = ""
        threat_keyword = _extract_threat_keywords(scan_result_json)
        if threat_keyword:
            osint_data = perform_osint_search(threat_keyword)
            osint_section = (
                f"\n\n[🔍 DATA INTELIJEN OSINT DARI INTERNET]:\n"
                f"Berikut adalah informasi terbaru dari web mengenai ancaman ini:\n"
                f"{osint_data}\n\n"
                f"Instruksi Tambahan: Gunakan informasi OSINT di atas untuk memperkaya "
                f"penjelasan teknis (Paragraf 3) di laporan Anda agar lebih akurat dan faktual."
            )
        else:
            print(f"      [OSINT] Tidak ada keyword ancaman — OSINT dilewati (file kemungkinan aman).")

        user_prompt = (
            f"Buatkan pesan peringatan keamanan berdasarkan laporan JSON berikut:\n\n"
            f"{json.dumps(scan_result_json, indent=2)}"
            f"{osint_section}"
        )
        messages = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_prompt}
        ]
    else:
        return "⚠️ [Hermes] Tidak ada data untuk diproses (scan_result_json dan chat_history kosong)."

    # --- Cek apakah ada API key yang tersedia sama sekali ---
    if not PANITIA_API_KEY and not DEEPSEEK_API_KEY:
        return f"🚨 [MOCK AI - No API Key]\n\n{json.dumps(scan_result_json, indent=2) if scan_result_json else '(chat mode, no scan data)'}"

    # --- Blok TRY-EXCEPT: Sistem Failover ---
    try:
        # === PRIORITAS 1: API Panitia ===
        if not PANITIA_API_KEY:
            raise ValueError("[SKIP] PANITIA_API_KEY tidak ditemukan, langsung failover ke DeepSeek.")

        print(f"      [Hermes] Menghubungi API Panitia ({PANITIA_MODEL})...")
        client_panitia = OpenAI(
            api_key=PANITIA_API_KEY,
            base_url=PANITIA_BASE_URL,
            timeout=15  # Timeout 15 detik agar tidak hang
        )

        response = client_panitia.chat.completions.create(
            model=PANITIA_MODEL,
            messages=messages,
            max_tokens=500,
            temperature=0.2
        )
        print(f"      [Hermes] ✅ Respons berhasil diterima dari API Panitia.")
        return response.choices[0].message.content.strip()

    except Exception as e_panitia:
        # === FAILOVER: API DeepSeek ===
        print(f"      [FAILOVER] Server Panitia mati/sibuk, beralih ke DeepSeek! (Alasan: {e_panitia})")

        try:
            if not DEEPSEEK_API_KEY:
                return f"🚨 SENTINEL ALERT: Kedua API tidak tersedia! Panitia: {e_panitia} | DeepSeek: API key tidak ditemukan."

            print(f"      [Hermes] Menghubungi API DeepSeek ({DEEPSEEK_MODEL})...")
            client_deepseek = OpenAI(
                api_key=DEEPSEEK_API_KEY,
                base_url=DEEPSEEK_BASE_URL,
                timeout=30  # DeepSeek diberi waktu lebih lama sebagai cadangan
            )

            response = client_deepseek.chat.completions.create(
                model=DEEPSEEK_MODEL,
                messages=messages,
                max_tokens=500,
                temperature=0.2
            )
            print(f"      [Hermes] ✅ Respons berhasil diterima dari API DeepSeek (Failover).")
            return response.choices[0].message.content.strip()

        except Exception as e_deepseek:
            return f"🚨 SENTINEL ALERT: Sistem AI mengalami gangguan total! Panitia: {e_panitia} | DeepSeek: {e_deepseek}"
