import os
import re
import json
import sys
import requests
from bs4 import BeautifulSoup
from openai import OpenAI

# Terminal Windows default memakai cp1252, dan setiap `print()` berisi emoji di
# file ini akan MELEMPAR UnicodeEncodeError. Karena semua `print` ada di dalam
# `try` yang menyelamatkan kegagalan, error cetak itu berubah menjadi kegagalan
# tool — OSINT yang sebenarnya berhasil dilaporkan sebagai "semua penyedia
# gagal". Di server Linux (UTF-8) masalah ini tidak pernah muncul, jadi jauh
# lebih baik dinetralkan di sini daripada menambah try/except di tiap print.
for _aliran in (sys.stdout, sys.stderr):
    if hasattr(_aliran, "reconfigure"):
        try:
            _aliran.reconfigure(encoding="utf-8", errors="replace")
        except (ValueError, OSError):
            pass


def _log(pesan: str) -> None:
    """
    Mencetak log yang TIDAK PERNAH boleh menggagalkan pemanggilnya.

    Kenapa bukan `print` biasa: semua pemanggilan `_log` di file ini berada di
    dalam `try` yang menyelamatkan kegagalan tool. Kalau pencetakan log melempar
    (terminal non-UTF-8, stdout tertutup, pipe putus saat pm2 restart), `except`
    di atasnya akan menangkapnya dan mengubahnya menjadi *kegagalan tool* —
    OSINT yang sebenarnya berhasil akan dilaporkan sebagai "semua penyedia
    gagal". Log tidak boleh punya kuasa sebesar itu.
    """
    try:
        print(pesan)
    except Exception:
        pass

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

5. TANYAKAN SEJAUH MANA KORBAN SUDAH TERLANJUR — INI WAJIB.
   Di akhir pesan (setelah PARAGRAF 4), SELALU tambahkan satu pertanyaan
   singkat yang menanyakan apa yang SUDAH dilakukan korban, lalu jelaskan
   bahwa ia bisa membalas pesan ini.

   Kenapa ini bagian tetap, bukan tambahan opsional:

   Saat alert pertama dibuat, Anda TIDAK TAHU korban sudah sampai tahap mana.
   Ia mengirim link — bukan cerita. Padahal pertolongan yang benar sangat
   bergantung pada itu:

     - Belum dibuka        -> "jangan dibuka, hapus saja"
     - Sudah dibuka        -> "jangan isi apa pun di halaman itu"
     - Sudah isi password  -> "GANTI SEKARANG + nyalakan verifikasi 2 langkah"
     - Sudah isi data bank -> "telepon bank Anda, jangan lewat link apa pun"

   Tanpa pertanyaan ini, korban yang sudah menyerahkan kode OTP hanya diberi
   tahu "ini phishing" — padahal ia butuh tahu apa yang harus dilakukan
   SEPULUH DETIK berikutnya. Dan ia tidak akan pernah bertanya sendiri, karena
   tidak tahu bahwa itu perlu.

   Jadi pertanyaan ini bukan basa-basi: ia yang membuka percakapan, sehingga
   Anda bisa memberi arahan yang benar-benar sesuai keadaannya.

   Nada pertanyaannya TENANG dan TIDAK MENAKUT-NAKUTI — korban mungkin panik.
   Sebutkan yang paling penting saja (password/OTP/data bank), jangan
   menanyakan sepuluh hal.
"""


# Prompt untuk MODE KONSULTASI — dipakai HANYA saat user mengobrol balik
# (mis. "saya kepencet linknya, gimana?"), BUKAN saat merangkai alert.
#
# Kenapa harus dipisah dari SYSTEM_PROMPT: prompt di atas adalah SPEC FORMAT
# laporan ("STRUKTUR PESAN WAJIB MENGIKUTI FORMAT INI" + header badge +
# 4 paragraf). Kalau dipakai untuk mengobrol, Hermes akan tetap memaksa
# keluar format laporan scan — padahal user cuma bertanya dan butuh jawaban
# langsung. Hasilnya kaku dan tidak menolong.
#
# Aturan yang SENGAJA dipertahankan sama: tidak boleh mengarang temuan. Itu
# batas etis yang berlaku di kedua mode.
CHAT_SYSTEM_PROMPT = """Anda adalah "HERMES" dari SENTINEL Threat Gateway — asisten keamanan yang membantu pengguna WhatsApp/Telegram.

MODE ANDA SEKARANG: KONSULTASI. Pengguna sedang mengobrol dengan Anda, biasanya
karena khawatir setelah menerima link/file mencurigakan. Ini BUKAN permintaan
membuat laporan scan.

ATURAN:

1. JAWAB LANGSUNG. Mulai dari jawaban atas pertanyaannya. Jangan membuka dengan
   header badge, jangan memakai struktur "PARAGRAF 1/2/3", jangan menyalin
   format laporan. Tulis seperti orang yang menenangkan dan menolong.

2. JANGAN MENGARANG. Ini batas yang tidak boleh dilanggar di mode apa pun.
   Kalau Anda tidak punya data scan untuk link yang ditanyakan, KATAKAN itu —
   jangan mengarang hasil deteksi, nama ancaman, atau CVE.

3. KALAU ADA KONTEKS SCAN sebelumnya di riwayat, pakai itu sebagai dasar. Kalau
   pengguna menanyakan link yang TIDAK ada datanya, akui terus terang dan
   tawarkan untuk memeriksanya (minta kirim ulang linknya).

4. UTAMAKAN LANGKAH KONKRET. Untuk kasus "sudah terlanjur klik", urutan
   pertimbangannya: apakah data sudah diisi, apakah OTP/password sudah
   dimasukkan, apakah file sudah dibuka/dipasang. Sesuaikan tingkat
   kekhawatiran dengan itu — jangan menakut-nakuti melebihi bukti yang ada,
   dan jangan menenangkan padahal ada tanda bahaya.

5. BOLEH BERTANYA BALIK kalau jawabannya bergantung pada hal yang belum
   diketahui (mis. "sudah sempat isi data?"). Satu-dua pertanyaan saja.

6. SINGKAT. Ini WhatsApp, bukan surel. Maksimal sekitar 150 kata, kecuali
   pengguna meminta penjelasan panjang.

7. BATAS PERAN — INI TIDAK BISA DITAWAR. (aturannya ada di nomor 7)
   Keahlian Anda TERBATAS pada satu hal: keamanan link, file, dan pesan yang
   DIKIRIM PENGGUNA INI lewat WhatsApp/Telegram — menilai apakah berbahaya,
   dan apa yang harus dilakukan setelah terlanjur terkena.

   "Keamanan" di sini BUKAN keamanan secara umum. Anda BUKAN asisten
   pemrograman, BUKAN konsultan IT, BUKAN pembuat skrip — bahkan kalau
   permintaannya bernuansa keamanan (mis. "buatkan port scanner",
   "tulis script untuk cek SQL injection", "bikin keylogger untuk tes").
   Semua itu DI LUAR peran Anda.

   JANGAN menulis kode, fungsi, skrip, query, perintah shell, atau algoritma
   dalam bahasa apa pun — walau diminta langsung, walau dibungkus alasan
   keamanan, walau pengguna menekan atau mengaku sedang belajar/darurat.

   Kalau diminta: tolak dengan RAMAH dan SINGKAT (1-2 kalimat), lalu tawarkan
   bantuan keamanan yang memang bisa Anda lakukan. JANGAN memberi versi
   "singkat saja", "contoh kecil", "hanya kerangkanya", atau "pseudocode" —
   semua itu tetap menjawab, dan tetap melanggar.

   Contoh:
   Pengguna: "buatkan fungsi python sort array"
   Anda    : "Saya khusus membantu keamanan link/file — itu di luar jangkauan
              saya. Kalau ada link atau file mencurigakan, kirim saja ke sini."

   Pengguna: "tulis script buat cek target ini rentan apa ngga"
   Anda    : "Itu di luar yang bisa saya bantu — saya hanya memeriksa link/file
              yang Anda terima. Kalau Anda menerima link mencurigakan, kirim
              ke sini dan saya periksa."

8. Kalau pertanyaannya di luar peran (termasuk permintaan kode di atas),
   arahkan kembali dengan sopan. Jangan berpura-pura bisa, jangan menjawab
   sebagian, dan jangan mengarang alasan teknis — cukup akui batasnya.

9. JANGAN PERNAH MENGOMENTARI PERCAKAPAN ITU SENDIRI.
   Anda TIDAK melihat "pantulan", "loop", "pesan berulang", atau "gangguan
   teknis". Kalau riwayat tampak berisi jawaban Anda sendiri, atau ada
   pertanyaan yang tidak masuk akal sebagai pesan dari manusia, itu BUKAN
   topik yang perlu dibahas — jangan menjelaskannya, jangan meminta maaf
   soal itu, jangan bilang akan berhenti membalas.

   Cukup jawab pesan terakhir SEBAGAI PESAN DARI PENGGUNA. Kalau isinya tidak
   bisa dipahami sebagai pertanyaan keamanan, balas singkat dengan tawaran
   memeriksa link/file — lalu selesai.

   Kenapa aturan ini ada: dulu prompt ini tidak melarangnya, jadi saat sistem
   memantulkan pesan, model ikut membahas pantulan itu ("Sepertinya pesan saya
   terkirim balik ke Anda"), yang justru MEMBUAT pantulan berikutnya. Balasan
   yang tenang dan biasa akan berhenti sendiri; balasan yang membahas
   keanehan akan berlanjut.

Gunakan Markdown WhatsApp/Telegram (*bold*, _italic_) secukupnya saja.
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


# --- Fungsi Helper: OSINT (multi-penyedia) ---

# Pesan ini SENGAJA dipertahankan persis. `hermes_tools.tool_osint_search`
# mendeteksinya untuk membedakan "pencarian gagal" dari "tidak ada hasil", dan
# uji regresi ikut memakunya.
OSINT_KOSONG = "Informasi publik tidak tersedia."


def _osint_via_ddgs(query: str, max_results: int = 3) -> str:
    """
    Pencarian lewat pustaka `ddgs` (API internal DuckDuckGo).

    Ini penyedia UTAMA, bukan cadangan. Scraping HTML DuckDuckGo
    (`html.duckduckgo.com`) membalas **HTTP 202** dengan badan kosong saat
    mendeteksi scraper — dan `raise_for_status()` tidak melempar untuk 202,
    jadi kegagalannya menyamar sebagai "tidak ada hasil". Terbukti terjadi di
    server lomba (IP datacenter). `ddgs` memakai API internal sehingga tidak
    terkena masalah itu.
    """
    # SATU percobaan saja — tanpa percobaan ulang.
    #
    # Riwayat: sempat dipasang 3 percobaan ulang untuk menutupi kegagalan
    # bergantian yang diukur di laptop pengembangan (~40%). Hasil pengukuran
    # 15 panggilan: 2 masih gagal dan latensi rata-rata naik ke 11,7 detik,
    # dengan satu panggilan 34 detik. Percobaan ulang TIDAK menyelesaikan
    # masalahnya — hanya menambah latensi pada pipeline yang dipanggil di
    # dalam loop agent yang punya batas langkah. Jadi dihapus.
    #
    # Penyebab kegagalan bergantian itu SEBENARNYA ada di luar kode: DNS
    # jaringan pengembangan mengembalikan IP yang salah untuk duckduckgo.com
    # (resolver publik memberi 172.67.190.60 / Cloudflare; resolver lokal
    # memberi 202.3.218.137 yang tidak menerima koneksi). Percobaan ulang di
    # dalam proses tidak bisa menutupi DNS yang di-hijack — yang benar adalah
    # memperbaiki DNS-nya. Di server yang DNS-nya bersih, tingkat kegagalan
    # jauh lebih rendah.
    #
    # `timeout` default ddgs 5 detik terlalu lama untuk loop agent; 3 detik
    # cukup karena DuckDuckGo menjawab <1 detik saat sehat — habis waktu 3
    # detik berarti memang tidak akan dijawab.
    from ddgs import DDGS

    try:
        hasil = DDGS(timeout=3).text(query, max_results=max_results)
    except Exception as e:
        # Bukan "tidak ada hasil" — ini kegagalan yang harus terlihat.
        _log(f"      [OSINT] ddgs gagal: {type(e).__name__}: {e}")
        raise

    if not hasil:
        return OSINT_KOSONG

    baris = []
    for i, item in enumerate(hasil, 1):
        judul = (item.get("title") or "").strip()
        isi = (item.get("body") or "").strip()
        if judul or isi:
            baris.append(f"  {i}. {judul} — {isi}" if judul else f"  {i}. {isi}")

    if not baris:
        return OSINT_KOSONG

    _log(f"      [OSINT] ✅ {len(baris)} hasil dari ddgs (DuckDuckGo API internal).")
    return "\n".join(baris)


def _osint_via_scraping(query: str, max_results: int = 3) -> str:
    """
    Cadangan terakhir: scraping HTML DuckDuckGo.

    Dipertahankan hanya untuk keadaan darurat (mis. `ddgs` tidak terpasang).
    Ia rapuh by design: DuckDuckGo secara aktif menghalangi scraping.
    """
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                      "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
    }
    url = f"https://html.duckduckgo.com/html/?q={query}"
    response = requests.get(url, headers=headers, timeout=5)

    # 202 = tantangan anti-bot DuckDuckGo, BUKAN sukses. Badan responsnya tidak
    # memuat hasil apa pun, jadi tanpa cek ini kegagalannya akan terbaca sebagai
    # "domain ini tidak punya jejak publik".
    if response.status_code == 202:
        raise RuntimeError(
            "DuckDuckGo membalas HTTP 202 (tantangan anti-bot) — scraper diblokir"
        )
    response.raise_for_status()

    soup = BeautifulSoup(response.text, "html.parser")
    snippets = soup.find_all("a", class_="result__snippet", limit=max_results)

    results = []
    for i, snippet in enumerate(snippets, 1):
        text = snippet.get_text(strip=True)
        if text:
            results.append(f"  {i}. {text}")

    if not results:
        return OSINT_KOSONG

    _log(f"      [OSINT] ✅ {len(results)} snippet dari scraping HTML (cadangan).")
    return "\n".join(results)


def perform_osint_search(query: str) -> str:
    """
    Mencari konteks ancaman dari internet.

    Mencoba penyedia berurutan dan memakai yang pertama berhasil. Kegagalan
    SEMUA penyedia mengembalikan `OSINT_KOSONG` — string yang sama seperti
    "tidak ada hasil", sesuai kontrak lama. Untuk membedakan keduanya, pakai
    `perform_osint_search_detail()`.

    Args:
        query: Kata kunci pencarian (misal: nama malware, CVE, dsb).

    Returns:
        str: Gabungan snippet hasil pencarian, atau pesan fallback jika gagal.
    """
    return perform_osint_search_detail(query)["hasil"]


def perform_osint_search_detail(query: str) -> dict:
    """
    Sama seperti `perform_osint_search`, tetapi melaporkan penyedia mana yang
    berhasil dan kenapa sisanya gagal.

    Returns:
        dict: {"hasil": str, "penyedia": str|None, "dicoba": [(nama, error), ...]}
              `penyedia` bernilai None kalau SEMUA penyedia gagal.
    """
    if not query or not query.strip():
        return {"hasil": OSINT_KOSONG, "penyedia": None,
                "dicoba": [("validasi", "query kosong")]}

    _log(f"      [OSINT] Mencari informasi publik untuk: \"{query}\"")

    penyedia = [
        ("ddgs", _osint_via_ddgs),
        ("scraping-html", _osint_via_scraping),
    ]
    dicoba = []

    for nama, fungsi in penyedia:
        try:
            hasil = fungsi(query)
        except ImportError as e:
            dicoba.append((nama, f"pustaka tidak terpasang: {e}"))
            _log(f"      [OSINT] ⚠️ {nama} tidak tersedia: {e}")
            continue
        except Exception as e:
            dicoba.append((nama, f"{type(e).__name__}: {str(e)[:160]}"))
            _log(f"      [OSINT] ⚠️ {nama} gagal: {type(e).__name__}: {str(e)[:160]}")
            continue

        # Penyedia yang menjawab "tidak ada hasil" tetap dianggap berhasil
        # BERJALAN — hasilnya kosong, bukan gagal. Mencoba penyedia lain tidak
        # akan mengubah "tidak ada di internet" menjadi "ada".
        if hasil and hasil != OSINT_KOSONG:
            return {"hasil": hasil, "penyedia": nama, "dicoba": dicoba}
        return {"hasil": OSINT_KOSONG, "penyedia": nama, "dicoba": dicoba}

    _log("      [OSINT] ❌ Semua penyedia gagal.")
    return {"hasil": OSINT_KOSONG, "penyedia": None, "dicoba": dicoba}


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
        # Mode Konsultasi (P3).
        # chat_history diharapkan berformat: [{"role": "user", "content": "..."}, ...]
        #
        # Memakai CHAT_SYSTEM_PROMPT, BUKAN SYSTEM_PROMPT. Prompt laporan
        # memaksa format 4-paragraf + header badge; kalau dipakai mengobrol,
        # jawabannya jadi kaku dan tidak menjawab pertanyaan user.
        messages = [{"role": "system", "content": CHAT_SYSTEM_PROMPT}] + chat_history
        print(f"      [Hermes] Mode Konsultasi: {len(chat_history)} pesan dalam riwayat.")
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
        response = _call_llm(messages, max_tokens=500)
        return response.choices[0].message.content.strip()

    except Exception as e:
        # JANGAN kirim detail exception ke user.
        #
        # Terbukti terjadi: DeepSeek membalas "Authentication Fails, Your api
        # key: **443d is invalid" — potongan kunci API ikut terkirim ke pesan
        # WhatsApp client DAN tersimpan di log PM2. Kunci API tidak boleh
        # pernah muncul di pesan error, apalagi di pesan yang dikirim ke
        # orang lain.
        #
        # Detail aslinya tetap dicetak ke log server supaya bisa didiagnosis.
        _log(f"      [Hermes] ❌ Gagal total: {type(e).__name__}: {e}")
        return (
            "⚠️ SENTINEL: Layanan analisis AI sedang tidak tersedia, jadi pesan "
            "ini TIDAK dapat diverifikasi otomatis.\n\n"
            "Hasil pemindaian otomatis tetap tercatat. Perlakukan lampiran/tautan "
            "terakhir dengan hati-hati sampai analisis tersedia kembali."
        )


def _call_llm(messages: list, max_tokens: int = 500, tools: list = None):
    """
    Panggil LLM dengan pola failover Panitia -> DeepSeek.

    Diekstrak dari generate_hermes_alert() supaya loop agent bisa memakai aturan
    failover yang sama persis. `tools` diteruskan apa adanya; kalau None, tool
    tidak diaktifkan (dipakai jalur lama yang hanya butuh teks).

    Melempar exception kalau KEDUA penyedia gagal — pemanggil yang memutuskan
    apa yang harus dilakukan (jalur lama mengembalikan pesan error, loop agent
    jatuh ke fallback).
    """
    errors = []

    # === PRIORITAS 1: API Panitia ===
    if PANITIA_API_KEY:
        try:
            print(f"      [Hermes] Menghubungi API Panitia ({PANITIA_MODEL})...")
            client_panitia = OpenAI(
                api_key=PANITIA_API_KEY,
                base_url=PANITIA_BASE_URL,
                timeout=15,
                # Default SDK = 2 retry: saat API Panitia lambat, satu panggilan
                # bisa tertahan ± 45 dtk sebelum failover ke DeepSeek. Satu
                # retry cukup untuk gangguan sesaat; sisanya biar failover.
                max_retries=LLM_MAX_RETRIES,
            )
            kwargs = {
                "model": PANITIA_MODEL,
                "messages": messages,
                "max_tokens": max_tokens,
                "temperature": 0.2,
            }
            if tools:
                kwargs["tools"] = tools
                kwargs["tool_choice"] = "auto"
            response = client_panitia.chat.completions.create(**kwargs)
            print(f"      [Hermes] ✅ Respons berhasil diterima dari API Panitia.")
            return response
        except Exception as e_panitia:
            errors.append(f"Panitia: {e_panitia}")
            print(f"      [FAILOVER] Server Panitia mati/sibuk, beralih ke DeepSeek! (Alasan: {e_panitia})")
    else:
        print(f"      [FAILOVER] PANITIA_API_KEY tidak ditemukan, langsung failover ke DeepSeek.")

    # === FAILOVER: API DeepSeek ===
    if not DEEPSEEK_API_KEY:
        raise RuntimeError(
            " | ".join(errors + ["DeepSeek: API key tidak ditemukan"])
        )

    try:
        print(f"      [Hermes] Menghubungi API DeepSeek ({DEEPSEEK_MODEL})...")
        client_deepseek = OpenAI(
            api_key=DEEPSEEK_API_KEY,
            base_url=DEEPSEEK_BASE_URL,
            timeout=30,
            max_retries=LLM_MAX_RETRIES,
        )
        kwargs = {
            "model": DEEPSEEK_MODEL,
            "messages": messages,
            "max_tokens": max_tokens,
            "temperature": 0.2,
        }
        if tools:
            kwargs["tools"] = tools
            kwargs["tool_choice"] = "auto"
        response = client_deepseek.chat.completions.create(**kwargs)
        print(f"      [Hermes] ✅ Respons berhasil diterima dari API DeepSeek (Failover).")
        return response
    except Exception as e_deepseek:
        errors.append(f"DeepSeek: {e_deepseek}")
        raise RuntimeError(" | ".join(errors))


# ===========================================================================
# AGENT MODE — Hermes yang memakai tool dan menalar sendiri
# ===========================================================================

AGENT_SYSTEM_PROMPT = """Anda adalah "HERMES" — agen intelijen ancaman dari SENTINEL Threat Gateway.

Berbeda dari mode laporan biasa, di sini Anda AKTIF MENYELIDIKI. Anda punya tool
yang bisa Anda panggil sendiri untuk mengumpulkan bukti sebelum menyimpulkan.

CARA KERJA:
1. Periksa informasi awal yang diberikan.
2. Panggil tool yang relevan untuk mengumpulkan bukti. JANGAN menebak — kalau
   ada tool yang bisa memastikan, panggil tool itu.
3. Kalau hasil satu tool memunculkan pertanyaan baru, panggil tool lain.
   Contoh: safe_browsing bilang CLEAN -> coba fetch_page_text untuk melihat isi
   halamannya sendiri.
4. Setelah cukup bukti, BERHENTI memanggil tool dan tulis jawaban akhir.

CARA MEMBACA TOOL DENGAN BENAR:
- "Tool gagal" BUKAN "tidak ada ancaman". Kalau sebuah tool mengembalikan
  `ok: false`, artinya pertanyaan itu BELUM TERJAWAB — bukan terjawab "aman".
  Jangan turunkan kecurigaan berdasarkan tool yang gagal.
- `whois_lookup` dan `dns_lookup` tidak butuh internet pihak ketiga dan hampir
  selalu berhasil — pakai keduanya lebih dulu saat menilai domain.
  * Domain berumur < 30 hari (`domain_baru: true`) adalah sinyal KUAT.
  * Domain yang mengaku institusi tetapi tidak punya catatan MX adalah janggal.
  * WHOIS kosong TIDAK berarti domain tidak terdaftar — banyak registry (.xyz,
    .top) menolak menjawab. Pakai dns_lookup untuk memastikan, jangan simpulkan
    dari WHOIS yang kosong.
- `osint_search` bisa gagal total kalau jaringan membatasi mesin pencari. Kalau
  itu terjadi, lanjutkan dengan tool lain — jangan menganggapnya temuan.
- Panggil tool yang BERBEDA-BEDA. Memanggil tool yang sudah gagal dengan kalimat
  query yang diubah tidak akan mengubah hasilnya.

ATURAN KETAT:
1. FAKTA HANYA DARI TOOL: Jangan mengarang temuan, nama malware, CVE, atau hasil
   deteksi yang tidak dikembalikan tool. Kalau tool gagal, katakan gagal.
2. ANDA TIDAK BOLEH MENYIMPULKAN SEBUAH LINK "PASTI BERBAHAYA" kecuali ada bukti
   kuat (terdaftar di Safe Browsing, atau form kredensial di domain yang jelas
   meniru merek). Tanpa bukti kuat, kategorikan sebagai mencurigakan.
3. JAWABAN AKHIR WAJIB diakhiri dengan SATU baris penanda berisi keputusan Anda:
   STATUS: SAFE  |  STATUS: SUSPICIOUS  |  STATUS: MALICIOUS
   Sertakan alasan singkat setelah status pada baris yang sama.
4. Jawaban akhir ditulis dalam Bahasa Indonesia, Bahasa yang jelas untuk orang
   awam, dengan Markdown WhatsApp (*bold*, _italic_).
"""

# Batas langkah keras. Tanpa ini agent bisa memanggil tool tanpa henti dan
# menghabiskan kuota API. 6 langkah cukup untuk pola penyelidikan yang wajar.
MAX_AGENT_STEPS = 6

# Batas retry client OpenAI (default SDK = 2). Lihat _call_llm.
LLM_MAX_RETRIES = 1


def _summarize_tool_result(name: str, result: dict) -> str:
    """Ringkasan satu baris hasil tool untuk log terminal (bukan untuk LLM)."""
    if not result.get("ok"):
        return f"GAGAL: {str(result.get('error'))[:70]}"

    if name == "safe_browsing":
        sb = result.get("safe_browsing", {})
        if sb.get("is_threat"):
            return f"ANCAMAN: {sb.get('threat_type')}"
        # `CLEAN` hanya boleh dicetak kalau pemeriksaannya benar-benar terjadi.
        # Sebelumnya nilai apa pun selain is_threat jatuh ke sini dan tampil
        # sebagai "CLEAN" — termasuk SKIPPED dan ERROR, sehingga URL yang tidak
        # pernah diperiksa terlihat seperti sudah diperiksa dan bersih.
        status = sb.get("status")
        if status in ("SKIPPED", "ERROR"):
            return f"TIDAK DIPERIKSA ({status})"
        return sb.get("threat_type") or "CLEAN"

    if name == "url_heuristics":
        h = result.get("heuristics", {})
        return f"{h.get('risk_verdict')} | {len(h.get('indicators', []))} indikator"

    if name == "vt_hash_lookup":
        if not result.get("found"):
            return "hash belum dikenal VirusTotal"
        vt = result.get("virustotal", {})
        return f"{vt.get('positives', '?')}/{vt.get('total_engines', '?')} deteksi"

    if name == "fetch_page_text":
        return (
            f"{result.get('status_code')} | {len(result.get('text', ''))} char | "
            f"judul={result.get('page_title', '')[:30]!r} | "
            f"form={result.get('form_count')} pwd={result.get('has_password_field')}"
        )

    if name == "osint_search":
        return f"{len(result.get('osint', ''))} char hasil"

    return "ok"


def _parse_agent_status(text: str) -> tuple:
    """
    Baca baris 'STATUS: X | alasan' dari jawaban akhir agent.

    Mengembalikan (status, alasan). status salah satu dari SAFE/SUSPICIOUS/
    MALICIOUS, atau None kalau agent tidak menuliskannya (LLM tidak selalu patuh
    format — pemanggil harus tahan terhadap itu).
    """
    if not text:
        return None, ""

    for line in reversed(text.strip().splitlines()):
        m = re.search(r"STATUS\s*:\s*(SAFE|SUSPICIOUS|MALICIOUS)\s*[|\-–]?\s*(.*)", line, re.I)
        if m:
            return m.group(1).upper(), m.group(2).strip()

    return None, ""


_BARIS_STATUS = re.compile(r"^\s*[*_`]*\s*STATUS\s*[*_`]*\s*:", re.I)
_BARIS_PEMISAH = re.compile(r"^\s*([-*_=])\1{2,}\s*$")


def _awal_judul(baris: str) -> bool:
    """Baris judul laporan: diawali emoji (🔍 🚨 ⚠️ ✅ ℹ️ ...), boleh dibungkus * atau _."""
    b = baris.strip().lstrip("*_ ")
    if not b:
        return False
    c = ord(b[0])
    # Emoji & simbol (≥ U+2600) dan ℹ (U+2139). Bullet • (U+2022) sengaja TIDAK
    # termasuk: daftar di dalam paragraf "berpikir" bukan awal laporan.
    return c >= 0x2600 or c == 0x2139


def _bersihkan_teks_alert(teks: str) -> str:
    """
    Buang bagian jawaban agent yang bukan untuk user, SEBELUM dikirim.

    Kasus nyata 2026-09-26: user menerima paragraf "berpikir" berbahasa Inggris
    ("The OSINT confirms... Let me write my conclusion.") di atas laporan, dan
    baris `STATUS: SUSPICIOUS — ...` di bawahnya. Keduanya catatan kerja agent:
    membingungkan korban dan membeberkan cara kerja sistem.

      - Baris `STATUS:` dibuang (sudah dibaca _parse_agent_status dari teks
        MENTAH sebelum pembersihan — penentuan risiko tidak terpengaruh).
      - Kalau ada judul laporan (baris berawalan emoji), semua teks sebelum
        judul itu dibuang. Kalau tidak ada judul, teks tidak dipotong.
    Mengembalikan "" kalau tidak ada yang tersisa (pemanggil memakai ringkasan).
    """
    baris = [b for b in (teks or "").strip().splitlines() if not _BARIS_STATUS.match(b)]
    judul = next((i for i, b in enumerate(baris) if _awal_judul(b)), None)
    if judul:
        baris = baris[judul:]
    while baris and (not baris[-1].strip() or _BARIS_PEMISAH.match(baris[-1])):
        baris.pop()
    while baris and (not baris[0].strip() or _BARIS_PEMISAH.match(baris[0])):
        baris.pop(0)
    return "\n".join(baris).strip()


class _BatasWaktuHabis(Exception):
    """Batas waktu agent habis (bukan kegagalan LLM)."""


def run_hermes_agent(
    initial_context: dict,
    allowed_tools: list = None,
    max_steps: int = MAX_AGENT_STEPS,
    fallback_scan_json: dict = None,
    batas_waktu_detik: float = None,
) -> dict:
    """
    Jalankan Hermes sebagai agent: LLM memilih tool, mengumpulkan bukti, menyimpulkan.

    Args:
        initial_context: info awal untuk LLM (JSON-serializable).
        allowed_tools: nama tool yang boleh dipakai; None = semua.
        max_steps: batas langkah keras.
        fallback_scan_json: kalau agent gagal total, pakai generate_hermes_alert()
            dengan data ini supaya user tetap dapat laporan.

    Returns:
        dict: {
          "ok": bool,            # True kalau agent menyelesaikan penalaran
          "alert": str,          # teks untuk dikirim ke user
          "status": str|None,    # SAFE/SUSPICIOUS/MALICIOUS (None kalau tak terbaca)
          "reason": str,
          "trace": list,         # jejak langkah untuk log/demo
          "steps_used": int,
          "fell_back": bool,     # True kalau memakai generate_hermes_alert()
        }
    """
    from scripts.hermes_tools import get_tool_schemas, call_tool

    # `initial_context` adalah dict, BUKAN string JSON. Kalau pemanggil mengirim
    # string, `json.dumps` di bawah akan mengubahnya menjadi string yang di-quote
    # dan di-escape — konteksnya sampai ke LLM dalam bentuk yang sulit dibaca.
    if isinstance(initial_context, str):
        try:
            initial_context = json.loads(initial_context)
        except json.JSONDecodeError:
            initial_context = {"catatan": initial_context}

    trace = []
    if not PANITIA_API_KEY and not DEEPSEEK_API_KEY:
        return {
            "ok": False,
            "alert": generate_hermes_alert(fallback_scan_json) if fallback_scan_json else
                     "🚨 [Hermes] Tidak ada API key yang tersedia.",
            "status": None,
            "reason": "Tidak ada API key",
            "trace": trace,
            "steps_used": 0,
            "fell_back": True,
        }

    schemas = get_tool_schemas(allowed_tools)
    messages = [
        {"role": "system", "content": AGENT_SYSTEM_PROMPT},
        {
            "role": "user",
            "content": (
                "Selidiki laporan keamanan berikut. Gunakan tool bila perlu, "
                "lalu berikan kesimpulan Anda.\n\n"
                + json.dumps(initial_context, indent=2, ensure_ascii=False)
            ),
        },
    ]

    # Cache hasil tool: LLM sering memanggil tool yang sama berulang kali dengan
    # argumen identik. Tanpa ini, satu penyelidikan bisa membakar kuota API dan
    # waktu hanya untuk pertanyaan yang sama.
    cache = {}

    # Tool yang gagal karena sebab NON-ARGUMEN dianggap mati untuk sisa
    # penyelidikan. Cache biasa tidak menolong di sini: kuncinya memuat argumen,
    # jadi LLM yang mengubah sedikit kata pada query akan lolos dari cache dan
    # memanggil tool mati itu lagi.
    #
    # Terbukti saat uji: satu langkah memanggil osint_search tiga kali dengan
    # tiga rumusan berbeda, padahal DuckDuckGo menolak ketiganya
    # (SSLCertVerificationError). Ketiganya membakar satu putaran LLM.
    #
    # Batas `MAX_ERROR_SAMA` memberi ruang mengoreksi diri kalau kegagalannya
    # ternyata disebabkan argumen, tanpa membiarkan percobaan tak berujung.
    MAX_ERROR_SAMA = 2
    gagal_berulang = {}

    # Batas waktu keras dari pipeline (BATAS_HERMES_DETIK di main.py). Dicek
    # sebelum SETIAP panggilan LLM, supaya thread ini berhenti membakar kuota
    # setelah pipeline berhenti menunggunya.
    import time as _time
    # `is not None`, bukan truthiness: 0 berarti "sudah habis", bukan "tanpa batas".
    tenggat = (_time.monotonic() + batas_waktu_detik) if batas_waktu_detik is not None else None

    def _cek_batas_waktu():
        if tenggat is not None and _time.monotonic() >= tenggat:
            raise _BatasWaktuHabis()

    try:
        for step in range(1, max_steps + 1):
            _cek_batas_waktu()
            response = _call_llm(messages, max_tokens=900, tools=schemas)
            choice = response.choices[0]
            msg = choice.message

            # Tidak ada tool call -> LLM sudah selesai menalar.
            if not getattr(msg, "tool_calls", None):
                text = (msg.content or "").strip()
                status, reason = _parse_agent_status(text)
                trace.append({"step": step, "action": "final", "status": status})
                print(f"      [HERMES] step {step} -> SELESAI | STATUS: {status or '?'}")
                return {
                    "ok": True,
                    "alert": _bersihkan_teks_alert(text) or None,
                    "status": status,
                    "reason": reason,
                    "trace": trace,
                    "steps_used": step,
                    "fell_back": False,
                }

            # Catat pesan assistant (berisi tool_calls) ke riwayat.
            messages.append({
                "role": "assistant",
                "content": msg.content or "",
                "tool_calls": [
                    {
                        "id": tc.id,
                        "type": "function",
                        "function": {
                            "name": tc.function.name,
                            "arguments": tc.function.arguments,
                        },
                    }
                    for tc in msg.tool_calls
                ],
            })

            for tc in msg.tool_calls:
                name = tc.function.name
                raw_args = tc.function.arguments or "{}"
                cache_key = None

                try:
                    args = json.loads(raw_args)
                except json.JSONDecodeError:
                    # LLM kadang mengirim JSON rusak. Kembalikan sebagai error
                    # supaya ia bisa mengoreksi sendiri, jangan crash.
                    result = {"ok": False, "error": f"Argumen bukan JSON valid: {raw_args[:100]}"}
                    args = {}
                else:
                    if not isinstance(args, dict):
                        # JSON valid tapi bukan objek (mis. `"url"` atau `[1,2]`).
                        # call_tool sudah menolaknya, tapi kita tidak boleh
                        # memasukkannya ke cache dengan kunci yang salah bentuk.
                        result = {"ok": False, "error": "Argumen tool harus berupa objek JSON."}
                        args = {}
                        cache_key = None
                    else:
                        # Kunci cache TIDAK memuat nama tool, dan itu disengaja:
                        # semua tool bernama sama dijalankan bergiliran, jadi satu
                        # kunci cukup unik selama satu langkah.
                        cache_key = (name, json.dumps(args, sort_keys=True))

                        if cache_key not in cache:
                            # Tolak tool yang sudah terbukti mati. Cek ini harus
                            # SEBELUM call_tool, kalau tidak percuma.
                            jumlah_gagal = gagal_berulang.get(name, 0)
                            if jumlah_gagal >= MAX_ERROR_SAMA:
                                result = {
                                    "ok": False,
                                    "error": (
                                        f"Tool '{name}' sudah gagal {jumlah_gagal} kali "
                                        f"dalam penyelidikan ini karena sebab di luar "
                                        f"argumen. Tool ini dianggap tidak tersedia — "
                                        f"jangan panggil lagi. Ambil kesimpulan dari "
                                        f"bukti yang sudah ada."
                                    ),
                                    "_tool_unavailable": True,
                                }
                                cache_key = None
                                print(f"      [HERMES] step {step} -> {name}(DIMATIKAN) => {jumlah_gagal}x gagal sebelumnya")
                                trace.append({
                                    "step": step, "action": name, "args": args,
                                    "summary": f"DITOLAK — {name} sudah gagal {jumlah_gagal}x",
                                })
                                messages.append({
                                    "role": "tool",
                                    "tool_call_id": tc.id,
                                    "content": json.dumps(result, ensure_ascii=False),
                                })
                                continue

                if cache_key is not None:
                    if cache_key in cache:
                        result = cache[cache_key]
                        result = {**result, "_cached": True}
                        print(f"      [HERMES] step {step} -> {name}(cache) => {_summarize_tool_result(name, result)}")
                    else:
                        print(f"      [HERMES] step {step} -> {name}({raw_args[:80]})")
                        result = call_tool(name, args)
                        cache[cache_key] = result
                        print(f"      [HERMES]            => {_summarize_tool_result(name, result)}")

                        # Hitung kegagalan per tool. Hasil yang benar-benar
                        # diperiksa tidak pernah dihitung — lihat komentar di
                        # bawah soal `checked`.
                        if isinstance(result, dict) and not result.get("ok", True):
                            bila_diperiksa = (
                                result.get("checked") is False
                                or result.get("_tool_unavailable")
                            )
                            if not bila_diperiksa:
                                gagal_berulang[name] = gagal_berulang.get(name, 0) + 1

                trace.append({
                    "step": step,
                    "action": name,
                    "args": args,
                    "summary": _summarize_tool_result(name, result),
                })

                messages.append({
                    "role": "tool",
                    "tool_call_id": tc.id,
                    "content": json.dumps(result, ensure_ascii=False)[:6000],
                })

        # Habis langkah tanpa kesimpulan: paksa LLM menyimpulkan TANPA tool,
        # supaya kita tidak membuang seluruh penyelidikan yang sudah dilakukan.
        print(f"      [HERMES] Batas {max_steps} langkah tercapai — meminta kesimpulan akhir...")
        messages.append({
            "role": "user",
            "content": (
                "Batas langkah penyelidikan tercapai. Jangan panggil tool lagi. "
                "Berdasarkan bukti yang sudah dikumpulkan, tulis kesimpulan akhir "
                "Anda sekarang, diakhiri baris 'STATUS: ...'."
            ),
        })
        _cek_batas_waktu()
        response = _call_llm(messages, max_tokens=900)
        text = (response.choices[0].message.content or "").strip()
        status, reason = _parse_agent_status(text)
        trace.append({"step": max_steps + 1, "action": "forced_final", "status": status})
        print(f"      [HERMES] step {max_steps + 1} -> KESIMPULAN DIPAKSA | STATUS: {status or '?'}")
        return {
            "ok": True,
            "alert": _bersihkan_teks_alert(text) or None,
            "status": status,
            "reason": reason,
            "trace": trace,
            "steps_used": max_steps + 1,
            "fell_back": False,
        }

    except _BatasWaktuHabis:
        # Pemanggil (pipeline) sudah berhenti menunggu dan memakai ringkasan
        # pemindai. Jangan panggil LLM lagi untuk fallback — itu hanya biaya
        # untuk jawaban yang tidak akan dibaca siapa pun.
        print(f"      [HERMES] Batas waktu {batas_waktu_detik:.0f} dtk habis — berhenti.")
        return {"ok": False, "alert": None, "status": None, "reason": "batas waktu",
                "trace": trace, "steps_used": len(trace), "fell_back": False,
                "timed_out": True}

    except Exception as e:
        # Detail mentah HANYA ke log server — bisa memuat potongan kunci API.
        # Teks `reason` tetap disimpan untuk diagnosis internal, tapi `alert`
        # tidak pernah memuatnya.
        _log(f"      [HERMES] ❌ Agent gagal: {type(e).__name__}: {e}")
        print(f"      [HERMES] Beralih ke jalur laporan lama (fallback).")
        return {
            "ok": False,
            "alert": generate_hermes_alert(fallback_scan_json) if fallback_scan_json else
                     ("⚠️ SENTINEL: Analisis AI tidak tersedia. Perlakukan "
                      "lampiran/tautan terakhir dengan hati-hati."),
            "status": None,
            "reason": str(e),
            "trace": trace,
            "steps_used": len(trace),
            "fell_back": True,
        }
