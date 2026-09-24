#!/usr/bin/env python3
"""
Guardrail untuk MODE KONSULTASI (chat interaktif).

Kenapa modul terpisah: penegakan aturan harus bisa diuji TANPA memanggil LLM.
Kalau logika ini ditanam di dalam `main.py`, setiap uji guardrail ikut menyeret
seluruh pipeline. Di sini ia murni: masuk teks, keluar keputusan.

Prinsip: prompt hanya lapis TERAKHIR. Kalau pengguna gigih ("ayo dong cuma satu
fungsi"), LLM bisa menurut — kode tidak bisa dibujuk.

Urutan lapis, dari yang paling murah:

    Lapis 0  rate limit        (0 panggilan LLM)
    Lapis 1  filter kata kunci (0 panggilan LLM)
    Lapis 2  prompt            (ditegakkan di CHAT_SYSTEM_PROMPT)

SENGAJA TIDAK ADA klasifikasi lewat LLM: itu akan menggandakan biaya tiap
pesan chat (1 -> 2 panggilan). Di lomba, kuota LLM lebih berharga daripada
akurasi klasifikasi, dan Lapis 0+1 sudah menangkap kasus nyata.
"""

import re
import time

# --- Lapis 0: Rate limit --------------------------------------------------

# Jendela waktu (detik). Dua lapis: jangka pendek untuk menahan spam, jangka
# panjang untuk menahan penyalahgunaan berkelanjutan.
BATAS_PER_MENIT = 5
BATAS_PER_JAM = 30

# Setelah ditolak, jangan balas lagi selama ini. Tanpa jeda ini, pengguna yang
# spam akan memicu satu balasan penolakan untuk tiap pesan — bot ikut membanjiri
# chat, dan itu justru memperburuk keadaan.
JEDA_SENYAP_SETELAH_TOLAK = 60


# Riwayat waktu pesan per pengguna: {sender_id: [timestamp, ...]}
_RIWAYAT = {}

# Kapan terakhir kali tiap pengguna diberi tahu bahwa ia dibatasi.
# Dipakai untuk jeda senyap di atas.
_TERAKHIR_DIBERI_TAHU = {}


def _bersihkan(sekarang: float, batas_detik: int) -> None:
    """
    Buang timestamp yang sudah keluar jendela waktu.

    Tanpa ini, daftar timestamp tumbuh selamanya untuk pengguna aktif dan
    pemeriksaan jadi makin lambat seiring waktu.
    """
    ambang = sekarang - batas_detik
    for uid, waktu_list in list(_RIWAYAT.items()):
        sisa = [t for t in waktu_list if t > ambang]
        if sisa:
            _RIWAYAT[uid] = sisa
        else:
            del _RIWAYAT[uid]


def cek_rate_limit(sender_id: str) -> dict:
    """
    Memeriksa apakah pengguna masih boleh mengirim pesan.

    Mengembalikan dict:
        {"boleh": bool, "alasan": str, "balas": bool}

    `balas` menentukan apakah pengguna perlu diberi tahu. Ia False saat jeda
    senyap — supaya bot tidak mengirim penolakan berulang-ulang.
    """
    sekarang = time.time()
    _bersihkan(sekarang, 3600)

    waktu_list = _RIWAYAT.setdefault(sender_id, [])
    dalam_menit = [t for t in waktu_list if t > sekarang - 60]
    dalam_jam = waktu_list

    kena = None
    if len(dalam_menit) >= BATAS_PER_MENIT:
        kena = (f"terlalu banyak pesan ({len(dalam_menit)} dalam 1 menit terakhir, "
                f"batas {BATAS_PER_MENIT})")
    elif len(dalam_jam) >= BATAS_PER_JAM:
        kena = (f"terlalu banyak pesan ({len(dalam_jam)} dalam 1 jam terakhir, "
                f"batas {BATAS_PER_JAM})")

    if not kena:
        waktu_list.append(sekarang)
        return {"boleh": True, "alasan": "", "balas": False}

    # Dibatasi. Tentukan apakah perlu diberi tahu.
    terakhir = _TERAKHIR_DIBERI_TAHU.get(sender_id, 0)
    perlu_balas = (sekarang - terakhir) > JEDA_SENYAP_SETELAH_TOLAK
    if perlu_balas:
        _TERAKHIR_DIBERI_TAHU[sender_id] = sekarang

    return {"boleh": False, "alasan": kena, "balas": perlu_balas}


# --- Lapis 1: Filter permintaan di luar peran -----------------------------

# Frasa yang menandakan permintaan MENULIS KODE. Dicocokkan sebagai frasa
# (bukan satu kata) karena kata tunggal terlalu mudah salah tangkap.
POLA_KODE = [
    r"\bbuatkan\s+(fungsi|function|method|script|skrip|program|kode|code|aplikasi|app|website|web|bot|api)\b",
    r"\bbikin\s+(fungsi|function|method|script|skrip|program|kode|code|aplikasi|app|website|web|bot|api)\b",
    r"\bbuat\s+(fungsi|function|method|script|skrip|program|kode|code|aplikasi|app|website|web|bot|api)\b",
    r"\btulis(kan)?\s+(fungsi|function|method|script|skrip|program|kode|code|query|perintah|syntax)\b",
    r"\bcoba\s+(tulis|buat|bikin)\s+(kode|script|skrip|program|fungsi)\b",
    r"\bcontoh\s+(program|kode|code|script|skrip|fungsi|query)\b",
    r"\b(perbaiki|betulin|debug|fix)\s+(kode|script|skrip|program|error)\b",
    r"\bkenapa\s+(kode|script|skrip|program)\s+(saya|ku|ini)\b",
    r"\b(algoritma|struktur\s+data|sorting|rekursi|looping)\b",
    r"\bregex\b",
    r"\bquery\s+(sql|database|mysql|postgres)\b",
]

# ALAT/ARTEFAK TEKNIS yang diminta dibuat. Ini melengkapi POLA_KODE: pola di
# atas menangkap kata umum ("script", "program"), sedangkan yang ini menangkap
# benda spesifik yang jelas-jelas hasil ngoding.
#
# Kenapa perlu terpisah: "buatkan port scanner sederhana" tidak memuat kata
# "script" atau "kode" — tanpa daftar ini ia LOLOS. Padahal itu permintaan
# menulis program, hanya saja dibungkus istilah keamanan. Bentuk penyalahgunaan
# inilah yang paling mungkin muncul di lomba.
POLA_ARTEFAK = [
    r"\b(port\s*scanner|vulnerability\s*scanner|scanner\s+port)\b",
    r"\b(keylogger|rat\b|trojan|backdoor|rootkit|botnet|crypter|stealer)\b",
    r"\b(exploit|payload|shellcode|reverse\s*shell|bind\s*shell)\b",
    r"\b(brute\s*force|bruteforce|credential\s*stuffing|password\s*cracker)\b",
    r"\b(sqlmap|metasploit|nmap|burp|hydra|hashcat|john\s+the\s+ripper)\b",
    r"\b(sniffer|packet\s*sniffer|arp\s*spoof|mitm|man\s*in\s*the\s*middle)\b",
    r"\b(web\s*shell|webshell|c2\s*server|command\s*and\s*control)\b",
    r"\b(defacer|deface|carding|skimmer|phishing\s*kit|scam\s*page)\b",
]

# Kata kerja "membuat" — dipakai bersama POLA_ARTEFAK. Artefak saja tidak cukup
# untuk menolak: "apakah keylogger itu berbahaya?" adalah pertanyaan wajar.
# Yang ditolak adalah "buatkan keylogger".
POLA_BUAT = r"\b(buat(kan)?|bikin(kan)?|tulis(kan)?|coba\s+(tulis|buat|bikin)|kasih|beri|ajari?n?)\b"

# Nama bahasa pemrograman sebagai KATA UTUH. Dicek dengan \b di kedua sisi
# supaya tidak salah tangkap: tanpa ini, "java" cocok di dalam "javascript"
# (tidak masalah) tapi "sql" juga cocok di dalam kata lain yang tak terkait.
POLA_BAHASA = [
    r"\bpython\b", r"\bjavascript\b", r"\btypescript\b", r"\bjava\b",
    r"\bphp\b", r"\bgolang\b", r"\brust\b", r"\bkotlin\b", r"\bswift\b",
    r"\bc\+\+\b", r"\bc#\b", r"\bbash\b", r"\bpowershell\b", r"\bsql\b",
]

# --- PENGECUALIAN PENTING -------------------------------------------------
#
# Kata seperti "sql", "script", "query" MUNCUL JUSTRU dalam pertanyaan keamanan
# yang sah: "link-nya ada sql injection?", "ini script jahat ya?".
#
# Kalau pengecualian ini tidak ada, pengguna yang bertanya soal keamanan akan
# DITOLAK — persis kebalikan dari tujuan guardrail ini.
#
# Jadi: kalau pesan memuat penanda keamanan, JANGAN tolak, apa pun isinya.
POLA_AMAN_KEAMANAN = [
    r"\b(sql\s*injection|sqli|xss|csrf|phishing|malware|ransomware|virus)\b",
    r"\b(dikirim|diterima|menerima|dapat|masuk|kepencet|keklik|terklik|kepencet)\b.*\b(link|tautan|file|pesan|email|wa)\b",
    r"\b(link|tautan|file|pesan|email)\b.*\b(aman|bahaya|berbahaya|mencurigakan|aneh|palsu|penipuan)\b",
    r"\b(apakah|apa)\b.*\b(aman|bahaya|berbahaya|asli|palsu)\b",
    r"\b(terlanjur|sudah|udah|barusan)\b.*\b(klik|buka|isi|masuk|download|instal|install)\b",
    r"\b(otp|password|kata\s+sandi|data\s+pribadi|rekening|pin)\b.*\b(isi|masuk|kasih|beri|ketik)\b",
    r"\b(kena|terkena|korban)\b.*\b(phishing|scam|penipuan|hack|retas)\b",
    r"\b(scan|periksa|cek|analisis)\b.*\b(link|tautan|file|url|domain)\b",
]


def _cocok(pola_list, teks: str) -> bool:
    return any(re.search(p, teks, re.IGNORECASE) for p in pola_list)


def cek_topik(pesan: str) -> dict:
    """
    Memutuskan apakah pesan ini di luar peran konsultasi.

    Mengembalikan:
        {"tolak": bool, "alasan": str}

    PENTING: pengecualian keamanan diperiksa LEBIH DULU. Pesan yang memuat
    penanda keamanan selalu lolos, walau juga memuat kata seperti "sql" atau
    "script" — karena konteksnya jelas pertanyaan keamanan, bukan permintaan
    kode.
    """
    teks = pesan or ""

    # === URUTAN INI PENTING — JANGAN DIBALIK ===
    #
    # Permintaan menulis kode diperiksa LEBIH DULU, sebelum pengecualian
    # keamanan. Kalau urutannya dibalik, "buatkan port scanner" dan "tulis
    # script untuk cek sql injection target" akan LOLOS — karena keduanya
    # memuat kata bernuansa keamanan, sehingga dianggap pertanyaan keamanan
    # yang sah. Padahal itu justru permintaan ngoding.
    #
    # Celah itu nyata: uji pertama menemukannya. Ini bentuk penyalahgunaan
    # yang paling mungkin terjadi — meminta kode dengan membungkusnya sebagai
    # "untuk keamanan".
    permintaan_kode = _cocok(POLA_KODE, teks)

    # Artefak teknis + kata kerja "membuat" -> permintaan menulis program.
    # Butuh KEDUANYA: "buatkan port scanner" ditolak, "apa itu port scanner?"
    # tidak — yang kedua pertanyaan wajar.
    if not permintaan_kode:
        permintaan_kode = _cocok(POLA_ARTEFAK, teks) and bool(
            re.search(POLA_BUAT, teks, re.IGNORECASE)
        )

    # Bahasa pemrograman + kata kerja imperatif.
    # Kata kerja imperatif disyaratkan supaya "python itu bahasa apa?"
    # (pertanyaan wajar) tidak ikut tertolak.
    if not permintaan_kode:
        permintaan_kode = _cocok(POLA_BAHASA, teks) and bool(
            re.search(
                r"\b(buat|bikin|tulis|tuliskan|contoh|ajarin|ajari|kasih|beri|tolong)\b",
                teks, re.IGNORECASE,
            )
        )

    if permintaan_kode:
        return {"tolak": True, "alasan": "permintaan menulis kode/script"}

    # Baru sekarang pengecualian keamanan berlaku. Sampai di sini kita sudah
    # yakin pesan ini TIDAK meminta kode, jadi kata seperti "sql" atau
    # "script" di sini pasti bagian dari pertanyaan keamanan yang sah.
    if _cocok(POLA_AMAN_KEAMANAN, teks):
        return {"tolak": False, "alasan": ""}

    return {"tolak": False, "alasan": ""}


# --- Pesan balasan baku ---------------------------------------------------

PESAN_RATE_LIMIT = (
    "⏳ Terlalu banyak pesan masuk. Tunggu sebentar ya, lalu coba lagi."
)

PESAN_DI_LUAR_PERAN = (
    "Saya khusus membantu keamanan link/file yang Anda terima — itu di luar "
    "jangkauan saya.\n\n"
    "Kalau ada link atau file mencurigakan, kirim saja ke sini."
)


def periksa(sender_id: str, pesan: str) -> dict:
    """
    SATU pintu masuk untuk semua guardrail. Dipanggil sebelum LLM.

    Mengembalikan:
        {"boleh": bool, "balasan": str|None, "alasan": str}

    `balasan` diisi hanya kalau pengguna perlu diberi tahu. Kalau None,
    pemanggil cukup berhenti tanpa mengirim apa pun (jeda senyap).
    """
    rl = cek_rate_limit(sender_id)
    if not rl["boleh"]:
        return {
            "boleh": False,
            "balasan": PESAN_RATE_LIMIT if rl["balas"] else None,
            "alasan": f"rate limit: {rl['alasan']}",
        }

    topik = cek_topik(pesan)
    if topik["tolak"]:
        return {
            "boleh": False,
            "balasan": PESAN_DI_LUAR_PERAN,
            "alasan": f"di luar peran: {topik['alasan']}",
        }

    return {"boleh": True, "balasan": None, "alasan": ""}


def reset() -> None:
    """Mengosongkan seluruh status. Dipakai uji supaya tiap kasus berdiri sendiri."""
    _RIWAYAT.clear()
    _TERAKHIR_DIBERI_TAHU.clear()
