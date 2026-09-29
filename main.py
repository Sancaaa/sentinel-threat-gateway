import os
import re
import uuid
import time
import logging
import threading
import traceback
import requests
from urllib.parse import urlparse
from dotenv import load_dotenv
load_dotenv()

from contextlib import asynccontextmanager
from fastapi import FastAPI, BackgroundTasks, Request, HTTPException, Header
from typing import Optional
from pydantic import BaseModel, field_validator
from typing import List

from scripts.vt_client import get_analysis_vt
from scripts.antrean import Antrean
from scripts.file_scanner import (pindai_file, tingkat_terparah, sha256_file,
                                  temuan as _temuan, URUTAN_TINGKAT as URUTAN_TINGKAT_FILE)
from scripts import file_type as _file_type
from scripts.dom_phishing_detector import analyze_url_heuristics
from scripts.safebrowsing_client import check_url_safebrowsing
from scripts.ai_hermes import generate_hermes_alert, run_hermes_agent
from scripts import chat_guard

# Penanda versi kode. Muncul di log startup DAN di baris [Lapis 5], supaya
# "apakah kode baru sudah jalan di server?" bisa dijawab dari log saja —
# tanpa perlu menjalankan skrip apa pun di server.
# ⚠️  NAIKKAN setiap perubahan perilaku pipeline. Nilai lama
# ("agent-2026-09-23") sempat dipakai dua versi berbeda, sehingga dari log
# server tidak bisa dipastikan versi mana yang berjalan.
_KODE_VERSI = "pemindai-file-2026-09-26b"
logger = logging.getLogger(__name__)


@asynccontextmanager
async def _lifespan(_app):
    # Pekerjaan yang tertinggal saat Core mati/restart dijalankan ulang.
    _pulihkan_antrean()
    yield


app = FastAPI(title="SENTINEL Core Pipeline", lifespan=_lifespan)

# [C2 FIX] Webhook API Key — diambil dari environment variable.
# Harus diset di .env, akan menolak semua request jika tidak diset.
WEBHOOK_API_KEY = os.getenv("SENTINEL_WEBHOOK_API_KEY", "")

print(f"[Boot] SENTINEL Core Pipeline — kode versi {_KODE_VERSI}")
if not WEBHOOK_API_KEY:
    print("[Boot] ⚠️ SENTINEL_WEBHOOK_API_KEY KOSONG — semua request akan ditolak 401.")

# [C3 FIX] Direktori karantina yang diizinkan untuk file_path.
# Semua file_path yang masuk via webhook HARUS berada di dalam direktori ini.
PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
QUARANTINE_DIR = os.path.abspath(os.path.join(
    PROJECT_ROOT, os.getenv("SENTINEL_QUARANTINE_DIR", "./quarantine")
))
os.makedirs(QUARANTINE_DIR, exist_ok=True)

# Antrean persisten (Fase 6): pekerjaan analisis bertahan dari restart Core.
# Path relatif dihitung dari root proyek, sama seperti karantina.
ANTREAN_DB = os.path.abspath(os.path.join(
    PROJECT_ROOT, os.getenv("SENTINEL_ANTREAN_DB", "./data/antrean.sqlite")))
UMUR_MAKS_ANTREAN_DETIK = 24 * 3600
_ANTREAN_INSTANS = None
_KUNCI_ANTREAN = threading.Lock()


def _antrean() -> Antrean:
    """
    Dibuat saat PERTAMA dipakai, bukan saat impor: mengimpor main.py (uji,
    skrip verifikasi) tidak boleh membuat berkas database di folder proyek.
    """
    global _ANTREAN_INSTANS
    with _KUNCI_ANTREAN:
        if _ANTREAN_INSTANS is None:
            _ANTREAN_INSTANS = Antrean(ANTREAN_DB)
        return _ANTREAN_INSTANS

# [P3] In-memory chat session storage untuk percakapan interaktif.
# Format: { "sender_id": [ {"role": "assistant", "content": "..."}, {"role": "user", "content": "..."}, ... ] }
CHAT_MEMORY = {}

# Sabuk pengaman terakhir anti-pantulan konsultasi.
#
# Kenapa perlu, padahal gateway sudah memblokir pesan isFromMe:
#
# Gerbang di gateway adalah lapis PERTAMA, dan ia hanya sekuat asumsi yang
# dipakai Baileys. Kalau `msg.key.fromMe` salah lapor di satu versi/library,
# atau ada jalur lain yang mengirim balasan bot kembali ke webhook, loop-nya
# hidup lagi — dan loop ini sudah pernah terjadi sekali, biayanya satu
# panggilan DeepSeek per putaran tanpa henti.
#
# Jadi di sini diukur hal yang LEBIH PASTI daripada isFromMe: teksnya sendiri.
# Balasan konsultasi SEBELUMNYA dikirim oleh kita. Kalau pesan yang masuk
# identik dengan balasan terakhir untuk pengguna itu, ia bukan pesan manusia —
# manusia tidak mengirim ulang paragraf yang sama persis.
#
# ⚠️  Ini BUKAN rate limit. chat_guard hanya MENGHAMBAT spam (dan jeda
# senyapnya membuat bot diam, bukan berhenti) — pantulan tetap berjalan saat
# jeda habis. Yang ini MEMUTUS: pengirimannya tidak pernah dilakukan.
_BALASAN_TERAKHIR = {}


# ---------- Pydantic Model untuk Validasi Input (bonus: M7 partial fix) ----------

class IngestPayload(BaseModel):
    sender_id: str
    platform: str
    file_path: Optional[str] = None
    urls: List[str] = []
    original_sender: Optional[str] = None
    original_message: Optional[str] = None
    msg_id: Optional[str] = None
    # Lampiran yang TIDAK diteruskan gateway (terlalu besar / gagal diunduh):
    # {"nama": str, "ukuran_byte": int, "alasan": str}. Tanpa ini pesannya
    # hilang tanpa alert.
    lampiran_dilewati: Optional[dict] = None
    # True = client sendiri mengirim link/file ke BOT untuk dicek ("ini aman?").
    # Hasil SAFE tetap dijawab. False = pemantauan pasif: SAFE tetap senyap.
    diminta_user: bool = False

    @field_validator("platform")
    @classmethod
    def platform_must_be_valid(cls, v):
        allowed = {"telegram", "whatsapp"}
        if v.lower() not in allowed:
            raise ValueError(f"Platform harus salah satu dari: {', '.join(allowed)}")
        return v.lower()


class ChatPayload(BaseModel):
    """[P3] Payload untuk endpoint chat interaktif."""
    sender_id: str
    platform: str
    message: str
    msg_id: Optional[str] = None

    @field_validator("platform")
    @classmethod
    def platform_must_be_valid(cls, v):
        allowed = {"telegram", "whatsapp"}
        if v.lower() not in allowed:
            raise ValueError(f"Platform harus salah satu dari: {', '.join(allowed)}")
        return v.lower()

# ---------- Helper Functions ----------

def verify_api_key(api_key: Optional[str]):
    """[C2 FIX] Verifikasi API Key pada setiap request webhook."""
    if not WEBHOOK_API_KEY:
        # Jika SENTINEL_WEBHOOK_API_KEY belum diset, tolak semua request
        # untuk memaksa operator mengkonfigurasinya.
        raise HTTPException(
            status_code=503,
            detail="Server belum dikonfigurasi: SENTINEL_WEBHOOK_API_KEY belum diset di .env"
        )
    if not api_key or api_key != WEBHOOK_API_KEY:
        raise HTTPException(status_code=403, detail="API Key tidak valid atau tidak disertakan.")


def validate_file_path(file_path: str) -> str:
    """[C3 FIX] Validasi bahwa file_path berada di dalam QUARANTINE_DIR.
    Mencegah SSRF / arbitrary file read via path traversal."""
    if not file_path:
        return None

    real_path = os.path.realpath(file_path)
    quarantine_real = os.path.realpath(QUARANTINE_DIR)

    if not real_path.startswith(quarantine_real + os.sep) and real_path != quarantine_real:
        raise HTTPException(
            status_code=400,
            detail=f"file_path ditolak: path harus berada di dalam direktori karantina ({QUARANTINE_DIR})"
        )

    if not os.path.isfile(real_path):
        raise HTTPException(
            status_code=404,
            detail=f"File tidak ditemukan: {os.path.basename(file_path)}"
        )

    return real_path


def send_alert_to_user(sender_id: str, platform: str, message: str, msg_id: str = None) -> dict:
    """
    Push notifikasi ke pengguna. Mengembalikan dict hasil, TIDAK pernah melempar.

    Kenapa hasilnya dikembalikan dan bukan sekadar dicetak:

    Versi sebelumnya tidak memeriksa status code sama sekali. Selama socket TCP
    tidak error, pengiriman dianggap berhasil — termasuk saat gateway membalas
    401 (API key salah) atau 503 (bot utama belum terhubung ke WhatsApp). Jadi
    analisis berjalan penuh, log terlihat sukses, dan **tidak ada pesan yang
    sampai ke client** tanpa satu pun tanda kegagalan.

    Untuk lomba ini penting: "alert tidak sampai" adalah kegagalan yang paling
    terlihat oleh juri, dan sebelumnya gejalanya tidak bisa dibedakan dari sukses.

    Setiap status code diperlakukan berbeda karena tindakan yang dibutuhkan
    operator berbeda — 401 berarti perbaiki konfigurasi, 503 berarti tunggu bot
    tersambung, 400 berarti ada bug di pemanggil.

    Returns:
        dict: {"ok": bool, "status_code": int|None, "error": str|None, "kategori": str}
    """
    platform = (platform or "").lower()

    if platform == "telegram":
        token = os.getenv("TELEGRAM_BOT_TOKEN")
        if not token:
            print("[ALERT GAGAL] TELEGRAM_BOT_TOKEN tidak diset — pesan tidak dikirim.")
            return {"ok": False, "status_code": None, "kategori": "konfigurasi",
                    "error": "TELEGRAM_BOT_TOKEN tidak diset"}

        url = f"https://api.telegram.org/bot{token}/sendMessage"
        payload = {"chat_id": sender_id, "text": message, "parse_mode": "Markdown"}
        if msg_id:
            payload["reply_to_message_id"] = msg_id
        try:
            resp = requests.post(url, json=payload, timeout=10)
        except Exception as e:
            print(f"[ALERT GAGAL] Telegram tidak bisa dihubungi: {e}")
            return {"ok": False, "status_code": None, "kategori": "jaringan", "error": str(e)}

        # Telegram memakai 200 + {"ok": false} untuk kegagalan logis (mis.
        # chat_id tidak dikenal), jadi status code saja TIDAK cukup — badan
        # responsnya wajib dibaca. Ini berbeda dari gateway WhatsApp kita yang
        # memakai status code sungguhan.
        try:
            body = resp.json()
        except Exception:
            body = {}

        if resp.status_code == 200 and body.get("ok", True):
            return {"ok": True, "status_code": 200, "error": None, "kategori": "terkirim"}

        detail = body.get("description") or resp.text[:200]

        print(f"[ALERT GAGAL] Telegram menolak (HTTP {resp.status_code}): {detail}")
        return {"ok": False, "status_code": resp.status_code, "kategori": "ditolak",
                "error": detail}

    elif platform == "whatsapp":
        wa_url = "http://127.0.0.1:3000/api/send-message"
        payload = {"number": sender_id, "message": message}
        if msg_id:
            payload["quote_id"] = msg_id
        try:
            # [C2 FIX] Gunakan header X-API-Key untuk autentikasi ke WA Gateway
            resp = requests.post(wa_url, json=payload,
                                 headers={"X-API-Key": WEBHOOK_API_KEY}, timeout=10)
        except Exception as e:
            # Tidak bisa dihubungi sama sekali — hampir selalu berarti gateway
            # belum jalan. Ini penyebab paling sering "alert tidak sampai".
            print(f"[ALERT GAGAL] WA Gateway tidak bisa dihubungi di {wa_url}: {e}")
            print("[ALERT GAGAL]   -> Pastikan gateway jalan di port 3000.")
            return {"ok": False, "status_code": None, "kategori": "jaringan", "error": str(e)}

        if resp.status_code == 200:
            return {"ok": True, "status_code": 200, "error": None, "kategori": "terkirim"}

        # Pemetaan status gateway -> tindakan. Lihat wa_gateway/index.js:1157-1205.
        sebab = {
            400: "permintaan tidak valid (bug di pemanggil)",
            401: "API key gateway tidak cocok — periksa SENTINEL_WEBHOOK_API_KEY di kedua .env",
            503: "bot utama belum terhubung ke WhatsApp — alert tidak mungkin terkirim sekarang",
            500: "gateway gagal mengirim ke WhatsApp",
        }.get(resp.status_code, "sebab tidak dikenal")

        body = ""
        try:
            body = resp.json().get("error", "")
        except Exception:
            body = resp.text[:200]

        print(f"[ALERT GAGAL] WA Gateway menolak (HTTP {resp.status_code}): {sebab}")
        if body:
            print(f"[ALERT GAGAL]   -> {body}")
        return {"ok": False, "status_code": resp.status_code, "kategori": "ditolak",
                "error": f"{sebab} | {body}"}

    else:
        print(f"[ALERT GAGAL] Platform '{platform}' tidak dikenal — pesan tidak dikirim.")
        return {"ok": False, "status_code": None, "kategori": "konfigurasi",
                "error": f"Platform tidak dikenal: {platform}"}

# Urutan keparahan. Dipakai untuk memutuskan apakah alert dikirim.
SEVERITY_ORDER = ["SAFE", "SUSPICIOUS", "HIGH", "CRITICAL"]
HERMES_RISK_STATUS = {"SAFE": "SAFE", "SUSPICIOUS": "SUSPICIOUS", "MALICIOUS": "HIGH"}

# Status yang layak dikirim ke user. "SAFE" sengaja TIDAK ada di sini:
# keputusan user — lebih baik senyap daripada membanjiri client dengan pesan
# "aman" sampai alert yang benar-benar berbahaya tenggelam.
ALERTING_STATUSES = frozenset(SEVERITY_ORDER[1:])


def _hermes_status_to_core(status: Optional[str], msg_id: Optional[str] = None) -> Optional[str]:
    """Kontrak Hermes -> Core; None berarti tidak ada keputusan tambahan."""
    if status is None:
        return None
    if isinstance(status, str) and status in HERMES_RISK_STATUS:
        return HERMES_RISK_STATUS[status]
    # Status mentah bisa memuat teks dari model; jangan salin ke log.
    logger.warning("Status risiko tidak dikenal; memakai SUSPICIOUS (msg_id=%r)", msg_id)
    return "SUSPICIOUS"


def _worse(a: str, b: Optional[str], *, msg_id: Optional[str] = None) -> str:
    """Gabungkan keputusan tanpa menurunkan risiko deterministik."""
    if a not in SEVERITY_ORDER:
        a = _hermes_status_to_core(a, msg_id) or "SAFE"
    if b is None:
        return a
    if b not in SEVERITY_ORDER:
        b = _hermes_status_to_core(b, msg_id)
    ia = SEVERITY_ORDER.index(a)
    ib = SEVERITY_ORDER.index(b)
    return a if ia >= ib else b


def _weak_signals(heuristics: dict) -> list:
    """
    Sinyal lemah sebuah URL: tidak cukup untuk memvonis, tapi cukup untuk curiga.

    Inilah yang membedakan zona abu-abu dari "aman": tidak ada scanner yang
    bilang berbahaya, tapi ada beberapa hal yang tidak beres. Pipeline
    deterministik tidak bisa memutuskan di sini — itulah alasan Hermes dipanggil.
    """
    signals = []

    if not heuristics:
        return signals

    if heuristics.get("has_password_field"):
        signals.append("halaman meminta password")

    # `is_phishing_suspected` dari dom_phishing_detector (True kalau skor
    # indikator melewati ambangnya). Ini sinyal paling berbobot yang ada.
    if heuristics.get("is_phishing_suspected"):
        signals.append("heuristik DOM mencurigai phishing")

    for ind in heuristics.get("indicators", []) or []:
        if not isinstance(ind, str):
            continue
        # Indikator kegagalan pengambilan halaman BUKAN sinyal phishing.
        # Domain mati, situs yang memblokir scraper, dan IP lokal semuanya
        # menghasilkan baris ini — kalau dihitung, setiap URL yang tidak bisa
        # di-fetch akan memicu penyelidikan agent tanpa alasan.
        if ind.startswith("Gagal mengambil DOM halaman"):
            continue
        if ind not in signals:
            signals.append(ind)

    # Verdict SUSPICIOUS adalah sinyal tersendiri, meski indicators kosong.
    if heuristics.get("risk_verdict") == "SUSPICIOUS" and not signals:
        signals.append("heuristik URL menandai mencurigakan")

    return signals


def _temuan_lampiran_dilewati(info: dict) -> dict:
    """Temuan untuk lampiran yang tidak bisa dipindai karena tidak sampai ke Core."""
    nama = str((info or {}).get("nama") or "lampiran")[:120]
    ukuran = int((info or {}).get("ukuran_byte") or 0)
    alasan = str((info or {}).get("alasan") or "tidak diketahui")[:120]
    ext = os.path.splitext(nama)[1].lower()
    program = ext in {".apk", ".exe", ".msi", ".jar", ".scr", ".bat", ".cmd",
                      ".ps1", ".vbs", ".js", ".hta"} | _file_type.EKSTENSI_SKRIP
    mb = f" ({ukuran / 1024 / 1024:.0f} MB)" if ukuran else ""
    return _temuan(
        "LAMPIRAN_TIDAK_DIPINDAI", "HIGH" if program else "SUSPICIOUS",
        f"Lampiran '{nama}'{mb} tidak bisa dipindai: {alasan}. Isinya BELUM "
        f"diperiksa — jangan {'instal atau jalankan' if program else 'buka'} "
        f"sebelum Anda yakin sumbernya.")


# Jadwal cek ulang hasil VirusTotal untuk program yang baru diunggah (detik
# setelah unggah). VirusTotal biasanya selesai dalam 1-3 menit.
VT_CEK_ULANG_DETIK = (120, 240, 480)


def _jadwalkan(detik: float, fn) -> threading.Timer:
    """Titik tukar untuk uji: produksi memakai Timer daemon."""
    t = threading.Timer(detik, fn)
    t.daemon = True
    t.start()
    return t


def _cek_ulang_vt(analysis_id: str, sender_id: str, platform: str, nama_file: str,
                  msg_id: Optional[str], sisa: tuple) -> None:
    """
    Ambil hasil VirusTotal untuk unggahan sebelumnya; kirim ALERT SUSULAN kalau
    ternyata berbahaya. Hilang saat proses restart (jadwalnya di memori) —
    diterima: alert utama sudah terkirim/senyap berdasarkan pemeriksaan lokal.
    """
    konteks = f"msg_id={msg_id!r}"
    try:
        r = get_analysis_vt(analysis_id)
        if r.get("checked") and r.get("completed"):
            positif = r.get("positives", 0)
            if positif > 0:
                print(f"[VT-Susulan] {konteks} {positif} mesin menandai berbahaya — alert susulan.")
                send_alert_to_user(sender_id, platform, (
                    f"🚨 *PEMBARUAN SENTINEL — FILE BERBAHAYA*\n\n"
                    f"File *{nama_file}* yang Anda terima tadi baru selesai dipindai "
                    f"VirusTotal: *{positif} mesin antivirus* menandainya BERBAHAYA.\n\n"
                    f"Jangan buka/instal. Kalau sudah terlanjur diinstal, hapus aplikasinya, "
                    f"putuskan internet, dan ganti PIN/kata sandi penting dari perangkat lain."
                ), msg_id)
            else:
                print(f"[VT-Susulan] {konteks} VirusTotal selesai: 0 mesin menandai berbahaya.")
            return
        if sisa:
            _jadwalkan(sisa[0], lambda: _cek_ulang_vt(
                analysis_id, sender_id, platform, nama_file, msg_id, sisa[1:]))
        else:
            print(f"[VT-Susulan] {konteks} hasil VirusTotal tidak tersedia setelah semua percobaan.")
    except Exception as e:
        print(f"[VT-Susulan] {konteks} gagal: {type(e).__name__}")


def _rantai_redirect(url: str) -> dict:
    """
    Sinyal + fakta rantai redirect (lihat `redirect_chain.analisis_rantai`),
    dibungkus supaya TIDAK PERNAH menggagalkan pipeline.

    Kenapa dipisah dari `_weak_signals`: fungsi itu murni (tidak menyentuh
    jaringan), sedangkan yang ini melakukan permintaan HTTP dan whois. Kalau
    keduanya digabung, uji `_weak_signals` yang tidak butuh jaringan jadi ikut
    butuh jaringan — dan lebih buruk lagi, satu timeout di sini bisa membatalkan
    seluruh penilaian URL kalau tidak ditangkap.

    Modul `redirect_chain` sudah menangkap semua kesalahannya sendiri; ini
    lapis kedua untuk hal yang tidak terduga.
    """
    try:
        from scripts.redirect_chain import analisis_rantai
        return analisis_rantai(url)
    except Exception as e:
        print(f"    [!] Sinyal rantai redirect dilewati untuk {url}: "
              f"{type(e).__name__}: {e}")
        return {"sinyal": [], "diperiksa": False}


# ---------- Kecepatan pipeline (docs/RENCANA_PEMINDAI_FILE.md §6) ----------
#
# Diukur sebelum perubahan ini (server uvicorn sungguhan, jaringan ditiru):
# PDF berisi 40 link butuh ± 3,8 menit karena setiap link dicek BERURUTAN
# (buka halaman + Safe Browsing + rantai redirect/whois ≈ 4,4 dtk per link) dan
# jumlah link dari isi file tidak dibatasi. Hermes sendiri ± 25 dtk.

BATAS_URL_PESAN = 10        # sama dengan batas gateway
BATAS_URL_FILE = 15         # link dari ISI file, setelah dedup per domain
PEKERJA_URL = 8             # link dicek paralel
BATAS_TAHAP_URL_DETIK = 30
BATAS_HERMES_DETIK = 60
BATAS_PIPELINE_DETIK = 90

# K7: analisis yang boleh berjalan BERSAMAAN. Sisanya antre. Nilai bawaan 4:
# cukup untuk beberapa pesan sekaligus tanpa menembak kuota VirusTotal gratis
# (4/menit) dan LLM secara serentak. Naikkan kalau kuota/server lebih besar.
MAKS_ANALISIS = int(os.getenv("SENTINEL_MAKS_ANALISIS", "4"))
_SLOT_ANALISIS = threading.BoundedSemaphore(MAKS_ANALISIS)

TTL_CACHE_FILE = 24 * 3600  # hasil pindai isi file per SHA-256
TTL_CACHE_URL = 3600        # hasil cek satu URL
TTL_CACHE_HASIL = 3600      # alert akhir untuk pesan yang identik


class _CacheTTL:
    """Cache kecil ber-TTL, aman dipakai banyak thread pipeline sekaligus."""

    def __init__(self, ttl: float, maks: int = 2000):
        self.ttl, self.maks = ttl, maks
        self._isi: dict = {}
        self._kunci = threading.Lock()

    def ambil(self, k):
        with self._kunci:
            v = self._isi.get(k)
            if not v:
                return None
            if time.monotonic() - v[0] > self.ttl:
                del self._isi[k]
                return None
            return v[1]

    def simpan(self, k, nilai):
        with self._kunci:
            if len(self._isi) >= self.maks:
                self._isi.pop(next(iter(self._isi)))
            self._isi[k] = (time.monotonic(), nilai)


_CACHE_FILE = _CacheTTL(TTL_CACHE_FILE)
_CACHE_URL = _CacheTTL(TTL_CACHE_URL)
_CACHE_HASIL = _CacheTTL(TTL_CACHE_HASIL)
_CACHE_OSINT = _CacheTTL(TTL_CACHE_URL)  # jejak publik per domain

# Pesan yang SAMA sedang dianalisis (mis. satu link di grup berisi 5 client):
# yang datang belakangan menunggu hasil yang pertama, bukan menganalisis ulang.
_SEDANG_DIANALISIS: dict = {}
_KUNCI_ANALISIS = threading.Lock()

# Hermes dijalankan di thread terpisah supaya pipeline bisa berhenti menunggu
# setelah BATAS_HERMES_DETIK. Thread-nya sendiri berhenti di batas waktunya.
from concurrent.futures import ThreadPoolExecutor, TimeoutError as _BatasWaktu, wait as _tunggu
_EKSEKUTOR_HERMES = ThreadPoolExecutor(max_workers=8, thread_name_prefix="hermes")


def _host(url: str) -> str:
    from urllib.parse import urlparse
    try:
        return (urlparse(url).hostname or "").lower()
    except Exception:
        return ""


def _pilih_url_file(url_file: list, sudah: list) -> tuple:
    """
    Link dari ISI file: satu per domain, maksimal BATAS_URL_FILE. PDF sungguhan
    sering berisi puluhan link ke domain yang sama (footer, daftar isi) — satu
    per domain sudah cukup untuk menilai domain itu, sisanya hanya memakan waktu.
    Kembalikan (dipilih, jumlah_dilewati).
    """
    host_sudah = {_host(u) for u in sudah}
    dipilih, dilewati = [], 0
    for u in url_file:
        h = _host(u)
        if u in sudah or u in dipilih or (h and h in host_sudah):
            continue
        if len(dipilih) >= BATAS_URL_FILE:
            dilewati += 1
            continue
        dipilih.append(u)
        host_sudah.add(h)
    return dipilih, dilewati


BATAS_HALAMAN_CLAMAV = 2 * 1024 * 1024


def _clamav_halaman(url: str) -> dict:
    """
    Pindai HTML halaman sebuah link dengan ClamAV (signature Html.Phishing.*,
    JS jahat, dll.). Tiga keadaan sama dengan `clamav_client`; halaman yang
    tidak bisa diunduh = TIDAK dipindai, bukan bersih. Tidak pernah melempar.
    """
    try:
        from scripts.clamav_client import pindai_bytes
        isi = b""
        with requests.get(url, timeout=4, stream=True, allow_redirects=True,
                          headers={"User-Agent": "Mozilla/5.0 (SENTINEL)"}) as r:
            for potong in r.iter_content(64 * 1024):
                isi += potong
                if len(isi) >= BATAS_HALAMAN_CLAMAV:
                    break
        return pindai_bytes(isi[:BATAS_HALAMAN_CLAMAV], timeout=10)
    except Exception as e:
        return {"status": "ERROR", "checked": False,
                "error": f"halaman tidak bisa diunduh untuk ClamAV ({type(e).__name__})"}


_KATA_PENIPUAN = ("penipuan", "scam", "phishing", "fraud", "hoax", "palsu", "modus", "malware")


def _osint_domain(host: str) -> dict:
    """
    Jejak publik sebuah domain (DuckDuckGo lewat `perform_osint_search_detail`).

        {"diperiksa": bool, "jumlah": int, "kaitan_penipuan": bool}

    Hanya menghitung dan mencocokkan kata — isi hasil pencarian tidak pernah
    diteruskan ke user (teksnya dikendalikan pihak luar). `kaitan_penipuan`
    hanya True kalau hasil yang MENYEBUT domain itu juga memuat kata penipuan.
    Di-cache per domain; dipanggil hanya untuk cek yang diminta user supaya
    pemantauan grup tidak membanjiri DuckDuckGo. Tidak pernah melempar.
    """
    host = (host or "").lower().removeprefix("www.")
    if not host:
        return {"diperiksa": False}
    tersimpan = _CACHE_OSINT.ambil(host)
    if tersimpan is not None:
        return tersimpan
    try:
        from scripts.ai_hermes import perform_osint_search_detail, OSINT_KOSONG
        detail = perform_osint_search_detail(f'"{host}"')
    except Exception as e:
        print(f"    [!] OSINT domain dilewati: {type(e).__name__}")
        return {"diperiksa": False}
    if detail.get("penyedia") is None:
        return {"diperiksa": False}  # semua penyedia gagal — jangan di-cache
    baris = [] if detail["hasil"] == OSINT_KOSONG else \
        [b.lower() for b in detail["hasil"].splitlines() if b.strip()]
    hasil = {"diperiksa": True, "jumlah": len(baris),
             "kaitan_penipuan": any(host in b and any(k in b for k in _KATA_PENIPUAN)
                                    for b in baris)}
    _CACHE_OSINT.simpan(host, hasil)
    return hasil


def _analisis_satu_url(url: str) -> dict:
    """Satu URL: heuristik + Safe Browsing + ClamAV + (bila perlu) rantai redirect."""
    tersimpan = _CACHE_URL.ambil(url)
    if tersimpan is not None:
        return tersimpan
    heuristics = analyze_url_heuristics(url)
    gsb_result = check_url_safebrowsing(url)
    clamav = _clamav_halaman(url)
    data = {"url": url, "heuristics": heuristics, "safe_browsing": gsb_result,
            "clamav": clamav}
    if clamav.get("found"):
        print(f"    -> ClamAV: halaman {url} TERDETEKSI {clamav.get('nama')}")
    elif not clamav.get("checked"):
        print(f"    [!] ClamAV TIDAK memindai halaman {url} — {clamav.get('error')}")

    # `is_threat` tidak ada saat Safe Browsing SKIPPED/ERROR — "tidak bisa
    # memeriksa" tidak boleh terbaca sebagai "diperiksa, bersih".
    diperiksa = "is_threat" in gsb_result
    data["safe_browsing_checked"] = diperiksa
    if not diperiksa:
        alasan = gsb_result.get("error") or gsb_result.get("reason") or gsb_result.get("status")
        print(f"    [!] Safe Browsing TIDAK memeriksa {url} — {alasan}")
        data["safe_browsing_unchecked_reason"] = alasan

    data["berbahaya"] = bool(heuristics.get("risk_verdict") == "PHISHING_RISK"
                             or gsb_result.get("is_threat") or clamav.get("found"))
    data["sinyal_lemah"] = []
    if not data["berbahaya"]:
        # Rantai redirect hanya untuk URL yang belum terbukti berbahaya: hasilnya
        # tidak mengubah vonis URL berbahaya, tapi ongkos waktunya nyata.
        sig = list(_weak_signals(heuristics))
        rantai = _rantai_redirect(url)
        # Faktanya disimpan untuk menjelaskan hasil ke user (`_alasan_url`).
        data["rantai"] = rantai
        sig_rantai = list(rantai.get("sinyal") or [])
        if sig_rantai:
            sig += sig_rantai
            data["redirect_signals"] = sig_rantai
        data["sinyal_lemah"] = sig
    _CACHE_URL.simpan(url, data)
    return data


def _analisis_url_paralel(urls: list, batas_detik: float) -> tuple:
    """
    Cek semua URL paralel dengan batas waktu. Kembalikan (hasil, tidak_selesai).
    URL yang tidak selesai TIDAK dianggap aman — dilaporkan terpisah.
    """
    eks = ThreadPoolExecutor(max_workers=min(PEKERJA_URL, max(1, len(urls))),
                             thread_name_prefix="cek-url")
    futures = {eks.submit(_analisis_satu_url, u): u for u in urls}
    selesai, belum = _tunggu(futures, timeout=max(0.1, batas_detik))
    eks.shutdown(wait=False, cancel_futures=True)
    hasil = []
    for f, u in futures.items():  # urutan asli dipertahankan
        if f in selesai:
            try:
                hasil.append(f.result())
            except Exception as e:
                print(f"    [!] Cek URL gagal untuk {u}: {type(e).__name__}")
                hasil.append({"url": u, "berbahaya": False, "error": type(e).__name__,
                              "sinyal_lemah": [f"pemeriksaan gagal ({type(e).__name__})"]})
    return hasil, [u for f, u in futures.items() if f in belum]


def _jinakkan_url(url: str) -> str:
    """URL di dalam alert tidak boleh bisa langsung diklik (hxxp, [.])."""
    return url.replace("http://", "hxxp://").replace("https://", "hxxps://").replace(".", "[.]")


_JUDUL_RISIKO = {
    "CRITICAL": "🚨 *SENTINEL — BAHAYA*",
    "HIGH": "⚠️ *SENTINEL — BERISIKO TINGGI*",
    "SUSPICIOUS": "⚠️ *SENTINEL — MENCURIGAKAN*",
}


# Jenis ancaman Google Safe Browsing -> (nama, akibatnya bagi korban).
_JENIS_ANCAMAN_GSB = {
    "MALWARE": ("malware",
                "situs ini diketahui menyebarkan program jahat yang bisa mencuri data atau merusak HP"),
    "SOCIAL_ENGINEERING": ("phishing/penipuan",
                           "halaman ini meniru situs resmi untuk mencuri password, OTP, atau data rekening"),
    "UNWANTED_SOFTWARE": ("software tidak diinginkan",
                          "situs ini menawarkan aplikasi yang diam-diam mengubah atau memata-matai perangkat"),
    "POTENTIALLY_HARMFUL_APPLICATION": ("aplikasi berbahaya",
                                        "aplikasi dari situs ini berpotensi membahayakan HP dan data Anda"),
}


def _umur_terbaca(hari: int) -> str:
    if hari >= 365:
        return f"±{hari // 365} tahun"
    if hari >= 60:
        return f"±{hari // 30} bulan"
    return f"{hari} hari"


def _alasan_osint(osint: Optional[dict], host: str) -> Optional[str]:
    if not osint:
        return None  # OSINT tidak diminta untuk pesan ini
    if not osint.get("diperiksa"):
        return "OSINT: pencarian jejak publik gagal dijalankan — belum diperiksa"
    if osint.get("kaitan_penipuan"):
        return (f"OSINT: ada hasil pencarian publik yang mengaitkan *{host}* dengan "
                f"penipuan/scam — perlu ekstra hati-hati")
    if not osint.get("jumlah"):
        return (f"OSINT: *{host}* hampir tidak punya jejak publik di internet — situs "
                f"yang tidak dikenal perlu diwaspadai")
    return (f"OSINT: *{host}* dikenal publik, dan hasil pencarian teratas tidak "
            f"memuat laporan penipuan")


def _alasan_clamav(d: dict) -> Optional[str]:
    c = d.get("clamav")
    if not c:
        return None
    if c.get("found"):
        return f"Antivirus ClamAV mendeteksi isi halaman sebagai *{c.get('nama')}*"
    if c.get("checked"):
        return "Antivirus ClamAV memindai isi halaman: tidak ada kode jahat terdeteksi"
    return "Antivirus ClamAV tidak sempat memindai isi halaman"


def _alasan_url(d: dict, maks: int = 3, osint: Optional[dict] = None) -> list:
    """
    Alasan di balik vonis satu URL, untuk dibaca user. Hanya dari hasil
    pemeriksa (`_analisis_satu_url`) — tidak ada kalimat yang tidak didukung
    data. Pemeriksaan yang TIDAK jalan disebut apa adanya, bukan dianggap lulus.

    Judul halaman sengaja TIDAK dikutip: teks itu dikendalikan pemilik situs,
    dan penipu bisa menitipkan ajakan ("Login di sini ...") lewat pesan kita.
    """
    heur = d.get("heuristics") or {}
    gsb = d.get("safe_browsing") or {}
    rantai = d.get("rantai") or {}
    semua = [i for i in heur.get("indicators") or [] if isinstance(i, str)]
    halaman_terbaca = bool(heur) and not any(i.startswith("Gagal mengambil DOM") for i in semua)
    indikator = [i for i in semua if not i.startswith("Gagal mengambil DOM")]

    # Domain ditulis dijinakkan ([.]) supaya WhatsApp tidak menjadikannya link.
    host = (urlparse(d.get("url") or "").hostname or "").removeprefix("www.")
    host_aman = host.replace(".", "[.]")
    teks_osint = _alasan_osint(osint, host_aman) if host else None
    teks_clamav = _alasan_clamav(d)

    if d.get("berbahaya"):
        alasan = []
        if gsb.get("is_threat"):
            tipe = gsb.get("threat_type")
            nama, akibat = _JENIS_ANCAMAN_GSB.get(tipe, (tipe or "ancaman", ""))
            alasan.append(f"Google Safe Browsing mencatatnya sebagai *{nama}*"
                          + (f" — {akibat}" if akibat else ""))
        if (d.get("clamav") or {}).get("found"):
            alasan.append(teks_clamav)
        alasan += indikator
        if teks_osint and (osint or {}).get("kaitan_penipuan"):
            alasan.append(teks_osint)
        return alasan[:maks]

    alasan = [("Tidak ada di daftar hitam Google Safe Browsing (database situs "
               "phishing & malware milik Google)")
              if d.get("safe_browsing_checked")
              else "Google Safe Browsing tidak sempat memeriksa link ini"]
    alasan += [t for t in (teks_clamav, teks_osint) if t]

    umur = rantai.get("umur_hari")
    if isinstance(umur, int) and umur >= 30:
        alasan.append(f"Domain sudah terdaftar {_umur_terbaca(umur)} — situs penipuan "
                      f"biasanya baru dibuat beberapa hari/minggu")

    if not indikator:
        alasan.append("Nama domain tidak memakai akhiran berisiko (.xyz, .top, dll.) "
                      "dan tidak mencatut nama bank/layanan")

    if not halaman_terbaca:
        alasan.append("Isi halaman tidak bisa dibuka untuk diperiksa")
    elif not heur.get("has_password_field"):
        alasan.append("Halaman tidak berisi formulir password atau data login")

    if rantai.get("diperiksa") and not d.get("redirect_signals"):
        hop = rantai.get("jumlah_hop") or 0
        akhir = rantai.get("domain_akhir")
        alasan.append("Link langsung menuju situsnya, tanpa pengalihan tersembunyi"
                      if hop == 0 or not akhir
                      else f"Dialihkan {hop}x, tujuan akhirnya tetap "
                           f"*{akhir.replace('.', '[.]')}*")

    # Sinyal lemah yang dinilai Hermes tidak cukup untuk curiga tetap
    # disebutkan — tepat setelah Safe Browsing, supaya tidak terpotong `maks`.
    catatan = [f"Catatan: {s}" for s in d.get("sinyal_lemah") or []]
    return (alasan[:1] + catatan + alasan[1:])[:maks]


def _teks_luar(s: str, maks: int = 40) -> str:
    """
    Nama pengirim/grup dikendalikan pihak luar (pushName, subject grup). Tanpa
    dibersihkan, penipu bisa menamai dirinya "✅ SENTINEL: aman" atau menitipkan
    link yang jadi bisa diklik di pesan kita.
    """
    s = re.sub(r"[\r\n*_~`]", " ", str(s or ""))
    s = re.sub(r"\s+", " ", s).strip()
    s = re.sub(r"(?<=\w)\.(?=\w)", "[.]", s).replace("://", "[:]//")
    return s if len(s) <= maks else s[:maks - 1].rstrip() + "…"


def _nama_file_aman(nama: str) -> str:
    """Seperti `_teks_luar`, tapi titik ekstensi terakhir dibiarkan terbaca."""
    dasar, ekst = os.path.splitext(str(nama or ""))
    ekst = re.sub(r"[^\w.]", "", ekst)[:10]
    return _teks_luar(dasar, 55) + ekst


_NAMA_JENIS_FILE = {"apk": "aplikasi Android (APK)", "exe": "program Windows (EXE)",
                    "msi": "installer Windows (MSI)", "pdf": "dokumen PDF",
                    "gambar": "gambar", "skrip": "skrip"}


def _ukuran_terbaca(b: int) -> str:
    if b >= 1024 * 1024:
        return f"{b / 1024 / 1024:.1f} MB".replace(".", ",")
    return f"{max(1, b // 1024)} KB"


def _info_file(file_path: Optional[str], hasil_file: Optional[dict],
               lampiran_dilewati: Optional[dict]) -> tuple:
    """(jenis_file, ukuran_byte) untuk ringkasan; (None, None) kalau tidak ada file."""
    if file_path:
        try:
            ukuran = os.path.getsize(file_path)
        except OSError:
            ukuran = None
        return (hasil_file or {}).get("jenis", ""), ukuran
    if lampiran_dilewati:
        return "", lampiran_dilewati.get("ukuran_byte") or None
    return None, None


def _susun_ringkasan(original_sender: Optional[str], diminta_user: bool, jumlah_url: int,
                     jenis_file: Optional[str] = None, ukuran_file: Optional[int] = None) -> list:
    """
    Blok "📋 Info pesan": dari siapa, di mana, dan apa isinya. Hanya untuk
    pesan yang disusun deterministik — alert Hermes sudah memuat pengirim
    (lihat SYSTEM_PROMPT di ai_hermes.py).
    """
    if diminta_user:
        dari = "Anda sendiri — dikirim ke SENTINEL untuk dicek"
    else:
        s = str(original_sender or "")
        m = re.match(r"^(.*) di Grup '(.*)'$", s)
        if m:
            dari = f"*{_teks_luar(m.group(1))}* di grup *{_teks_luar(m.group(2))}*"
        elif s.endswith(" di Grup Tidak Diketahui"):
            dari = f"*{_teks_luar(s[:-len(' di Grup Tidak Diketahui')])}* di sebuah grup"
        else:
            dari = f"*{_teks_luar(s or 'Tidak diketahui')}* lewat chat pribadi"

    isi = []
    if jenis_file is not None:
        nama = ("" if jenis_file in ("", "tidak_dikenal")
                else _NAMA_JENIS_FILE.get(jenis_file, jenis_file.replace("_", " ")))
        isi.append("1 file" + (f" {nama}" if nama else "")
                   + (f", {_ukuran_terbaca(ukuran_file)}" if ukuran_file else ""))
    if jumlah_url:
        isi.append(f"{jumlah_url} link")
    baris = ["📋 *Info pesan*", f"• Dari: {dari}"]
    if isi:
        baris.append(f"• Isi: {' + '.join(isi)}")
    return baris + [""]


def _susun_alert_deterministik(risk: str, nama_file: Optional[str], temuan_file: list,
                               url_berbahaya: list, catatan: list,
                               alasan_url: Optional[list] = None,
                               ringkasan: Optional[list] = None) -> str:
    """
    Alert tanpa LLM: dipakai saat bukti sudah pasti (CRITICAL — tidak perlu
    menunggu Hermes) atau saat Hermes melewati batas waktu. Setiap kalimat
    berasal dari temuan pemindai, bukan tebakan.
    """
    baris = [_JUDUL_RISIKO.get(risk, _JUDUL_RISIKO["SUSPICIOUS"]), ""] + (ringkasan or [])
    if nama_file:
        baris.append(f"File: *{_nama_file_aman(nama_file)}*")
    for u in url_berbahaya[:5]:
        baris.append(f"Link berbahaya: {_jinakkan_url(u)}")
    temuan_utama = sorted((t for t in temuan_file if t["tingkat"] != "INFO"),
                          key=lambda t: URUTAN_TINGKAT_FILE.index(t["tingkat"]), reverse=True)
    alasan_url = list(dict.fromkeys(alasan_url or []))
    if temuan_utama or catatan or alasan_url:
        baris += ["", "*Kenapa berbahaya:*" if alasan_url and not temuan_utama
                  else "*Yang ditemukan:*"]
        for a in alasan_url[:4]:
            baris.append(f"• {a}")
        for t in temuan_utama[:6]:
            baris.append(f"• {t['penjelasan']}")
        for c in catatan[:3]:
            baris.append(f"• {c}")
    baris += ["", "*Yang harus dilakukan:*",
              "• Jangan buka, klik, atau instal.",
              "• Jangan masukkan PIN, OTP, atau kata sandi apa pun.",
              "• Kalau sudah terlanjur, balas pesan ini untuk dibantu langkah selanjutnya."]
    return "\n".join(baris)


def _susun_jawaban_aman(urls: list, nama_file: Optional[str],
                        hasil_file: Optional[dict] = None,
                        ringkasan: Optional[list] = None) -> str:
    """
    Jawaban untuk link/file yang DIKIRIM client ke bot dan hasilnya SAFE.
    Sengaja tidak menjanjikan "pasti aman": pemeriksaan hanya bisa bilang
    tidak ada tanda bahaya yang ditemukan — dan menyebut apa saja yang dicek.
    """
    baris = ["✅ *SENTINEL — TIDAK DITEMUKAN TANDA BAHAYA*", ""] + (ringkasan or [])
    ada_alasan = False
    if nama_file:
        baris.append(f"File: *{_nama_file_aman(nama_file)}*")
        tf = (hasil_file or {}).get("threat_findings") or {}
        if "clamav_checked" in tf:
            baris.append("• Antivirus ClamAV memindai file ini: tidak ada virus terdeteksi"
                         if tf["clamav_checked"]
                         else "• Antivirus ClamAV tidak sempat memindai file ini")
            ada_alasan = True
    for u in urls[:3]:
        baris.append(f"Link: {_jinakkan_url(u)}")
        # Hasil cek URL biasanya masih di cache (TTL sama dengan cache hasil);
        # kalau sudah kedaluwarsa, cek ulang — cepat dan ikut di-cache lagi.
        try:
            d = _CACHE_URL.ambil(u) or _analisis_satu_url(u)
        except Exception as e:
            print(f"    [!] Alasan untuk jawaban aman tidak tersedia: {type(e).__name__}")
            continue
        osint = _osint_domain(urlparse(u).hostname or "")
        for a in _alasan_url(d, maks=7 if len(urls) == 1 else 3, osint=osint):
            baris.append(f"• {a}")
            ada_alasan = True
    if not ada_alasan:
        baris += ["", "Pemeriksaan kami tidak menemukan tanda phishing atau malware."]
    baris += ["", "Tetap waspada: jangan masukkan password, OTP, PIN, atau data "
              "rekening kalau halamannya memintanya tanpa alasan jelas."]
    return "\n".join(baris)


_LENCANA_STATUS = {
    "SAFE": "✅ *Status: Tidak ditemukan tanda bahaya*",
    "SUSPICIOUS": "⚠️ *Status: Mencurigakan*",
    "HIGH": "⚠️ *Status: Berisiko tinggi*",
    "CRITICAL": "🚨 *Status: BERBAHAYA*",
}

_POLA_TAUTAN = re.compile(
    r"\b(https?://)?((?:[a-z0-9-]+\.)+([a-z]{2,24}))(?![\w-])", re.I)
# Nama file di laporan (`undangan.apk`) bukan domain — jangan dijinakkan.
_EKSTENSI_BUKAN_DOMAIN = {"apk", "pdf", "exe", "msi", "jar", "zip", "rar", "doc", "docx",
                          "xls", "xlsx", "ppt", "pptx", "jpg", "jpeg", "png", "txt", "html",
                          "js", "json"}


def _jinakkan_teks(teks: str) -> str:
    """
    Jinakkan setiap link/domain di teks bebas (laporan LLM) supaya tidak bisa
    diklik. Cukup skema + host: tanpa host yang utuh WhatsApp tidak membuat
    link, dan path (`/forms/...`) tetap terbaca.
    """
    def ganti(m):
        skema, host, tld = m.group(1), m.group(2), m.group(3)
        if not skema and tld.lower() in _EKSTENSI_BUKAN_DOMAIN:
            return m.group(0)
        return ((skema or "").replace("http", "hxxp") + host.replace(".", "[.]"))
    return _POLA_TAUTAN.sub(ganti, teks or "")


def _judul_laporan(baris: str) -> bool:
    b = baris.strip().lstrip("*_ ")
    return bool(b) and (ord(b[0]) >= 0x2600 or ord(b[0]) == 0x2139)


def _hias_laporan_hermes(teks: str, risk: str, ringkasan: Optional[list]) -> str:
    """
    Laporan Hermes + bagian yang TIDAK boleh diserahkan ke LLM:
      - lencana status dari keputusan akhir Core (bisa lebih parah dari
        pendapat Hermes, lihat `_worse`);
      - blok 📋 Info pesan (pengirim/grup sudah dibersihkan);
      - semua link di teks dijinakkan.
    """
    baris = _jinakkan_teks(teks).strip().splitlines()
    if baris and _judul_laporan(baris[0]):
        judul, badan = baris[0], baris[1:]
    else:
        judul, badan = "*🔍 HASIL PENYELIDIKAN SENTINEL*", baris
    while badan and not badan[0].strip():
        badan.pop(0)
    return "\n".join([judul, _LENCANA_STATUS.get(risk, _LENCANA_STATUS["SUSPICIOUS"]), ""]
                     + list(ringkasan or []) + badan).strip()


def _kirim_laporan_susulan(future, risk: str, ringkasan: list, sender_id: str,
                           platform: str, msg_id: Optional[str], log_context: str) -> None:
    """
    Laporan Hermes untuk pesan CRITICAL yang diminta user. Alert singkat sudah
    terkirim lebih dulu (tanpa menunggu Hermes); ini penjelasan lengkapnya.
    Dipanggil sebagai callback future Hermes — tidak boleh melempar.
    """
    try:
        hasil = future.result()
        teks = (hasil or {}).get("alert")
        if not teks:
            print(f"[Pipeline] {log_context} Laporan susulan Hermes kosong — tidak dikirim.")
            return
        teks = _hias_laporan_hermes(teks, risk, ringkasan)
        riwayat = CHAT_MEMORY.get(sender_id)
        if isinstance(riwayat, list):
            riwayat.append({"role": "assistant", "content": teks})
        hasil_kirim = send_alert_to_user(sender_id, platform, teks, msg_id)
        print(f"[Pipeline] {log_context} Laporan susulan Hermes "
              f"{'terkirim' if hasil_kirim.get('ok') else 'GAGAL terkirim'} ke {sender_id}")
    except Exception as e:
        print(f"[Pipeline Error] {log_context} Laporan susulan gagal jenis={type(e).__name__}")


def _jadwalkan_cek_vt(tertunda: dict, file_path: str, sender_id: str, platform: str,
                      msg_id: Optional[str]) -> None:
    """Program yang baru diunggah ke VirusTotal: cek ulang hasilnya di latar belakang."""
    nama_asli = os.path.basename(file_path).split("_", 2)[-1]
    _jadwalkan(VT_CEK_ULANG_DETIK[0], lambda: _cek_ulang_vt(
        tertunda["analysis_id"], sender_id, platform, nama_asli, msg_id,
        VT_CEK_ULANG_DETIK[1:]))


def _analisis_pesan(scan_report, log_context, t_mulai, sisa_waktu, urls_pesan, sha_file,
                    file_path, lampiran_dilewati, sender_id, platform, original_sender,
                    original_message, msg_id, kunci_hasil, diminta_user=False,
                    wadah_susulan: Optional[list] = None):
    """Analisis lengkap satu pesan. Kembalikan (risk, teks_alert)."""
    # --- Lapis 2: PINDAI ISI FILE (scripts/file_scanner.py) ---------------
    #
    # Dulu tiga cabang terpisah (PDF/arsip/Office) dipilih dari EKSTENSI nama
    # file, dan cabang VirusTotal peka huruf besar/kecil (`Undangan.APK` tidak
    # pernah dicek). Sekarang satu orkestrator mengenali jenis dari ISI file.
    hasil_file, temuan_file = None, []
    if file_path:
        print(f"[Lapis 2] {log_context} Memindai isi file...")
        hasil_file = _CACHE_FILE.ambil(sha_file)
        if hasil_file is not None:
            print(f"    -> file identik sudah dipindai (cache {sha_file[:12]}…)")
        else:
            hasil_file = pindai_file(file_path, original_message or "")
            gagal = {"PEMINDAI_GAGAL", "PEMERIKSA_GAGAL"}
            if not any(t["kode"] in gagal for t in hasil_file["temuan"]):
                _CACHE_FILE.simpan(sha_file, hasil_file)
        temuan_file = list(hasil_file["temuan"])
        scan_report["threat_findings"].update(hasil_file["threat_findings"])
        if hasil_file.get("vt_tertunda"):
            _jadwalkan_cek_vt(hasil_file["vt_tertunda"], file_path, sender_id, platform, msg_id)

    # Lampiran yang TIDAK sampai ke Core (terlalu besar / gagal diunduh di
    # gateway). Dulu pesan seperti ini hilang tanpa jejak.
    if lampiran_dilewati:
        temuan_file.append(_temuan_lampiran_dilewati(lampiran_dilewati))
    for t in temuan_file:
        print(f"       ! [{t['tingkat']}] {t['kode']}: {t['penjelasan']}")
    scan_report["threat_findings"]["temuan_file"] = temuan_file

    # --- Lapis 3: LINK (paralel, dibatasi) --------------------------------
    catatan = list(hasil_file["catatan"]) if hasil_file else []
    urls_file, dilewati = _pilih_url_file(hasil_file["url"] if hasil_file else [], urls_pesan)
    extracted_urls = urls_pesan + urls_file
    if dilewati:
        catatan.append(f"{dilewati} link lain di dalam file TIDAK diperiksa (dibatasi "
                       f"{BATAS_URL_FILE} domain berbeda). Belum diperiksa ≠ aman.")
        scan_report["threat_findings"]["url_file_tidak_diperiksa"] = dilewati

    url_berbahaya, weak_signal_urls, alasan_bahaya = [], [], []
    if extracted_urls:
        t0 = time.monotonic()
        print(f"[Lapis 3] {log_context} Menganalisis {len(extracted_urls)} URL (paralel)...")
        url_results, belum = _analisis_url_paralel(
            extracted_urls, min(BATAS_TAHAP_URL_DETIK, sisa_waktu() - 5))
        print(f"    [durasi] cek-url: {int((time.monotonic() - t0) * 1000)} ms")
        scan_report["threat_findings"]["url_analysis"] = url_results
        for d in url_results:
            if d.get("berbahaya"):
                url_berbahaya.append(d["url"])
                # OSINT hanya untuk cek yang diminta user (lihat `_osint_domain`).
                osint = (_osint_domain(urlparse(d["url"]).hostname or "")
                         if diminta_user else None)
                alasan_bahaya += _alasan_url(d, maks=4, osint=osint)
            elif d.get("sinyal_lemah"):
                weak_signal_urls.append({"url": d["url"], "signals": d["sinyal_lemah"],
                                         "heuristics": d.get("heuristics", {})})
        for u in belum:
            weak_signal_urls.append({"url": u, "signals": [
                "pemeriksaan tidak selesai dalam batas waktu — belum diperiksa, bukan aman"]})
        if belum:
            print(f"    [!] {len(belum)} URL tidak selesai diperiksa dalam batas waktu.")

    # --- Status deterministik ----------------------------------------------
    if url_berbahaya:
        scan_report["risk_level"] = "CRITICAL"
    tingkat_file = tingkat_terparah([t for t in temuan_file if t["tingkat"] != "INFO"])
    if tingkat_file:
        scan_report["risk_level"] = _worse(scan_report["risk_level"], tingkat_file)
    risk = scan_report["risk_level"]
    nama_file = (os.path.basename(file_path).split("_", 2)[-1] if file_path
                 else (lampiran_dilewati or {}).get("nama"))
    ringkasan = _susun_ringkasan(original_sender, diminta_user, len(urls_pesan),
                                 *_info_file(file_path, hasil_file, lampiran_dilewati))

    def teks_cadangan(r):
        return _susun_alert_deterministik(r, nama_file, temuan_file, url_berbahaya, catatan,
                                          alasan_bahaya, ringkasan)

    vt_tertunda = hasil_file.get("vt_tertunda") if hasil_file else None

    def konteks_hermes():
        return {
            "scan_id": scan_report["scan_id"],
            "nama_file": scan_report["filename"],
            "pesan_pengirim": original_message or "-",
            "pengirim": original_sender or "Unknown",
            "status_deterministik": risk,
            "temuan": scan_report["threat_findings"],
            "url_sinyal_lemah": weak_signal_urls,
            "temuan_file": temuan_file,
            "catatan_file": catatan,
            "catatan": (
                "Status deterministik sudah ditetapkan oleh scanner. Tugas Anda "
                "memverifikasi dan menaikkan status ke SUSPICIOUS bila ada bukti "
                "tambahan. Jangan menurunkan status di bawah status deterministik."
            ),
        }

    # --- ⚡ Alert awal: bukti sudah pasti, jangan tunggu Hermes -------------
    #
    # Hermes tidak bisa mengubah CRITICAL (tidak pernah menurunkan), jadi
    # menunggunya hanya menunda peringatan 25-60 dtk. Pada APK pencuri OTP,
    # detik-detik itu adalah waktu korban menginstal.
    #
    # Kalau user SENDIRI yang bertanya ke bot, Hermes tetap menyelidiki di
    # latar belakang dan laporan lengkapnya dikirim menyusul — alert singkat
    # tidak ikut tertunda.
    if risk == "CRITICAL":
        print(f"[Pipeline] {log_context} Bukti CRITICAL dari pemindai — alert langsung "
              f"tanpa menunggu Hermes (kode {_KODE_VERSI}).")
        teks = teks_cadangan(risk)
        _CACHE_HASIL.simpan(kunci_hasil, {"risk": risk, "alert": teks, "vt_tertunda": vt_tertunda})
        if diminta_user and wadah_susulan is not None:
            # Dimulai oleh pemanggil SESUDAH alert singkat terkirim. Kalau
            # dimulai di sini, Hermes yang cepat selesai (cache, gagal instan)
            # bisa mengirim laporan lengkap MENDAHULUI alert singkatnya.
            konteks = konteks_hermes()

            def mulai_susulan():
                print(f"[Lapis 5] {log_context} Hermes menyelidiki untuk laporan susulan...")
                _EKSEKUTOR_HERMES.submit(
                    run_hermes_agent, konteks, fallback_scan_json=scan_report,
                    batas_waktu_detik=BATAS_HERMES_DETIK,
                ).add_done_callback(lambda f: _kirim_laporan_susulan(
                    f, risk, ringkasan, sender_id, platform, msg_id, log_context))
            wadah_susulan.append(mulai_susulan)
        return risk, teks, False

    # --- Foto biasa: senyap, tanpa Hermes -------------------------------------
    #
    # Gambar ikut diunduh supaya QR di dalamnya terbaca. Grup bisa mengirim
    # ratusan foto per hari; memanggil LLM untuk tiap foto tanpa temuan dan
    # tanpa link hanya membakar biaya dan antrean.
    if (hasil_file and hasil_file["jenis"] == "gambar" and risk == "SAFE"
            and not extracted_urls and not tingkat_file):
        print(f"[Pipeline] {log_context} Gambar tanpa QR/link/temuan — senyap tanpa Hermes.")
        _CACHE_HASIL.simpan(kunci_hasil, {"risk": "SAFE", "alert": "", "vt_tertunda": None})
        return "SAFE", "", False

    # --- Pengingat ringan: APK tanpa tanda bahaya ----------------------------
    #
    # Keputusan pemilik proyek (2026-09-26): APK dari chat yang TIDAK memiliki
    # tanda bahaya tetap diberi pengingat — tanpa kata "berbahaya", dan tanpa
    # Hermes (tidak ada yang perlu diselidiki; cepat dan tanpa biaya LLM).
    # Kalau VirusTotal belakangan menandainya berbahaya, alert susulan tetap
    # dikirim oleh _cek_ulang_vt.
    pengingat = [t for t in temuan_file if t["tingkat"] == "INFO"]
    if risk == "SAFE" and pengingat and not urls_pesan and not weak_signal_urls:
        teks = ("ℹ️ *SENTINEL — PENGINGAT*\n\n"
                + "\n".join(ringkasan) + "\n"
                + (f"File: *{_nama_file_aman(nama_file)}*\n\n" if nama_file else "")
                + "\n".join(t["penjelasan"] for t in pengingat))
        _CACHE_HASIL.simpan(kunci_hasil, {"risk": "INFO", "alert": teks, "vt_tertunda": vt_tertunda})
        return "INFO", teks, False

    # --- Lapis 5: Hermes agent, dengan batas waktu --------------------------
    # Kode LAMA mencetak "[Lapis 5] Memanggil DeepSeek AI (Hermes)...". Baris
    # ini sengaja dinamai berbeda: ia satu-satunya penanda di log yang
    # membuktikan Hermes dipanggil sebagai AGENT (dengan tool).
    batas_hermes = max(1.0, min(BATAS_HERMES_DETIK, sisa_waktu() - 2))
    print(f"[Lapis 5] {log_context} Hermes agent menyelidiki... (kode {_KODE_VERSI})")
    t0 = time.monotonic()
    future = _EKSEKUTOR_HERMES.submit(run_hermes_agent, konteks_hermes(),
                                      fallback_scan_json=scan_report,
                                      batas_waktu_detik=batas_hermes)
    agent_result = None
    try:
        agent_result = future.result(timeout=batas_hermes + 0.5)
    except _BatasWaktu:
        print(f"[Lapis 5] {log_context} Hermes melewati batas {batas_hermes:.0f} dtk — "
              f"memakai ringkasan pemindai.")
    except Exception as e:
        # Hermes gagal ≠ pesan aman. Catat lokasi kegagalan (tanpa pesan error,
        # yang bisa memuat isi chat), lalu tetap lindungi user dengan
        # ringkasan pemindai kalau statusnya layak alert.
        print(f"[Pipeline Error] {log_context} Hermes gagal jenis={type(e).__name__}\n"
              f"{''.join(traceback.format_tb(e.__traceback__))}")
    print(f"    [durasi] hermes: {int((time.monotonic() - t0) * 1000)} ms")

    if agent_result:
        scan_report["agent_trace"] = agent_result.get("trace", [])
        scan_report["agent_status"] = agent_result.get("status")
        scan_report["agent_fell_back"] = agent_result.get("fell_back", False)
        agent_status = _hermes_status_to_core(agent_result.get("status"), msg_id)
        scan_report["risk_level"] = risk = _worse(risk, agent_status, msg_id=msg_id)
    laporan = (agent_result or {}).get("alert")
    # Laporan Hermes dihias dengan status akhir Core + ringkasan pengirim.
    teks = _hias_laporan_hermes(laporan, risk, ringkasan) if laporan else teks_cadangan(risk)

    _CACHE_HASIL.simpan(kunci_hasil, {"risk": risk, "alert": teks, "vt_tertunda": vt_tertunda,
                                      "hermes": bool(laporan)})
    return risk, teks, bool(laporan)


def process_threat_pipeline(
    sender_id: str,
    platform: str,
    file_path: str = None,
    text_urls: list = None,
    original_sender: str = None,
    original_message: str = None,
    msg_id: str = None,
    lampiran_dilewati: dict = None,
    id_antrean: int = None,
    diminta_user: bool = False,
):
    # Starlette menjalankan fungsi sinkron ini di threadpool.
    log_context = f"msg_id={msg_id!r}"
    cleanup_path = None
    if id_antrean is not None:
        _antrean().mulai(id_antrean)
    try:
        print(f"\n[Pipeline Start] {log_context} Memproses pesan dari {sender_id}")
        if file_path:
            # Periksa ulang saat worker mulai; hanya berkas sah yang dimiliki
            # pipeline untuk dibersihkan. Pemanggil langsung juga tetap dijaga.
            file_path = validate_file_path(file_path)
            cleanup_path = file_path
        scan_id = f"STN-{str(uuid.uuid4())[:8].upper()}"
        scan_report = {
            "scan_id": scan_id,
            "filename": os.path.basename(file_path) if file_path else "None",
            "risk_level": "SAFE",
            "threat_findings": {},
            "context": {
                "sender": original_sender or "Unknown",
                "message": original_message or "-"
            }
        }

        t_mulai = time.monotonic()
        sisa_waktu = lambda: BATAS_PIPELINE_DETIK - (time.monotonic() - t_mulai)  # noqa: E731

        urls_pesan = list(dict.fromkeys(text_urls or []))[:BATAS_URL_PESAN]
        sha_file = sha256_file(file_path) if file_path else None

        # --- Cache hasil akhir + penggabungan analisis yang sedang berjalan ---
        #
        # Satu link/file di grup berisi N client dulu dianalisis N kali (N kali
        # kuota VirusTotal, N kali Hermes). Kuncinya TIDAK memuat sender_id:
        # isi yang sama menghasilkan alert yang sama, siapa pun penerimanya.
        # `diminta_user` ikut kunci: alertnya memuat OSINT, alert pasif tidak.
        susulan = []  # diisi _analisis_pesan: laporan Hermes untuk CRITICAL yang diminta user
        kunci_hasil = repr((sha_file, tuple(urls_pesan), repr(lampiran_dilewati),
                            original_sender or "", original_message or "", diminta_user))
        with _KUNCI_ANALISIS:
            penanda = _SEDANG_DIANALISIS.get(kunci_hasil)
            pemilik_analisis = penanda is None
            if pemilik_analisis:
                penanda = threading.Event()
                _SEDANG_DIANALISIS[kunci_hasil] = penanda
        if not pemilik_analisis:
            print(f"[Pipeline] {log_context} Pesan identik sedang dianalisis — menunggu hasilnya.")
            # Pemilik analisis bisa sedang antre slot (K7), jadi tunggu lebih
            # lama dari batas satu analisis sebelum menyerah dan menganalisis sendiri.
            penanda.wait(timeout=BATAS_PIPELINE_DETIK * 3)
        try:
            tersimpan = _CACHE_HASIL.ambil(kunci_hasil)
            if tersimpan is not None:
                risk, ai_warning = tersimpan["risk"], tersimpan["alert"]
                dari_hermes = bool(tersimpan.get("hermes"))
                print(f"[Pipeline] {log_context} Hasil identik dari cache: Status {risk}.")
                if tersimpan.get("vt_tertunda") and file_path:
                    _jadwalkan_cek_vt(tersimpan["vt_tertunda"], file_path, sender_id,
                                      platform, msg_id)
            else:
                # K7: batas analisis bersamaan. Saat ramai, analisis ANTRE di sini
                # alih-alih menembakkan puluhan panggilan LLM/VirusTotal sekaligus
                # (kuota VT gratis: 4/menit). Batas waktu 90 dtk baru dihitung
                # setelah dapat giliran — waktu antre tidak memotong jatah Hermes.
                t_antre = time.monotonic()
                with _SLOT_ANALISIS:
                    tunggu = time.monotonic() - t_antre
                    if tunggu >= 1:
                        print(f"[Pipeline] {log_context} [durasi] antre slot analisis: "
                              f"{int(tunggu * 1000)} ms")
                    t_mulai = time.monotonic()
                    risk, ai_warning, dari_hermes = _analisis_pesan(
                        scan_report, log_context, t_mulai, sisa_waktu, urls_pesan, sha_file,
                        file_path, lampiran_dilewati, sender_id, platform, original_sender,
                        original_message, msg_id, kunci_hasil, diminta_user, susulan)
        finally:
            if pemilik_analisis:
                with _KUNCI_ANALISIS:
                    _SEDANG_DIANALISIS.pop(kunci_hasil, None)
                penanda.set()

        print(f"[Pipeline] {log_context} [durasi] total: "
              f"{int((time.monotonic() - t_mulai) * 1000)} ms")
        # INFO = pengingat ringan (bukan status risiko, tapi tetap dikirim).
        if risk not in ALERTING_STATUSES and risk != "INFO":
            if not diminta_user:
                print(f"[Pipeline] {log_context} Status {risk} — senyap (tidak ada alert dikirim).")
                return
            # Client sendiri bertanya ke bot. Senyap di sini terlihat seperti bot
            # rusak, jadi hasil aman tetap dijawab: laporan penyelidikan Hermes
            # (sudah dihias di _analisis_pesan) kalau ada, jawaban deterministik
            # kalau Hermes gagal/melewati batas waktu.
            if not dari_hermes:
                nama_file = (os.path.basename(file_path).split("_", 2)[-1]
                             if file_path else None)
                hasil_file = _CACHE_FILE.ambil(sha_file) if sha_file else None
                ai_warning = _susun_jawaban_aman(
                    urls_pesan, nama_file, hasil_file,
                    _susun_ringkasan(original_sender, diminta_user, len(urls_pesan),
                                     *_info_file(file_path, hasil_file, lampiran_dilewati)))
            print(f"[Pipeline] {log_context} Status {risk} — diminta user, mengirim "
                  f"{'laporan Hermes' if dari_hermes else 'jawaban aman'} ke {sender_id}")
        else:
            print(f"[Pipeline] {log_context} Status {risk} — mengirim alert ke {sender_id}")

        # [P3] Simpan peringatan pertama ke memori agar AI ingat konteks saat user membalas
        CHAT_MEMORY[sender_id] = [
            {"role": "assistant", "content": ai_warning}
        ]

        hasil_kirim = send_alert_to_user(sender_id, platform, ai_warning, msg_id)
        if not hasil_kirim.get("ok"):
            # Alert yang tidak sampai berarti seluruh analisis di atas tidak
            # ada gunanya bagi user. Buat itu terlihat jelas di log, bukan
            # terkubur sebagai satu baris di antara log pipeline.
            print(f"[Pipeline] {log_context} ⚠️  ALERT TIDAK TERKIRIM ke {sender_id} "
                  f"(kategori: {hasil_kirim.get('kategori')}, "
                  f"HTTP {hasil_kirim.get('status_code')}) — {hasil_kirim.get('error')}")
        else:
            print(f"[Pipeline] {log_context} ✅ Alert terkirim ke {sender_id}")
            # Laporan penyelidikan lengkap (CRITICAL yang diminta user) baru
            # dimulai SETELAH alert singkat sampai, supaya urutannya terjaga.
            for mulai in susulan:
                mulai()

    except Exception as e:
        print(f"[Pipeline Error] {log_context} jenis={type(e).__name__}\n"
              f"{''.join(traceback.format_tb(e.__traceback__))}")
    finally:
        # Selesai (berhasil ATAU gagal dengan exception) -> keluar dari antrean.
        # Hanya kematian proses (deploy/crash) yang meninggalkannya di sana.
        if id_antrean is not None:
            try:
                _antrean().selesai(id_antrean)
            except Exception as e:
                logger.warning("Gagal menandai antrean selesai (msg_id=%r, jenis=%s)",
                               msg_id, type(e).__name__)
        if cleanup_path:
            try:
                # Jangan hapus jika path keluar dari karantina setelah analisis
                # (misalnya direktori/symlink diganti selama worker berjalan).
                validate_file_path(cleanup_path)
                os.remove(cleanup_path)
                print(f"[Pipeline] {log_context} Berkas karantina dihapus.")
            except HTTPException as error:
                if error.status_code != 404:
                    logger.warning("Pembersihan karantina ditolak (msg_id=%r, HTTP %s)",
                                   msg_id, error.status_code)
            except FileNotFoundError:
                pass  # Berkas sudah dibersihkan.
            except OSError as error:
                logger.warning("Pembersihan karantina gagal (msg_id=%r, jenis=%s)",
                               msg_id, type(error).__name__)


# ---------- API Endpoints ----------

@app.post("/webhook/ingest")
async def ingest_message(
    request: Request,
    background_tasks: BackgroundTasks,
    x_api_key: Optional[str] = Header(None, alias="X-API-Key")
):
    # [C2 FIX] Verifikasi API Key sebelum memproses request
    verify_api_key(x_api_key)

    # Parse dan validasi payload dengan Pydantic
    try:
        body = await request.json()
        payload = IngestPayload(**body)
    except Exception as e:
        raise HTTPException(status_code=422, detail=f"Payload tidak valid: {str(e)}")

    # [C3 FIX] Validasi file_path berada di dalam quarantine directory
    validated_file_path = None
    if payload.file_path:
        validated_file_path = validate_file_path(payload.file_path)

    # Dicatat ke antrean persisten SEBELUM dianalisis: kalau Core mati di tengah
    # jalan, pekerjaan ini dijalankan ulang saat Core menyala (_pulihkan_antrean).
    data_kerja = {
        "sender_id": payload.sender_id, "platform": payload.platform,
        "file_path": validated_file_path, "urls": payload.urls,
        "original_sender": payload.original_sender,
        "original_message": payload.original_message,
        "msg_id": payload.msg_id, "lampiran_dilewati": payload.lampiran_dilewati,
        "diminta_user": payload.diminta_user,
    }
    id_antrean = _antrean().tambah(data_kerja)
    background_tasks.add_task(_jalankan_pekerjaan, id_antrean, data_kerja)
    return {"status": "ok"}


def _jalankan_pekerjaan(id_antrean: int, d: dict) -> None:
    process_threat_pipeline(
        d["sender_id"], d["platform"], d.get("file_path"), d.get("urls") or [],
        d.get("original_sender"), d.get("original_message"), d.get("msg_id"),
        d.get("lampiran_dilewati"), id_antrean=id_antrean,
        diminta_user=bool(d.get("diminta_user")))


def _pulihkan_antrean() -> None:
    """
    Jalankan ulang pekerjaan yang tertinggal (Core mati/restart di tengah
    analisis). Berjalan di thread latar supaya startup tidak tertahan.
    """
    try:
        tertunda = _antrean().tertunda(UMUR_MAKS_ANTREAN_DETIK)
    except Exception as e:
        print(f"[Antrean] ⚠️ Tidak bisa membaca antrean ({type(e).__name__}).")
        return
    if not tertunda:
        return
    print(f"[Antrean] {len(tertunda)} pekerjaan tertinggal dari sesi sebelumnya — dijalankan ulang.")

    def jalankan():
        for id_, d in tertunda:
            fp = d.get("file_path")
            if fp and not os.path.isfile(fp):
                # Berkas sudah hilang: link di pesan tetap dianalisis, dan
                # hilangnya lampiran dilaporkan (bukan dianggap aman).
                d["file_path"] = None
                d["lampiran_dilewati"] = d.get("lampiran_dilewati") or {
                    "nama": os.path.basename(fp).split("_", 2)[-1], "ukuran_byte": 0,
                    "alasan": "berkas hilang saat Core dijalankan ulang"}
            _jalankan_pekerjaan(id_, d)

    threading.Thread(target=jalankan, name="pulihkan-antrean", daemon=True).start()


# ---------- [P3] Chat Interaktif ----------

def process_chat_reply(payload: ChatPayload):
    """
    [P3] Background task untuk memproses balasan chat interaktif dari user.
    Mengambil histori percakapan, menambahkan pesan baru, dan memanggil AI
    dengan konteks penuh agar jawaban AI koheren dan kontekstual.
    """
    try:
        print(f"\n[Chat] msg_id={payload.msg_id!r} Memproses balasan dari {payload.sender_id}")

        # --- ANTI-PANTULAN, SEBELUM GUARDRAIL DAN SEBELUM LLM ---
        #
        # Diperiksa paling awal karena ini yang paling murah: tidak memanggil
        # LLM, tidak menyentuh rate limit, dan yang paling penting — memutus
        # loop di panggilan PERTAMA, bukan setelah kuota terbakar.
        masuk = (payload.message or "").strip()
        terakhir = _BALASAN_TERAKHIR.get(payload.sender_id)
        if masuk and terakhir and masuk == terakhir.strip():
            print(
                "[Chat] 🔁 Pesan identik dengan balasan terakhir kita sendiri "
                "— diabaikan (anti-pantulan). Tidak ada panggilan LLM."
            )
            return

        # --- GUARDRAIL, SEBELUM LLM DIPANGGIL ---
        #
        # Ditaruh paling atas dengan sengaja: rate limit dan filter topik
        # keduanya TIDAK memanggil LLM. Menolak di sini menghemat satu
        # panggilan DeepSeek penuh untuk tiap pesan yang ditolak.
        #
        # Prompt di CHAT_SYSTEM_PROMPT adalah lapis TERAKHIR, bukan pertahanan
        # utama — LLM bisa dibujuk dengan desakan, kode tidak.
        izin = chat_guard.periksa(payload.sender_id, payload.message)
        if not izin["boleh"]:
            print(f"[Chat] ⛔ Ditahan guardrail — {izin['alasan']}")
            # `balasan` None berarti jeda senyap: pengguna yang spam tidak
            # perlu dibanjiri penolakan berulang.
            if izin["balasan"]:
                send_alert_to_user(
                    payload.sender_id, payload.platform, izin["balasan"], payload.msg_id
                )
            return

        # Ambil histori percakapan sebelumnya (jika ada)
        history = CHAT_MEMORY.get(payload.sender_id, [])

        # Tambahkan pesan user ke histori
        history.append({"role": "user", "content": payload.message})

        # Panggil AI dengan seluruh riwayat percakapan
        ai_reply = generate_hermes_alert(chat_history=history)

        # Simpan balasan AI ke histori
        history.append({"role": "assistant", "content": ai_reply})

        # Batasi histori maks 10 pesan terakhir agar RAM tidak membengkak
        CHAT_MEMORY[payload.sender_id] = history[-10:]

        # Kirim balasan ke user, lalu CATAT apa yang barusan kita kirim.
        #
        # Dicatat SESUDAH kirim dan tanpa memandang hasilnya: yang dibandingkan
        # di awal fungsi adalah teks, bukan status pengiriman.
        send_alert_to_user(payload.sender_id, payload.platform, ai_reply, payload.msg_id)
        if ai_reply:
            _BALASAN_TERAKHIR[payload.sender_id] = ai_reply.strip()

    except Exception as e:
        print(f"[Chat Error] msg_id={payload.msg_id!r} jenis={type(e).__name__}\n"
              f"{''.join(traceback.format_tb(e.__traceback__))}")


@app.post("/webhook/chat")
async def chat_reply(
    request: Request,
    background_tasks: BackgroundTasks,
    x_api_key: Optional[str] = Header(None, alias="X-API-Key")
):
    """
    [P3] Endpoint untuk menerima balasan chat interaktif dari user WA/Telegram.

    ⚠️  HANYA GATEWAY YANG BOLEH MEMANGGIL INI. Jangan disambungkan ke jalur lain.

    Kenapa batas ini ditegakkan di kode, bukan sekadar disepakati:

    Bug nyata yang pernah terjadi: endpoint ini dulu dipakai untuk memproses
    SETIAP pesan WhatsApp yang masuk ke nomor bot, termasuk percakapan pribadi
    client dengan orang lain ("chat ke temen"). Bot ikut menjawab obrolan yang
    sama sekali bukan urusannya — membocorkan ke lawan bicara bahwa nomor ini
    dipegang sebuah sistem otomatis, dan menjawab pertanyaan yang tidak
    ditujukan kepadanya.

    Akarnya: siapa yang memanggil endpoint ini hanya ditentukan oleh KODE DI
    SISI PEMANGGIL (wa_gateway/index.js). Begitu ada jalur pemanggil baru —
    atau seseorang mengaktifkan lagi pemrosesan pesan dari siapa pun — bot
    kembali menyadap chat pribadi, tanpa satu pun tanda di Core.

    Jadi di sini diperiksa syarat yang HARUS benar apa pun yang terjadi di
    sisi pemanggil:

        sender_id  = NOMOR CLIENT TERTAUT (tujuan balasan).
                     Gateway selalu mengisinya dengan nomor client.
        platform   = "whatsapp" (eksplisit).

    Kalau gateway mengirim sender_id berupa JID (`...@s.whatsapp.net`,
    `...@lid`, `...@g.us`) atau nama sesi internal (`gateway`), itu berarti
    ia meneruskan identitas PENGIRIM, bukan tujuan. Balasan akan salah alamat
    atau masuk ke grup — tolak, dan catat supaya terlihat di log.
    """
    # Verifikasi API Key
    verify_api_key(x_api_key)

    # Parse dan validasi payload
    try:
        body = await request.json()
        payload = ChatPayload(**body)
    except Exception as e:
        raise HTTPException(status_code=422, detail=f"Payload tidak valid: {str(e)}")

    # --- BATAS PEMANGGIL ---
    #
    # Hanya WhatsApp. Telegram punya jalur sendiri (`tele_gateway.py`), dan
    # membiarkan platform lain masuk ke sini berarti balasan konsultasi ikut
    # dikirim ke saluran yang tidak pernah memintanya.
    if (payload.platform or "").lower() != "whatsapp":
        print(f"[Chat] ⛔ Ditolak — platform tidak dikenal: {payload.platform!r}")
        raise HTTPException(status_code=400, detail="Platform tidak didukung endpoint ini")

    # sender_id WAJIB nomor client tertaut, bukan JID dan bukan nama sesi.
    # Lihat penjelasan panjang di docstring di atas.
    bersih = (payload.sender_id or "").strip()
    if "@" in bersih or not bersih.isdigit():
        print(
            f"[Chat] ⛔ Ditolak — sender_id bukan nomor client: {bersih!r}. "
            f"Gateway seharusnya mengirim NOMOR CLIENT (tujuan balasan), "
            f"bukan identitas pengirim. Balasan tidak dikirim."
        )
        raise HTTPException(
            status_code=400,
            detail="sender_id harus nomor client tertaut (digit saja)",
        )

    # Lempar ke background task
    background_tasks.add_task(process_chat_reply, payload)
    return {"status": "ok"}
