import os
import uuid
import logging
import traceback
import requests
from dotenv import load_dotenv
load_dotenv()

from fastapi import FastAPI, BackgroundTasks, Request, HTTPException, Header
from typing import Optional
from pydantic import BaseModel, field_validator
from typing import List

from scripts.pdf_link_extractor import periksa_pdf
from scripts.vt_client import check_file_hash_vt, upload_and_scan_file_vt
from scripts.dom_phishing_detector import analyze_url_heuristics
from scripts.safebrowsing_client import check_url_safebrowsing
from scripts.ai_hermes import generate_hermes_alert, run_hermes_agent
from scripts import chat_guard
from scripts.archive_inspector import periksa_arsip, sinyal_arsip
from scripts.office_inspector import periksa_office, sinyal_office

# Penanda versi kode. Muncul di log startup DAN di baris [Lapis 5], supaya
# "apakah kode baru sudah jalan di server?" bisa dijawab dari log saja —
# tanpa perlu menjalankan skrip apa pun di server.
_KODE_VERSI = "agent-2026-09-23"
logger = logging.getLogger(__name__)

app = FastAPI(title="SENTINEL Core Pipeline")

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


def _sinyal_rantai_redirect(url: str) -> list:
    """
    Sinyal dari rantai redirect, dibungkus supaya TIDAK PERNAH menggagalkan
    pipeline.

    Kenapa dipisah dari `_weak_signals`: fungsi itu murni (tidak menyentuh
    jaringan), sedangkan yang ini melakukan permintaan HTTP dan whois. Kalau
    keduanya digabung, uji `_weak_signals` yang tidak butuh jaringan jadi ikut
    butuh jaringan — dan lebih buruk lagi, satu timeout di sini bisa membatalkan
    seluruh penilaian URL kalau tidak ditangkap.

    Modul `redirect_chain` sudah menangkap semua kesalahannya sendiri; ini
    lapis kedua untuk hal yang tidak terduga.
    """
    try:
        from scripts.redirect_chain import sinyal_rantai
        return sinyal_rantai(url)
    except Exception as e:
        print(f"    [!] Sinyal rantai redirect dilewati untuk {url}: "
              f"{type(e).__name__}: {e}")
        return []


def process_threat_pipeline(
    sender_id: str,
    platform: str,
    file_path: str = None,
    text_urls: list = None,
    original_sender: str = None,
    original_message: str = None,
    msg_id: str = None
):
    # Starlette menjalankan fungsi sinkron ini di threadpool.
    log_context = f"msg_id={msg_id!r}"
    cleanup_path = None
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

        extracted_urls = text_urls if text_urls else []
        is_malicious = False
        weak_signal_urls = []   # kandidat zona abu-abu (Tingkat 3)
        catatan_arsip = []      # hasil pemeriksaan isi arsip (Lapis 2b)
        catatan_office = []     # hasil pemeriksaan dokumen Office (Lapis 2c)
        catatan_pdf = []        # hasil pemeriksaan PDF (Lapis 2a)

        # --- Lapis 2a: BUKA ISI PDF ---------------------------------------
        #
        # Kenapa memakai `periksa_pdf`, bukan `extract_links_from_pdf`:
        #
        # Bentuk lama mengembalikan daftar kosong untuk LIMA keadaan berbeda —
        # berkas tidak ada, bukan PDF, PDF rusak, PDF terkunci, dan PDF bersih
        # tanpa link. Pemanggilnya tidak punya cara membedakan "sudah
        # diperiksa, tidak ada link" dari "tidak bisa dibaca sama sekali".
        #
        # Untuk PDF itu penting: PDF yang gagal dibuka bisa saja justru berisi
        # link phishing, dan tanpa pembedaan ia lewat tanpa satu pun jejak.
        # Kalau gagal, itu harus terlihat — di log DAN di catatan Hermes.
        if file_path and os.path.basename(file_path).lower().endswith('.pdf'):
            print("[Lapis 2a] Mengekstrak PDF...")
            hasil_pdf = periksa_pdf(file_path)
            extracted_urls.extend(hasil_pdf.get("url", []))

            if not hasil_pdf.get("ok"):
                print(f"    [!] PDF TIDAK BISA DIPERIKSA: "
                      f"{hasil_pdf.get('error', 'sebab tidak diketahui')}")
                catatan_pdf.append(
                    f"Lampiran PDF tidak bisa dibuka oleh pemindai "
                    f"({hasil_pdf.get('error', 'sebab tidak diketahui')}). "
                    f"Ini bukan berarti aman — isinya belum pernah diperiksa."
                )
            else:
                if hasil_pdf.get("peringatan"):
                    print(f"    [!] {hasil_pdf['peringatan']}")
                    catatan_pdf.append(
                        f"Catatan teknis pemindaian PDF: "
                        f"{hasil_pdf['peringatan']}.")
                print(f"    -> {len(hasil_pdf.get('url', []))} link ditemukan "
                      f"di dalam PDF.")

        # --- Lapis 2b: BUKA ISI ARSIP -------------------------------------
        #
        # Kenapa ini ada, dan kenapa ia sanggup berdiri sendiri:
        #
        # Versi sebelumnya hanya mengenali `.zip` lewat cabang VirusTotal di
        # Lapis 4 — dan yang di-hash adalah ARSIPNYA, bukan isinya. Untuk
        # "Undangan Pernikahan.zip" yang berisi `Undangan.apk`, arsipnya belum
        # pernah dilihat VirusTotal, jadi hasilnya "belum ada di VT" dan tidak
        # ada satu pun informasi yang berguna bagi korban.
        #
        # Yang membuat arsip berbahaya justru KOMBINASINYA, dan kombinasi itu
        # hanya terlihat kalau isinya dibuka: nama file yang meyakinkan di
        # lapisan luar, dan program di dalamnya.
        #
        # Hasilnya dipakai dua arah: kalimatnya masuk `catatan_arsip` untuk
        # Hermes, dan isinya (kalau ada) dibuka supaya jangan berhenti jadi
        # daftar nama.
        if file_path and os.path.basename(file_path).lower().endswith(
            ('.zip', '.rar', '.7z', '.tar', '.gz', '.tgz')
        ):
            print("[Lapis 2b] Memeriksa isi arsip...")
            arsip = periksa_arsip(file_path)
            scan_report["threat_findings"]["arsip"] = arsip

            if arsip.get("ok"):
                entri = arsip.get("entri") or []
                sinyal = sinyal_arsip(arsip, original_message or "")
                catatan_arsip = sinyal
                print(f"    -> {len(entri)} entri dibaca, {len(sinyal)} sinyal")
                for s in sinyal:
                    print(f"       ! {s}")

                # Arsip yang isinya CAMPURAN dokumen + program sudah cukup
                # membuktikan penyamaran — tidak perlu menunggu Hermes.
                # Menunggu berarti arsipnya lolos ke korban tanpa peringatan
                # apa pun kalau LLM-nya kebetulan sedang gagal.
                if sinyal:
                    is_malicious = True

                # --- Arsip bersarang: telusuri satu lapis lagi -------------
                #
                # Penyerang memakai `.zip` di dalam `.zip` justru supaya isi
                # sebenarnya tidak pernah dibaca. Satu lapis sudah menangkap
                # mayoritas kasus; lebih dari itu tidak sepadan waktunya dan
                # membuka jalan untuk arsip yang saling bersarang tanpa ujung.
                dalam = [e for e in entri
                         if os.path.splitext(e.get("nama", ""))[1].lower()
                         in ('.zip', '.rar', '.7z')]
                if dalam:
                    print(f"    -> Ada {len(dalam)} arsip bersarang; "
                          f"diperiksa sebagai sinyal, tidak dibuka (cegah rekursi).")
            else:
                # ⚠️  "TIDAK BISA DIPERIKSA" BUKAN "AMAN".
                #
                # Ini pembedaan yang sama dengan tiga-keadaan VirusTotal, dan
                # sengaja tidak disamakan. Kalau `rarfile`/`py7zr` tidak ada di
                # server, arsip `.rar` tetap tidak bisa dibaca — tapi laporkan
                # itu sebagai keterbatasan kita, bukan sebagai kecurigaan
                # (peringatan palsu) dan bukan sebagai izin lewat (bahaya).
                print(f"    [!] Arsip TIDAK bisa diperiksa: {arsip.get('error')}")
                scan_report["threat_findings"]["arsip_unchecked_reason"] = arsip.get("error")

        # --- Lapis 2c: BUKA ISI DOKUMEN OFFICE ----------------------------
        #
        # Kenapa ini dipisah dari Lapis 2b meski sama-sama ZIP:
        # yang dicari berbeda. Di arsip kita mencari BERKAS apa yang ada di
        # dalamnya; di dokumen Office kita mencari apa yang ada DI DALAM
        # berkasnya sendiri — makro dan tautan tersembunyi.
        #
        # Dua hal yang tidak terlihat dari luar, dan keduanya tidak akan
        # pernah ditemukan dengan mengirim dokumennya ke VirusTotal:
        #
        #   1. `vbaProject.bin` — program yang berjalan saat korban menekan
        #      "Enable Content". Tabel nilai tidak pernah butuh ini.
        #   2. Tautan yang disamarkan — teksnya "lihat tagihan", tujuannya
        #      domain penipuan.
        #
        # ⚠️  `.doc`/`.xls`/`.ppt` (format lama) BUKAN ZIP. Modul ini
        # melaporkannya sebagai TIDAK BISA DIPERIKSA, bukan sebagai aman —
        # dan itu memang jawaban yang benar. Menyamar sebagai "sudah
        # diperiksa" adalah bug tiga-keadaan yang sudah berulang di proyek ini.
        if file_path and os.path.basename(file_path).lower().endswith(
            ('.docx', '.xlsx', '.pptx', '.docm', '.xlsm', '.pptm',
             '.doc', '.xls', '.ppt')
        ):
            print("[Lapis 2c] Memeriksa isi dokumen Office...")
            office = periksa_office(file_path)
            scan_report["threat_findings"]["office"] = {
                k: v for k, v in office.items() if k != "entri"
            }

            if office.get("ok"):
                sinyal = sinyal_office(office, original_message or "")
                catatan_office = sinyal
                makro = office.get("makro") or {}
                print(f"    -> makro: {'ADA' if makro.get('ada') else 'tidak ada'}"
                      f"{' (diblokir)' if makro.get('dimatikan') else ''}, "
                      f"{len(office.get('url') or [])} tautan")

                # Makro yang AKTIF sudah cukup membuktikan dokumen ini
                # bersenjata. Tidak perlu menunggu Hermes: kalau LLM-nya
                # sedang gagal, dokumen bermakro akan sampai ke korban tanpa
                # peringatan apa pun.
                if makro.get("ada") and not makro.get("dimatikan"):
                    is_malicious = True

                for s in sinyal:
                    print(f"       ! {s}")

                # Tautan di dalam dokumen ikut dianalisis lapis URL di bawah,
                # supaya link yang disamarkan di dalam .docx mendapat
                # pemeriksaan yang sama dengan link yang dikirim langsung.
                extracted_urls.extend(office.get("url") or [])
            else:
                print(f"    [!] Dokumen TIDAK bisa diperiksa: {office.get('error')}")
                scan_report["threat_findings"]["office_unchecked_reason"] = office.get("error")

        if extracted_urls:
            print("[Lapis 3] Menganalisis URL...")
            url_results = []
            for url in extracted_urls:
                # Cek Heuristik
                heuristics = analyze_url_heuristics(url)

                # Cek Google Safe Browsing (H1 Fix)
                gsb_result = check_url_safebrowsing(url)

                url_data = {
                    "url": url,
                    "heuristics": heuristics,
                    "safe_browsing": gsb_result
                }

                url_results.append(url_data)

                # `is_threat` tidak ada sama sekali saat Safe Browsing SKIPPED
                # atau ERROR — dan `gsb_result.get("is_threat")` menghasilkan
                # None (falsy) untuk keduanya. Jadi "tidak bisa memeriksa" akan
                # diperlakukan sama dengan "diperiksa, bersih".
                #
                # Catat keadaannya secara eksplisit supaya laporan tidak pernah
                # menyimpulkan "aman" dari pemeriksaan yang tidak pernah terjadi.
                diperiksa = "is_threat" in gsb_result
                url_data["safe_browsing_checked"] = diperiksa
                if not diperiksa:
                    alasan = gsb_result.get("error") or gsb_result.get("reason") or gsb_result.get("status")
                    print(f"    [!] Safe Browsing TIDAK memeriksa {url} — {alasan}")
                    url_data["safe_browsing_unchecked_reason"] = alasan

                if heuristics.get("risk_verdict") == "PHISHING_RISK" or gsb_result.get("is_threat"):
                    is_malicious = True
                else:
                    # Tidak ada scanner yang memvonis. Apakah ada sinyal lemah?
                    # Kalau ya, URL ini masuk zona abu-abu dan Hermes yang menilai.
                    sig = _weak_signals(heuristics)

                    # Sinyal dari RANTAI redirect. Dinilai di sini, bukan di
                    # dalam `_weak_signals`, karena butuh jaringan — dan hanya
                    # saat tidak ada scanner yang sudah memvonis. URL yang sudah
                    # terbukti berbahaya tidak perlu diperiksa lagi: hasilnya
                    # tidak akan mengubah keputusan mana pun, tapi ongkos
                    # waktunya nyata (satu permintaan HTTP tiap hop + whois).
                    sig_rantai = _sinyal_rantai_redirect(url)
                    if sig_rantai:
                        sig = list(sig) + sig_rantai
                        url_data["redirect_signals"] = sig_rantai

                    if sig:
                        weak_signal_urls.append({"url": url, "signals": sig, "heuristics": heuristics})

            scan_report["threat_findings"]["url_analysis"] = url_results

        if file_path and file_path.endswith(('.apk', '.exe', '.zip', '.rar', '.7z')):
            print("[Lapis 4] Menganalisis File ke VirusTotal...")
            # Fix bug: pastikan kita hitung hash dulu karena A3 butuh hash
            import hashlib
            # Dibaca per potongan, bukan `f.read()` sekaligus.
            #
            # `f.read()` memuat SELURUH file ke memori. Untuk `.apk` atau
            # arsip besar yang dikirim lewat WhatsApp, itu berarti proses Core
            # menahan ratusan MB sekaligus — dan analisisnya berjalan di
            # background task, jadi lonjakan ini terjadi sambil melayani
            # pesan lain. Chunking tidak mengubah hasil hash sama sekali,
            # hanya puncak pemakaian memorinya.
            h = hashlib.sha256()
            with open(file_path, "rb") as f:
                for potongan in iter(lambda: f.read(1024 * 1024), b""):
                    h.update(potongan)
            sha256 = h.hexdigest()

            vt_result = check_file_hash_vt(sha256)
            scan_report["threat_findings"]["sha256"] = sha256

            # Tiga keadaan, dan hanya yang pertama boleh disimpulkan:
            #   checked=True          -> benar-benar diperiksa (ada/tidak ada)
            #   status ERROR/SKIPPED  -> TIDAK diperiksa; jangan simpulkan apa pun
            #
            # Ini penting karena `vt_result.get("found")` bernilai falsy untuk
            # ketiganya, jadi kegagalan pemeriksaan akan tampak persis seperti
            # "file belum pernah diindeks" — lalu upload dijalankan dan kuota
            # terbakar hanya karena API-nya yang bermasalah.
            vt_diperiksa = vt_result.get("checked", False)
            scan_report["threat_findings"]["virustotal_checked"] = vt_diperiksa
            if not vt_diperiksa:
                scan_report["threat_findings"]["virustotal_unchecked_reason"] = vt_result.get("error")
                print(f"    [!] VirusTotal TIDAK memeriksa hash ini "
                      f"({vt_result.get('status')}) — {vt_result.get('error')}")

            # --- Tingkat 2: Hermes menilai kelayakan upload SEBELUM dipakai ---
            # Upload ke VT mahal (kuota + waktu tunggu). Hash yang belum dikenal
            # tidak otomatis berarti berbahaya, jadi kita minta Hermes menimbang
            # dulu berdasarkan konteks yang sudah ada. Keputusannya dicatat
            # supaya bisa diaudit, bukan sekadar "dilewati".
            # Hanya triage + upload kalau hash BENAR-BENAR belum pernah diindeks.
            # Kalau pemeriksaannya sendiri gagal, upload tidak akan menambah
            # informasi apa pun — kegagalannya sama (key/kuota/jaringan).
            if not vt_diperiksa:
                print("    -> Upload dilewati (VirusTotal tidak bisa diperiksa).")
            elif not vt_result.get("found"):
                triage = run_hermes_agent(
                    {
                        "tugas": "triage_upload_virustotal",
                        "filename": os.path.basename(file_path),
                        "sha256": sha256,
                        "ukuran_byte": os.path.getsize(file_path),
                        "pesan_pengirim": original_message or "-",
                        "url_mencurigakan_di_pesan": [u["url"] for u in url_results] if extracted_urls else [],
                        "catatan": (
                            "Hash ini belum ada di VirusTotal. Tentukan apakah file ini "
                            "perlu diunggah ke VirusTotal untuk dipindai, atau cukup "
                            "dilaporkan sebagai mencurigakan tanpa memakai kuota API."
                        ),
                    },
                    allowed_tools=["osint_search"],
                    max_steps=2,
                )
                scan_report["threat_findings"]["vt_triage"] = {
                    "status": triage.get("status"),
                    "reason": triage.get("reason"),
                    "trace": triage.get("trace"),
                }
                print(f"    -> Triage Hermes: {triage.get('status')} ({triage.get('reason')})")

                # Upload tetap dilakukan kalau Hermes ragu atau tidak menjawab —
                # kuota lebih murah daripada melewatkan malware.
                if triage.get("status") == "SAFE" and triage.get("ok"):
                    print("    -> Upload dilewati (Hermes menilai tidak perlu).")
                else:
                    print("    -> File baru, mengunggah ke VirusTotal...")
                    upload_result = upload_and_scan_file_vt(file_path)
                    scan_report["threat_findings"]["virustotal"] = upload_result

                    # ⚠️  BERHASIL DIUNGGAH BUKAN BERARTI BERBAHAYA.
                    #
                    # Kode lama memakai `upload_result["status"] == "SUCCESS"`
                    # sebagai bukti bahaya. Status itu hanya berarti berkasnya
                    # DITERIMA VirusTotal: responsnya cuma
                    # `{"id": ..., "type": "analysis"}`, yaitu tanda terima,
                    # bukan hasil pindai.
                    #
                    # Akibatnya nyata: arsip FOTO LIBURAN yang belum pernah
                    # dilihat VirusTotal menjadi CRITICAL — bukan karena ada
                    # apa pun di dalamnya, tapi karena unggahannya berhasil.
                    # Setiap kiriman wajar yang belum pernah dipindai akan
                    # memicu alert, dan korban yang dibanjiri peringatan palsu
                    # akan mengabaikan peringatan yang benar.
                    #
                    # Keputusan hanya boleh diambil dari `checked` (apakah
                    # analisisnya benar-benar bisa dibaca) dan `positives`
                    # (berapa mesin menandai berbahaya):
                    #   checked=False             -> tidak diperiksa; jangan simpulkan
                    #   checked=True, positives>0 -> berbahaya
                    #   checked=True, positives=0 -> bersih
                    #
                    # Uji regresi: test_vt_states.py::
                    # test_upload_sukses_bukan_bukti_bahaya
                    if not upload_result.get("checked"):
                        print("    [!] Berkas terunggah tapi hasil pindainya "
                              "belum bisa dibaca — tidak ada vonis. "
                              "(Upload bukan bukti bahaya.)")
                    elif upload_result.get("positives", 0) > 0:
                        print(f"    -> VirusTotal: "
                              f"{upload_result['positives']} mesin menandai berbahaya.")
                        is_malicious = True
                    else:
                        print("    -> VirusTotal: bersih di semua mesin.")
            else:
                scan_report["threat_findings"]["virustotal"] = vt_result
                if vt_result.get("positives", 0) > 0:
                    is_malicious = True

        if is_malicious:
            scan_report["risk_level"] = "CRITICAL"

        # --- Tingkat 1 & 3: Hermes sebagai agent ---
        # Agent menerima SELURUH hasil mentah semua lapis dan boleh memakai tool
        # sendiri untuk memverifikasi. Ia tidak menggantikan keputusan
        # deterministik di atas — SUSPICIOUS dapat menaikkan kecurigaan dan
        # MALICIOUS dipetakan ke HIGH. CRITICAL hanya berasal dari scanner.
        # Kode LAMA mencetak "[Lapis 5] Memanggil DeepSeek AI (Hermes)..." di
        # sini. Baris ini sengaja dinamai berbeda: log boot uvicorn identik
        # antara versi lama dan baru, jadi baris inilah satu-satunya penanda di
        # log yang membuktikan Hermes benar-benar dipanggil sebagai AGENT
        # (dengan tool), bukan sekadar formatter sekali jalan.
        print(f"[Lapis 5] {log_context} Hermes agent menyelidiki... (kode {_KODE_VERSI})")
        agent_result = run_hermes_agent(
            {
                "scan_id": scan_id,
                "nama_file": scan_report["filename"],
                "pesan_pengirim": original_message or "-",
                "pengirim": original_sender or "Unknown",
                "status_deterministik": scan_report["risk_level"],
                "temuan": scan_report["threat_findings"],
                "url_sinyal_lemah": weak_signal_urls,
                "catatan_arsip": catatan_arsip,
                "catatan_office": catatan_office,
                "catatan_pdf": catatan_pdf,
                "catatan": (
                    "Status deterministik sudah ditetapkan oleh scanner. Tugas Anda "
                    "memverifikasi dan menaikkan status ke SUSPICIOUS bila ada bukti "
                    "tambahan. Jangan menurunkan status di bawah status deterministik."
                ),
            },
            fallback_scan_json=scan_report,
        )
        scan_report["agent_trace"] = agent_result.get("trace", [])
        scan_report["agent_status"] = agent_result.get("status")
        scan_report["agent_fell_back"] = agent_result.get("fell_back", False)

        ai_warning = agent_result["alert"]

        # --- Gerbang pengiriman ---
        # Kirim kalau CRITICAL/HIGH (deterministik atau dari agent), atau
        # SUSPICIOUS (agent berhasil menaikkan di zona abu-abu). Senyap kalau SAFE.
        agent_status = _hermes_status_to_core(agent_result.get("status"), msg_id)
        scan_report["risk_level"] = _worse(
            scan_report["risk_level"], agent_status, msg_id=msg_id
        )

        risk = scan_report["risk_level"]
        if risk not in ALERTING_STATUSES:
            print(f"[Pipeline] {log_context} Status {risk} — senyap (tidak ada alert dikirim).")
            print(f"[Pipeline] {log_context} Trace agent: {len(scan_report['agent_trace'])} langkah")
            return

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

    except Exception as e:
        print(f"[Pipeline Error] {log_context} jenis={type(e).__name__}\n"
              f"{''.join(traceback.format_tb(e.__traceback__))}")
    finally:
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

    background_tasks.add_task(
        process_threat_pipeline,
        payload.sender_id,
        payload.platform,
        validated_file_path,
        payload.urls,
        payload.original_sender,
        payload.original_message,
        payload.msg_id
    )
    return {"status": "ok"}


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
