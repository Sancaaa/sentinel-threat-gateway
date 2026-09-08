import os
import uuid
import requests
from dotenv import load_dotenv
load_dotenv()

import asyncio
from fastapi import FastAPI, BackgroundTasks, Request, HTTPException, Header
from typing import Optional
from pydantic import BaseModel, field_validator
from typing import List

from scripts.pdf_link_extractor import extract_links_from_pdf
from scripts.vt_client import check_file_hash_vt, upload_and_scan_file_vt
from scripts.dom_phishing_detector import analyze_url_heuristics
from scripts.safebrowsing_client import check_url_safebrowsing
from scripts.ai_hermes import generate_hermes_alert

app = FastAPI(title="SENTINEL Core Pipeline")

# [C2 FIX] Webhook API Key — diambil dari environment variable.
# Harus diset di .env, akan menolak semua request jika tidak diset.
WEBHOOK_API_KEY = os.getenv("SENTINEL_WEBHOOK_API_KEY", "")

# [C3 FIX] Direktori karantina yang diizinkan untuk file_path.
# Semua file_path yang masuk via webhook HARUS berada di dalam direktori ini.
QUARANTINE_DIR = os.path.abspath(os.getenv("SENTINEL_QUARANTINE_DIR", "./quarantine"))

# [P3] In-memory chat session storage untuk percakapan interaktif.
# Format: { "sender_id": [ {"role": "assistant", "content": "..."}, {"role": "user", "content": "..."}, ... ] }
CHAT_MEMORY = {}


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


def send_alert_to_user(sender_id: str, platform: str, message: str, msg_id: str = None):
    """
    Fungsi untuk mem-push notifikasi kembali ke pengguna.
    """
    if platform.lower() == "telegram":
        url = f"https://api.telegram.org/bot{os.getenv('TELEGRAM_BOT_TOKEN')}/sendMessage"
        payload = {"chat_id": sender_id, "text": message, "parse_mode": "Markdown"}
        if msg_id:
            payload["reply_to_message_id"] = msg_id
        try:
            requests.post(url, json=payload, timeout=10)
        except Exception as e:
            print(f"Gagal mengirim alert ke Telegram: {e}")
            
    elif platform.lower() == "whatsapp":
        wa_url = "http://127.0.0.1:3000/api/send-message"
        payload = {"number": sender_id, "message": message}
        if msg_id:
            payload["quote_id"] = msg_id
        try:
            # [C2 FIX] Gunakan header X-API-Key untuk autentikasi ke WA Gateway
            requests.post(wa_url, json=payload, headers={"X-API-Key": WEBHOOK_API_KEY}, timeout=10)
        except Exception as e:
            print(f"Gagal mengirim alert ke WA Gateway: {e}")

async def process_threat_pipeline(
    sender_id: str, 
    platform: str, 
    file_path: str = None, 
    text_urls: list = None,
    original_sender: str = None,
    original_message: str = None,
    msg_id: str = None
):
    try:
        print(f"\n[Pipeline Start] Memproses pesan dari {sender_id}")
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

        if file_path and file_path.endswith('.pdf'):
            print("[Lapis 2] Mengekstrak PDF...")
            pdf_urls = extract_links_from_pdf(file_path)
            extracted_urls.extend(pdf_urls)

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
                
                if heuristics.get("risk_verdict") == "PHISHING_RISK" or gsb_result.get("is_threat"):
                    is_malicious = True
                    
            scan_report["threat_findings"]["url_analysis"] = url_results

        if file_path and file_path.endswith(('.apk', '.exe', '.zip')):
            print("[Lapis 4] Menganalisis File ke VirusTotal...")
            # Fix bug: pastikan kita hitung hash dulu karena A3 butuh hash
            import hashlib
            h = hashlib.sha256()
            with open(file_path, "rb") as f:
                h.update(f.read())
            sha256 = h.hexdigest()
            
            vt_result = check_file_hash_vt(sha256)
            if not vt_result.get("found"):
                # File belum pernah di-scan, upload ke VT (H6 Fix)
                print("    -> File baru, mengunggah ke VirusTotal...")
                upload_result = upload_and_scan_file_vt(file_path)
                scan_report["threat_findings"]["virustotal"] = upload_result
                # Anggap mencurigakan jika baru pertama diupload (perlu dianalisa lebih lanjut)
                if upload_result.get("status") == "SUCCESS":
                    is_malicious = True
            else:
                scan_report["threat_findings"]["virustotal"] = vt_result
                if vt_result.get("positives", 0) > 0:
                    is_malicious = True

        if is_malicious:
            scan_report["risk_level"] = "CRITICAL"

        print("[Lapis 5] Memanggil DeepSeek AI (Hermes)...")
        ai_warning = generate_hermes_alert(scan_report)

        # [P3] Simpan peringatan pertama ke memori agar AI ingat konteks saat user membalas
        CHAT_MEMORY[sender_id] = [
            {"role": "assistant", "content": ai_warning}
        ]

        send_alert_to_user(sender_id, platform, ai_warning, msg_id)

    except Exception as e:
        print(f"[Pipeline Error] {e}")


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

async def process_chat_reply(payload: ChatPayload):
    """
    [P3] Background task untuk memproses balasan chat interaktif dari user.
    Mengambil histori percakapan, menambahkan pesan baru, dan memanggil AI
    dengan konteks penuh agar jawaban AI koheren dan kontekstual.
    """
    try:
        print(f"\n[Chat] Memproses balasan dari {payload.sender_id}: \"{payload.message[:50]}...\"")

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

        # Kirim balasan ke user
        send_alert_to_user(payload.sender_id, payload.platform, ai_reply, payload.msg_id)

    except Exception as e:
        print(f"[Chat Error] {e}")


@app.post("/webhook/chat")
async def chat_reply(
    request: Request,
    background_tasks: BackgroundTasks,
    x_api_key: Optional[str] = Header(None, alias="X-API-Key")
):
    """[P3] Endpoint untuk menerima balasan chat interaktif dari user WA/Telegram."""
    # Verifikasi API Key
    verify_api_key(x_api_key)

    # Parse dan validasi payload
    try:
        body = await request.json()
        payload = ChatPayload(**body)
    except Exception as e:
        raise HTTPException(status_code=422, detail=f"Payload tidak valid: {str(e)}")

    # Lempar ke background task
    background_tasks.add_task(process_chat_reply, payload)
    return {"status": "ok"}
