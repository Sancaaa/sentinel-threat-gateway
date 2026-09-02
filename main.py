import os
import uuid
from dotenv import load_dotenv
load_dotenv()

import asyncio
from fastapi import FastAPI, BackgroundTasks, Request

# Import dari folder scripts/
from scripts.pdf_link_extractor import extract_links_from_pdf
from scripts.vt_client import check_file_hash_vt, upload_and_scan_file_vt, calculate_sha256
from scripts.dom_phishing_detector import analyze_url_heuristics
from scripts.ai_hermes import generate_hermes_alert

app = FastAPI(title="SENTINEL Core Pipeline")

def send_alert_to_user(sender_id, platform, message):
    print(f"\n==================================================")
    print(f"MENGIRIM PESAN BALASAN KE {platform.upper()} ({sender_id})")
    print(f"{message}")
    print(f"==================================================\n")

async def process_threat_pipeline(sender_id: str, platform: str, file_path: str = None, text_urls: list = None):
    try:
        print(f"\n[Pipeline Start] Memproses pesan dari {sender_id}")
        
        # Inisialisasi JSON Payload
        scan_id = f"STN-{str(uuid.uuid4())[:8].upper()}"
        scan_report = {
            "scan_id": scan_id,
            "filename": os.path.basename(file_path) if file_path else "None",
            "risk_level": "SAFE",
            "threat_findings": {}
        }
        
        extracted_urls = text_urls if text_urls else []
        is_malicious = False

        if file_path and file_path.endswith('.pdf'):
            print("[Lapis 2] Mengekstrak PDF (Menggunakan script A3)...")
            pdf_urls = extract_links_from_pdf(file_path)
            extracted_urls.extend(pdf_urls)

        if extracted_urls:
            print("[Lapis 3] Menganalisis URL (DOM Heuristics A3)...")
            dom_results = []
            for url in extracted_urls:
                heuristics = analyze_url_heuristics(url)
                dom_results.append(heuristics)
                if heuristics.get("risk_verdict") == "PHISHING_RISK":
                    is_malicious = True
            scan_report["threat_findings"]["dom_heuristics"] = dom_results

        if file_path and file_path.endswith(('.apk', '.exe', '.zip')):
            print("[Lapis 4] Menganalisis File ke VirusTotal (VT Client A3)...")
            sha256 = calculate_sha256(file_path)
            vt_result = check_file_hash_vt(sha256)
            if not vt_result.get("found"):
                upload_and_scan_file_vt(file_path)
            else:
                scan_report["threat_findings"]["virustotal"] = vt_result
                if vt_result.get("positives", 0) > 0:
                    is_malicious = True

        if is_malicious:
            scan_report["risk_level"] = "CRITICAL"

        print("[Lapis 5] Memanggil DeepSeek AI (Hermes)...")
        ai_warning = generate_hermes_alert(scan_report)
        send_alert_to_user(sender_id, platform, ai_warning)

    except Exception as e:
        print(f"[ERROR] {str(e)}")

@app.post("/webhook/ingest")
async def ingest_message(request: Request, background_tasks: BackgroundTasks):
    payload = await request.json()
    sender_id = payload.get("sender_id")
    platform = payload.get("platform")
    file_path = payload.get("file_path")
    extracted_urls = payload.get("urls", [])

    background_tasks.add_task(process_threat_pipeline, sender_id, platform, file_path, extracted_urls)
    return {"status": "ok"}
