"""
Lightweight Mock Server for SENTINEL Threat Gateway
Purpose: Zero-latency dummy server for Anggota 2 to shoot demo videos and test Telegram Webhook / Postman.
Author: Anggota 3
"""

import json
import os
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs

PORT = 8080
PAYLOADS_FILE = os.path.join(os.path.dirname(__file__), "dummy_payloads.json")

with open(PAYLOADS_FILE, "r", encoding="utf-8") as f:
    DATA = json.load(f)["scenarios"]

MOCK_LLM_RESPONSES = {
    "scenario_1_apk_trojan": (
        "🚨 *SENTINEL ALERT: ANCAMAN KRITIS TERDETEKSI*\n\n"
        "File *Surat_Undangan_Pernikahan_Digital.apk* yang Anda terima adalah malware (Trojan SpyBanker) "
        "yang menyamar sebagai undangan pernikahan digital. File ini dirancang untuk menyadap SMS dan mencuri kode OTP perbankan Anda.\n\n"
        "🔍 *Temuan Teknis:*\n"
        "• 48 dari 72 Antivirus mendeteksi file berbahaya (VirusTotal).\n"
        "• Teridentifikasi sebagai varian *Android.Trojan.SpyBanker* & *SmsStealer*.\n\n"
        "⚡ *Tindakan yang Harus Dilakukan:*\n"
        "1. *JANGAN DI-INSTALL ATAU DIBUKA.*\n"
        "2. Segera hapus file ini dari perangkat Anda.\n"
        "3. Beritahu pengirim pesan bahwa akunnya terindikasi diretas."
    ),
    "scenario_2_pdf_phishing": (
        "🚨 *SENTINEL ALERT: INDIKASI PHISHING (PENCURIAN DATA)*\n\n"
        "Dokumen *Tagihan_BPJS_Kesehatan_Maret.pdf* berisi tautan berbahaya yang mengarahkan Anda ke portal tiruan BPJS palsu. "
        "Situs tersebut dirancang untuk mencuri kata sandi dan data pribadi Anda.\n\n"
        "🔍 *Temuan Teknis:*\n"
        "• Ditemukan formulir input *Password* pada domain tidak resmi: `verifikasi-akun-bpjs-update2026.xyz`.\n"
        "• Google Safe Browsing mengonfirmasi tautan berstatus *Social Engineering (Phishing)*.\n\n"
        "⚡ *Tindakan yang Harus Dilakukan:*\n"
        "1. Jangan klik tautan di dalam dokumen tersebut.\n"
        "2. Jangan masukkan data sensitif atau password di web mencurigakan.\n"
        "3. Akses informasi resmi hanya melalui aplikasi *Mobile JKN* atau situs resmi bpjs-kesehatan.go.id."
    ),
    "scenario_3_fake_extension": (
        "🚨 *SENTINEL ALERT: EKSTENSI PALSU (PENYAMARAN FILE)*\n\n"
        "File *Bukti_Transfer_Bank_BCA.pdf* BUKAN dokumen PDF asli, melainkan aplikasi Android (.APK) berbahaya "
        "yang sengaja diganti namanya agar Anda terkecoh untuk membukanya.\n\n"
        "🔍 *Temuan Teknis:*\n"
        "• Magic Bytes biner: Terdeteksi format Android APK (Bukan Adobe PDF).\n"
        "• 39 mesin Antivirus mendeteksi sebagai *Android.FakeDoc.B*.\n\n"
        "⚡ *Tindakan yang Harus Dilakukan:*\n"
        "1. Jangan ubah atau install file ini.\n"
        "2. Hapus file segera dari ponsel Anda."
    ),
    "scenario_4_clean_file": (
        "✅ *SENTINEL SCAN: FILE AMAN*\n\n"
        "File *Jadwal_Hackathon_2026.pdf* telah diverifikasi dan dinyatakan *bersih* dari ancaman malware, script macro, maupun tautan phishing.\n\n"
        "🔍 *Hasil Pemindaian:*\n"
        "• 0 dari 71 Antivirus mendeteksi ancaman (VirusTotal Clean).\n"
        "• Struktur biner PDF valid dan aman.\n\n"
        "⚡ *Status:* File aman untuk dibuka dan diunduh."
    )
}

class SentinelMockHandler(BaseHTTPRequestHandler):
    def _send_json(self, status_code: int, data: dict):
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(json.dumps(data, indent=2).encode("utf-8"))

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/health":
            self._send_json(200, {"status": "ok", "service": "SENTINEL Mock Server", "version": "1.0.0"})
        elif parsed.path == "/api/scenarios":
            self._send_json(200, DATA)
        elif parsed.path.startswith("/api/scenario/"):
            scenario_key = parsed.path.replace("/api/scenario/", "").strip()
            if scenario_key in DATA:
                self._send_json(200, {
                    "scenario": scenario_key,
                    "analysis_payload": DATA[scenario_key]["payload"],
                    "llm_alert": MOCK_LLM_RESPONSES.get(scenario_key, "")
                })
            else:
                self._send_json(404, {"error": "Scenario not found", "available": list(DATA.keys())})
        else:
            self._send_json(200, {
                "message": "SENTINEL Mock Server Online",
                "endpoints": [
                    "GET /health",
                    "GET /api/scenarios",
                    "GET /api/scenario/{scenario_key}",
                    "POST /api/scan"
                ],
                "available_scenarios": list(DATA.keys())
            })

    def do_POST(self):
        parsed = urlparse(self.path)
        content_length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(content_length) if content_length > 0 else b"{}"

        try:
            req_data = json.loads(body) if body else {}
        except Exception:
            req_data = {}

        if parsed.path == "/api/scan":
            filename = req_data.get("filename", "").lower()
            # Auto-matching berdasarkan nama file
            if "undangan" in filename or "tilang" in filename or filename.endswith(".apk"):
                key = "scenario_1_apk_trojan"
            elif "bpjs" in filename or "tagihan" in filename or "pln" in filename:
                key = "scenario_2_pdf_phishing"
            elif "transfer" in filename or "bca" in filename:
                key = "scenario_3_fake_extension"
            else:
                key = req_data.get("scenario", "scenario_4_clean_file")

            selected = DATA.get(key, DATA["scenario_1_apk_trojan"])
            self._send_json(200, {
                "status": "SUCCESS",
                "matched_scenario": key,
                "analysis": selected["payload"],
                "alert_message": MOCK_LLM_RESPONSES.get(key, "")
            })
        else:
            self._send_json(404, {"error": "Endpoint not found"})

def run_server():
    server_address = ("", PORT)
    httpd = HTTPServer(server_address, SentinelMockHandler)
    print(f">> [SENTINEL MOCK SERVER] Running at http://localhost:{PORT}")
    print(f">> Ready for Anggota 2 demo video shooting & Postman tests.")
    httpd.serve_forever()

if __name__ == "__main__":
    run_server()
