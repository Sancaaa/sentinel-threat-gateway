import os
import json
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
   - [PARAGRAF 1]: Kutipan Pesan Asli. Wajib mencetak UTUH isi dari `context.sender` (nama pengirim, nomor telepon, dan nama grup) beserta `context.message` dari JSON. JANGAN menyensor atau menghilangkan nomor teleponnya! (Contoh: Pesan dari *Nama (+628xx) di Grup X*: _"Isi pesan asli"_)
   - [PARAGRAF 2]: Ringkasan Situasi (Maksimal 2 kalimat sederhana untuk orang awam).
   - [PARAGRAF 3]: 🔍 *Temuan Teknis:* (2-3 poin ringkas berisi bukti konkret dari JSON).
   - [PARAGRAF 4]: 🛡️ *Tindakan yang Harus Dilakukan:* (Daftar langkah aksi cepat).
4. Gunakan format Markdown WhatsApp/Telegram (*bold*, _italic_).
"""

def generate_hermes_alert(scan_result_json: dict) -> str:
    print(f"      [Hermes] Menyusun JSON Prompt dan Mengirim ke DeepSeek...")
    api_key = os.getenv("DEEPSEEK_API_KEY", "")
    
    if not api_key:
        return f"🚨 [MOCK AI - No API Key]\n\n{json.dumps(scan_result_json, indent=2)}"
        
    try:
        client = OpenAI(
            api_key=api_key,
            base_url="https://api.deepseek.com"
        )
        
        user_prompt = f"Buatkan pesan peringatan keamanan berdasarkan laporan JSON berikut:\n\n{json.dumps(scan_result_json, indent=2)}"
        
        response = client.chat.completions.create(
            model="deepseek-chat",
            messages=[
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": user_prompt}
            ],
            max_tokens=500,
            temperature=0.2
        )
        return response.choices[0].message.content.strip()
    except Exception as e:
        return f"🚨 SENTINEL ALERT: Sistem AI mengalami gangguan! ({e})"
