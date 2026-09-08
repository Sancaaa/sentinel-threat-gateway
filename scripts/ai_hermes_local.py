import os
import json
import subprocess

# Lokasi executable framework Hermes milik panitia di server Linux.
# Sesuaikan jika nama file CLI-nya berbeda di dalam folder .hermes/bin/
HERMES_BIN_PATH = "/root/.hermes/bin/hermes-cli"

# Karena instruksi utama (System Prompt) nantinya akan Anda pindahkan ke 
# file /root/.hermes/SOUL.md, di sini kita cukup memberikan instruksi kerjanya saja.
USER_PROMPT_TEMPLATE = """Tolong buatkan pesan peringatan keamanan untuk WhatsApp berdasarkan laporan JSON hasil scan berikut. Patuhi format dan gaya bahasa yang ada di inti ingatan (SOUL) Anda:

{json_data}
"""

def generate_hermes_alert(scan_result_json: dict) -> str:
    print(f"      [Hermes Local] Mengirim payload ke framework .hermes lokal...")
    
    # 1. Rapikan data JSON
    payload_str = json.dumps(scan_result_json, indent=2)
    prompt = USER_PROMPT_TEMPLATE.format(json_data=payload_str)
    
    try:
        # 2. Mengeksekusi framework panitia melalui Command Line (Subprocess)
        # Asumsi cara memanggilnya: hermes-cli ask "teks prompt"
        # Jika perintah aslinya butuh flag (misal: --prompt), silakan ditambahkan di list ini.
        result = subprocess.run(
            [HERMES_BIN_PATH, "ask", prompt],
            capture_output=True,
            text=True,
            timeout=45 # Batas waktu 45 detik, karena model butuh waktu untuk 'berpikir'
        )
        
        # 3. Evaluasi Hasil
        if result.returncode == 0 and result.stdout:
            # Sukses: Kembalikan hasil teks yang di-generate oleh framework .hermes
            return result.stdout.strip()
        else:
            # Gagal di level framework
            error_msg = result.stderr.strip() if result.stderr else "Tidak ada output stderr."
            print(f"      [Hermes Local ERROR] Framework gagal memproses: {error_msg}")
            return f"🚨 [HERMES FRAMEWORK ERROR]\n\nGagal memproses di agen lokal.\nLog: {error_msg}"
            
    except FileNotFoundError:
        print(f"      [Hermes Local ERROR] Executable {HERMES_BIN_PATH} tidak ditemukan di server!")
        return f"🚨 [ERROR] Sistem Hermes panitia tidak ditemukan di direktori /root/.hermes/bin/."
    except subprocess.TimeoutExpired:
        print(f"      [Hermes Local ERROR] Framework .hermes terlalu lama merespon (Timeout).")
        return f"🚨 [ERROR TIMEOUT] Framework Hermes panitia sibuk atau mati."
    except Exception as e:
        print(f"      [Hermes Local FATAL ERROR] {e}")
        return f"🚨 [ERROR SYSTEM] Terjadi kesalahan saat memanggil agen lokal."
