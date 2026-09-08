import os
import telebot
import requests
import re
from dotenv import load_dotenv

load_dotenv()
TOKEN = os.getenv("TELEGRAM_BOT_TOKEN")
WEBHOOK_API_KEY = os.getenv("SENTINEL_WEBHOOK_API_KEY", "")

if not TOKEN:
    print("Silakan isi TELEGRAM_BOT_TOKEN di .env")
    exit(1)

if not WEBHOOK_API_KEY:
    print("⚠️  PERINGATAN: SENTINEL_WEBHOOK_API_KEY belum diset! Request ke Sentinel Core akan ditolak.")

bot = telebot.TeleBot(TOKEN)
SENTINEL_URL = "http://127.0.0.1:8000/webhook/ingest"

# H7 FIX: Persistent Database untuk mencatat siapa yang sudah Opt-In
ACTIVE_USERS_FILE = os.path.abspath("tele_active_users.json")
import json

def load_active_users():
    if os.path.exists(ACTIVE_USERS_FILE):
        try:
            with open(ACTIVE_USERS_FILE, "r") as f:
                return set(json.load(f))
        except Exception as e:
            print(f"Gagal memuat active_users: {e}")
    return set()

def save_active_users(users_set):
    try:
        with open(ACTIVE_USERS_FILE, "w") as f:
            json.dump(list(users_set), f)
    except Exception as e:
        print(f"Gagal menyimpan active_users: {e}")

active_users = load_active_users()

@bot.message_handler(commands=['startSentinel'])
def handle_start(message):
    chat_id = str(message.chat.id)
    active_users.add(chat_id)
    save_active_users(active_users)
    bot.reply_to(message, "✅ **Perlindungan SENTINEL Diaktifkan.**\n\nSistem kini akan otomatis memantau dan menganalisis setiap tautan/file mencurigakan yang Anda kirimkan ke sini.\n\nKetik `/stopSentinel` kapan saja untuk mematikan perlindungan dan menghapus sesi Anda.", parse_mode="Markdown")

@bot.message_handler(commands=['stopSentinel'])
def handle_stop(message):
    chat_id = str(message.chat.id)
    if chat_id in active_users:
        active_users.remove(chat_id)
        save_active_users(active_users)
    bot.reply_to(message, "🔴 **Perlindungan SENTINEL Dimatikan.**\n\nSesi Anda telah dihapus. Kami tidak lagi memproses pesan Anda.\nKlik atau kirim `/startSentinel` untuk terhubung kembali.", parse_mode="Markdown")

@bot.message_handler(content_types=['text', 'document'])
def handle_message(message):
    chat_id = str(message.chat.id)
    
    # Mencegah pemrosesan jika user belum /startSentinel
    if chat_id not in active_users:
        return

    urls = []
    file_path = None

    if message.text:
        urls = re.findall(r'https?://(?:[-\w.]|(?:%[\da-fA-F]{2}))+[/\w\-.~:?#[\]@!$&\'()*+,;=]*', message.text)
        
    if message.document:
        print(f"[DEBUG] Document received: {message.document.file_name} (Mime: {message.document.mime_type})")
        try:
            print(f"[DEBUG] Attempting to download file_id: {message.document.file_id}")
            file_info = bot.get_file(message.document.file_id)
            downloaded_file = bot.download_file(file_info.file_path)
            
            # Buat direktori quarantine jika belum ada
            quarantine_dir = os.path.abspath("quarantine")
            os.makedirs(quarantine_dir, exist_ok=True)
            
            file_path = os.path.join(quarantine_dir, f"temp_{message.document.file_name}")
            with open(file_path, 'wb') as new_file:
                new_file.write(downloaded_file)
            print(f"[DEBUG] File successfully downloaded and saved to: {file_path}")
        except Exception as e:
            print(f"[ERROR] Gagal download dari Tele: {e}")

    if urls or file_path:
        sender_name = message.from_user.first_name
        if message.from_user.username:
            sender_name += f" (@{message.from_user.username})"
            
        payload = {
            "sender_id": chat_id,
            "platform": "telegram",
            "urls": urls,
            "file_path": file_path,
            "original_sender": sender_name,
            "original_message": message.text or message.caption or "",
            "msg_id": str(message.message_id)
        }
        
        print(f"[DEBUG] Sending payload to Sentinel Core: {SENTINEL_URL}")
        print(f"[DEBUG] Payload content: {payload}")
        
        try:
            response = requests.post(SENTINEL_URL, json=payload, headers={"X-API-Key": WEBHOOK_API_KEY}, timeout=10)
            print(f"[DEBUG] Sentinel Core response status: {response.status_code}")
            print(f"[DEBUG] Sentinel Core response text: {response.text}")
        except Exception as e:
            print(f"[ERROR] Request to Sentinel Core failed: {e}")
            bot.send_message(chat_id, "Sistem keamanan sedang offline.")
            
    elif message.text:
        # [P3] Rute Interaktif: Kirim chat biasa ke endpoint /webhook/chat
        CHAT_URL = "http://127.0.0.1:8000/webhook/chat"
        print(f"[DEBUG] Obrolan teks terdeteksi, mengirim ke Sentinel Core: {CHAT_URL}")
        
        chat_payload = {
            "sender_id": chat_id,
            "platform": "telegram",
            "message": message.text,
            "msg_id": str(message.message_id)
        }
        
        try:
            response = requests.post(CHAT_URL, json=chat_payload, headers={"X-API-Key": WEBHOOK_API_KEY}, timeout=10)
            print(f"[DEBUG] Sentinel Chat response status: {response.status_code}")
        except Exception as e:
            print(f"[ERROR] Request chat ke Sentinel Core gagal: {e}")

print("🚀 Telegram Gateway Berjalan! (Menunggu /startSentinel)")
bot.infinity_polling()
