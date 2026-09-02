#!/bin/bash
echo "==========================================="
echo "🚀 Memulai SENTINEL Threat Gateway..."
echo "==========================================="

# Jalankan FastAPI di background
echo "[1/3] Menyalakan Otak Sentinel (FastAPI)..."
uvicorn main:app --host 127.0.0.1 --port 8000 &
FASTAPI_PID=$!

sleep 3

# Jalankan Telegram di background
echo "[2/3] Menyalakan Telinga Telegram..."
python tele_gateway.py &
TELE_PID=$!

echo "[3/3] Menyalakan Telinga WhatsApp..."
echo "Tunggu sebentar hingga QR Code WhatsApp muncul di bawah ini:"
echo "-------------------------------------------"
# Jalankan Node di foreground agar QR Code bisa di-scan dari terminal
cd wa_gateway
node index.js

# Jika user menekan Ctrl+C pada Node, matikan juga background process lainnya
kill $FASTAPI_PID
kill $TELE_PID
echo "Sentinel dimatikan."
