@echo off
title SENTINEL Master Controller
echo ===========================================
echo 🚀 Memulai SENTINEL Threat Gateway...
echo ===========================================

echo [1/3] Menyalakan Otak Sentinel (FastAPI)...
start "SENTINEL Core (FastAPI)" cmd /k "uvicorn main:app --host 127.0.0.1 --port 8000"

timeout /t 3 /nobreak > nul

REM echo [2/3] Menyalakan Telinga Telegram... (DINONAKTIFKAN SEMENTARA)
REM start "SENTINEL Telegram Gateway" cmd /k "python tele_gateway.py"

echo [3/3] Menyalakan Telinga WhatsApp...
echo Tunggu sebentar hingga QR Code WhatsApp muncul...
echo -------------------------------------------
cd wa_gateway
node index.js
