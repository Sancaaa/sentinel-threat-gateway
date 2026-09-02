const { default: makeWASocket, useMultiFileAuthState, downloadMediaMessage } = require('@whiskeysockets/baileys');
const pino = require('pino');
const express = require('express');
const axios = require('axios');
const fs = require('fs');
const path = require('path');
const qrcode = require('qrcode-terminal');

const app = express();
app.use(express.json());

const SENTINEL_API_URL = "http://127.0.0.1:8000/webhook/ingest";
let sock;
let isProtected = false; // Status perlindungan Sentinel

async function connectToWA() {
    const { state, saveCreds } = await useMultiFileAuthState('auth_info_baileys');
    
    sock = makeWASocket({
        auth: state,
        logger: pino({ level: "silent" })
    });

    sock.ev.on('connection.update', (update) => {
        const { connection, qr } = update;
        if(qr) {
            console.log('\n[SCAN QR] Buka WhatsApp -> Linked Devices -> Scan QR ini:');
            qrcode.generate(qr, {small: true});
        }
        if(connection === 'close') {
            console.log('Koneksi terputus, mencoba menyambung ulang...');
            setTimeout(connectToWA, 3000);
        } else if(connection === 'open') {
            console.log('🚀 WA Gateway Terhubung! (Kirim /startSentinel dari nomormu untuk mengaktifkan perlindungan)');
        }
    });

    sock.ev.on('creds.update', saveCreds);

    sock.ev.on('messages.upsert', async m => {
        const msg = m.messages[0];
        if (!msg.message) return;

        const sender_id = msg.key.remoteJid;
        let text = msg.message.conversation || msg.message.extendedTextMessage?.text || "";

        // ==========================================
        // COMMAND HANDLING (Opt-in / Opt-out)
        // ==========================================
        // Memastikan command hanya bisa dijalankan oleh pemilik akun (dari device sendiri atau nomor sendiri)
        const isFromOwner = msg.key.fromMe || sender_id === sock.user.id;

        if (text === "/startSentinel" && isFromOwner) {
            isProtected = true;
            await sock.sendMessage(sender_id, { text: "✅ **Perlindungan SENTINEL Diaktifkan.**\nSistem kini memantau tautan & file yang masuk.\nKetik */stopSentinel* untuk mematikan dan mencabut akses sesi." });
            return;
        }

        if (text === "/stopSentinel" && isFromOwner) {
            isProtected = false;
            await sock.sendMessage(sender_id, { text: "🔴 **Perlindungan SENTINEL Dimatikan.**\nMencabut akses (logout) dari server..." });
            
            // Logout secara kriptografis & hapus folder sesi
            await sock.logout();
            fs.rmSync('auth_info_baileys', { recursive: true, force: true });
            console.log("Sesi WA dihapus atas perintah /stopSentinel. Server harus di-restart untuk pairing baru.");
            process.exit(0);
        }

        // Jika perlindungan belum diaktifkan atau pengirim adalah bot sendiri (loop), abaikan chat
        if (!isProtected || msg.key.fromMe) return;

        // ==========================================
        // THREAT DETECTION ENGINE
        // ==========================================
        let urls = text.match(/https?:\/\/[^\s<>"]+|www\.[^\s<>"]+/g) || [];
        let file_path = null;

        const docMsg = msg.message.documentMessage;
        if (docMsg) {
            try {
                const buffer = await downloadMediaMessage(msg, 'buffer', { }, { logger: pino({ level: 'silent' }) });
                const fileName = docMsg.fileName || "wa_document.tmp";
                file_path = path.join(__dirname, '..', 'temp_' + fileName);
                fs.writeFileSync(file_path, buffer);
            } catch (err) {
                console.error("Gagal download WA:", err.message);
            }
        }

        if (urls.length > 0 || file_path) {
            try {
                await axios.post(SENTINEL_API_URL, {
                    sender_id: sender_id,
                    platform: "whatsapp",
                    urls: urls,
                    file_path: file_path
                });
            } catch (err) {
                console.error("Gagal konek Sentinel Core:", err.message);
            }
        }
    });
}

app.post('/api/send-message', async (req, res) => {
    const { number, message } = req.body;
    if (!sock || !isProtected) return res.status(500).send({ error: "Sistem belum aktif" });
    try {
        await sock.sendMessage(number, { text: message });
        res.send({ status: "success" });
    } catch (err) {
        res.status(500).send({ error: err.message });
    }
});

app.listen(3000, () => {
    console.log("Menjalankan WhatsApp Gateway...");
    connectToWA();
});
