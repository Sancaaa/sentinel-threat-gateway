const { default: makeWASocket, useMultiFileAuthState, downloadMediaMessage, downloadContentFromMessage, jidNormalizedUser } = require('@whiskeysockets/baileys');
const pino = require('pino');
const express = require('express');
const axios = require('axios');
const fs = require('fs');
const path = require('path');
const qrcode = require('qrcode-terminal');
const NodeCache = require('node-cache');

const messageRetryCache = new NodeCache({ stdTTL: 600 }); // Cache 10 menit untuk retry pesan
let contactsMap = {}; // Menyimpan daftar kontak lokal

const app = express();
app.use(express.json());

const SENTINEL_API_URL = "http://127.0.0.1:8000/webhook/ingest";
let sock;
const ACTIVE_USERS_FILE = path.join(__dirname, 'wa_active_users.json');
let activeUsers = [];

function loadActiveUsers() {
    if (fs.existsSync(ACTIVE_USERS_FILE)) {
        try {
            activeUsers = JSON.parse(fs.readFileSync(ACTIVE_USERS_FILE, 'utf8'));
        } catch (e) {
            console.error("Gagal membaca wa_active_users.json", e);
        }
    }
}

function saveActiveUsers(users) {
    fs.writeFileSync(ACTIVE_USERS_FILE, JSON.stringify(users), 'utf8');
}

loadActiveUsers();
// [C5 FIX] API Key untuk autentikasi endpoint send-message.
// Harus sama dengan SENTINEL_WEBHOOK_API_KEY di .env agar hanya
// pipeline core yang bisa mengirim pesan via gateway ini.
const GATEWAY_API_KEY = process.env.SENTINEL_WEBHOOK_API_KEY || "";

// [C2 FIX] API Key yang dikirim ke Sentinel Core saat forward pesan dari WA
const CORE_API_KEY = process.env.SENTINEL_WEBHOOK_API_KEY || "";

// [C5 FIX] Middleware autentikasi untuk endpoint API
function authenticateApiKey(req, res, next) {
    const apiKey = req.headers['x-api-key'];

    if (!GATEWAY_API_KEY) {
        return res.status(503).json({
            error: "Server belum dikonfigurasi: SENTINEL_WEBHOOK_API_KEY belum diset."
        });
    }

    if (!apiKey || apiKey !== GATEWAY_API_KEY) {
        return res.status(403).json({
            error: "API Key tidak valid atau tidak disertakan. Sertakan header X-API-Key."
        });
    }

    next();
}

async function connectToWA() {
    const { state, saveCreds } = await useMultiFileAuthState('auth_info_baileys');
    
    sock = makeWASocket({
        auth: state,
        printQRInTerminal: true,
        logger: pino({ level: 'silent' }),
        getMessage: async (key) => {
            if (key.id) {
                const cachedMessage = messageRetryCache.get(key.id);
                if (cachedMessage) {
                    return cachedMessage;
                }
            }
            return undefined;
        }
    });

    sock.ev.on('connection.update', (update) => {
        const { connection, lastDisconnect, qr } = update;
        if (qr) qrcode.generate(qr, { small: true });
        if (connection === 'close') {
            console.log("Koneksi terputus, mencoba menyambung ulang...");
            connectToWA();
        } else if (connection === 'open') {
            console.log("🚀 WA Gateway Terhubung! (Kirim /startSentinel dari nomormu untuk mengaktifkan perlindungan)");
        }
    });

    // Simpan daftar kontak ke dalam memory
    sock.ev.on('contacts.upsert', (contacts) => {
        for (const contact of contacts) {
            if (contact.id) {
                contactsMap[contact.id] = contact.name || contact.notify || contact.verifiedName;
            }
        }
    });
    sock.ev.on('contacts.update', (contacts) => {
        for (const contact of contacts) {
            if (contact.id && (contact.name || contact.notify)) {
                contactsMap[contact.id] = contact.name || contact.notify || contactsMap[contact.id];
            }
        }
    });

    sock.ev.on('creds.update', saveCreds);

    sock.ev.on('messages.upsert', async m => {
        const msg = m.messages[0];
        
        // Simpan pesan ke cache untuk keperluan retry (Fix bug Waiting for message)
        if (msg.key && msg.key.id && msg.message) {
            messageRetryCache.set(msg.key.id, msg.message);
        }

        if (!msg.message) return;

        const sender_id = msg.key.remoteJid;
        let text = msg.message.conversation || msg.message.extendedTextMessage?.text || "";

        // ==========================================
        // COMMAND HANDLING (Opt-in / Opt-out Publik)
        // ==========================================
        
        if (text === "/startSentinel") {
            if (!activeUsers.includes(sender_id)) {
                activeUsers.push(sender_id);
                saveActiveUsers(activeUsers);
            }
            const selfJid = jidNormalizedUser(sender_id);
            const sentMsg = await sock.sendMessage(selfJid, { text: "✅ **Perlindungan SENTINEL Diaktifkan.**\nSistem kini memantau tautan & file yang masuk ke chat ini.\nKetik */stopSentinel* untuk mematikan layanan." });
            if (sentMsg && sentMsg.key && sentMsg.key.id && sentMsg.message) {
                messageRetryCache.set(sentMsg.key.id, sentMsg.message);
            }
            return;
        }

        if (text === "/stopSentinel") {
            activeUsers = activeUsers.filter(id => id !== sender_id);
            saveActiveUsers(activeUsers);
            const selfJid = jidNormalizedUser(sender_id);
            const sentMsg = await sock.sendMessage(selfJid, { text: "❌ **Perlindungan SENTINEL Dinonaktifkan.**" });
            if (sentMsg && sentMsg.key && sentMsg.key.id && sentMsg.message) {
                messageRetryCache.set(sentMsg.key.id, sentMsg.message);
            }
            return;
        }

        // Jangan menscan pesan bot itu sendiri
        if (msg.key.fromMe) return;

        // ==========================================
        // THREAT DETECTION ENGINE (Silent Monitoring)
        // ==========================================
        
        let urls = text.match(/https?:\/\/[^\s<>"]+|www\.[^\s<>"]+/g) || [];
        let file_path = null;

        if (msg.message.documentMessage || msg.message.documentWithCaptionMessage) {
            let docMsg = msg.message.documentMessage || msg.message.documentWithCaptionMessage.message.documentMessage;
            try {
                const stream = await downloadContentFromMessage(docMsg, 'document');
                let buffer = Buffer.from([]);
                for await (const chunk of stream) {
                    buffer = Buffer.concat([buffer, chunk]);
                }
                const fileName = docMsg.fileName || `temp_${Date.now()}.bin`;
                file_path = path.join(__dirname, '..', fileName);
                fs.writeFileSync(file_path, buffer);
                console.log(`[WA Gateway] File terunduh: ${fileName}`);
            } catch (err) {
                console.error("Gagal mendownload file:", err.message);
            }
        }

        if (urls.length > 0 || file_path) {
            try {
                // Ambil info pengirim asli dan Grup (jika ada)
                const actualSenderJid = msg.key.participant || sender_id;
                const contactName = contactsMap[actualSenderJid];
                let senderName = contactName || msg.pushName || "User Tidak Diketahui";
                
                let groupName = "Private Chat";
                if (sender_id.endsWith('@g.us')) {
                    try {
                        const groupMeta = await sock.groupMetadata(sender_id);
                        groupName = groupMeta.subject;
                        senderName = `${senderName} di Grup '${groupName}'`;
                    } catch (e) {
                        senderName = `${senderName} di Grup Tidak Diketahui`;
                    }
                }

                console.log(`[WA Gateway] Terdeteksi link/file dari: ${senderName}`);

                // Kirim ke Sentinel Core (Tidak peduli sender_id-nya apa, karena nanti dibroadcast ke Admin)
                await axios.post(SENTINEL_API_URL, {
                    sender_id: sender_id, // Sentinel Core memerlukan parameter ini, tapi respon akan di-broadcast
                    platform: "whatsapp",
                    urls: urls,
                    file_path: file_path,
                    original_sender: senderName,
                    original_message: text
                }, {
                    headers: {
                        'X-API-Key': CORE_API_KEY
                    }
                });
            } catch (err) {
                console.error("Gagal konek Sentinel Core:", err.message);
            }
        }
    });
}

// [C5 FIX] Endpoint send-message sekarang dilindungi oleh API Key authentication middleware
app.post('/api/send-message', authenticateApiKey, async (req, res) => {
    const { message } = req.body;
    if (!sock) return res.status(500).send({ error: "Sistem belum siap" });

    if (!message) {
        return res.status(400).send({ error: "Parameter 'message' wajib diisi" });
    }

    try {
        if (activeUsers.length === 0) {
            console.log("[Gateway] Tidak ada Admin yang terdaftar untuk menerima alert.");
            return res.send({ status: "skipped", reason: "No active users" });
        }

        // Broadcast alert ke semua Admin yang sudah /startSentinel
        for (let adminJid of activeUsers) {
            adminJid = jidNormalizedUser(adminJid); // Hapus akhiran :15 device ID
            const sentMsg = await sock.sendMessage(adminJid, { text: message });
            
            // CRITICAL: Simpan pesan keluar ke cache untuk proses retry
            if (sentMsg && sentMsg.key && sentMsg.key.id && sentMsg.message) {
                messageRetryCache.set(sentMsg.key.id, sentMsg.message);
            }
        }
        res.send({ status: "success", broadcasted_to: activeUsers.length });
    } catch (err) {
        console.error("Gagal mengirim pesan via API:", err);
        res.status(500).send({ error: err.message });
    }
});

app.listen(3000, () => {
    if (!GATEWAY_API_KEY) {
        console.warn("⚠️  PERINGATAN: SENTINEL_WEBHOOK_API_KEY belum diset! Endpoint /api/send-message akan menolak semua request.");
    }
    console.log("Menjalankan WhatsApp Gateway...");
    connectToWA();
});
