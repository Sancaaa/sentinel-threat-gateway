const express = require('express');
// Baileys loaded dynamically (ESM)
const pino = require('pino');
const axios = require('axios');
const fs = require('fs');
const path = require('path');
const qrcode = require('qrcode-terminal');
const NodeCache = require('node-cache');

let makeWASocket, useMultiFileAuthState, downloadContentFromMessage, jidNormalizedUser, isLidUser, Browsers;

const app = express();
app.use(express.json());

require('dotenv').config({ path: path.join(__dirname, '..', '.env') });
const SENTINEL_API_URL = "http://127.0.0.1:8000/webhook/ingest";
const CORE_API_KEY = process.env.SENTINEL_WEBHOOK_API_KEY || "SuperSecretKey123";
const ACTIVE_USERS_FILE = path.join(__dirname, 'wa_active_users.json');

let activeUsers = [];
function loadActiveUsers() {
    if (fs.existsSync(ACTIVE_USERS_FILE)) {
        try { activeUsers = JSON.parse(fs.readFileSync(ACTIVE_USERS_FILE, 'utf8')); } catch (e) {}
    }
}
function saveActiveUsers(users) {
    fs.writeFileSync(ACTIVE_USERS_FILE, JSON.stringify(users), 'utf8');
}
loadActiveUsers();

const sessions = {}; // Map phoneNumber -> { sock, contactsMap, messageRetryCache }

const authenticateApiKey = (req, res, next) => {
    const apiKey = req.headers['x-api-key'];
    if (!apiKey || apiKey !== CORE_API_KEY) {
        return res.status(401).send({ error: "Unauthorized: Invalid API Key" });
    }
    next();
};

function extractUrls(text) {
    return text.match(/https?:\/\/[^\s<>"]+|www\.[^\s<>"]+/g) || [];
}

/**
 * Resolve the correct JID to reply to.
 * - If fromMe, reply to own JID (self-chat).
 * - Otherwise, use the exact sender remoteJid (preserving @lid if present).
 */
function getReplyJid(sock, msg) {
    if (msg.key.fromMe) {
        // Self-chat: send to our own normalized JID
        return jidNormalizedUser(sock.user.id);
    }
    // Reply directly to the sender — this may be @s.whatsapp.net or @lid
    return msg.key.remoteJid;
}

/**
 * Extract a phone number from a JID for display/pairing purposes.
 * Works for both @s.whatsapp.net and @lid JIDs.
 * For LID JIDs, the number part is opaque and NOT a phone number.
 */
function extractPhoneFromJid(jid) {
    if (!jid) return null;
    return jid.split('@')[0].split(':')[0].replace(/\D/g, '');
}

async function createSession(phoneNumber, isGateway = false, replyJid = null, parentSock = null, parentMsg = null) {
    const folderName = isGateway ? 'auth_info_baileys' : `auth_info_baileys_${phoneNumber}`;
    const folderPath = path.join(__dirname, folderName);
    
    if (!fs.existsSync(folderPath)) {
        fs.mkdirSync(folderPath, { recursive: true });
    }

    const { state, saveCreds } = await useMultiFileAuthState(folderPath);
    
    const messageRetryCache = new NodeCache({ stdTTL: 600 });
    let contactsMap = {};

    const sock = makeWASocket({
        auth: state,
        logger: pino({ level: isGateway ? 'warn' : 'silent' }),
        browser: Browsers.ubuntu('Chrome'),
        markOnlineOnConnect: false,
        getMessage: async (key) => {
            if (key.id) {
                const cachedMessage = messageRetryCache.get(key.id);
                if (cachedMessage) {
                    console.log(`[getMessage] Cache HIT untuk key: ${key.id}`);
                    return cachedMessage;
                }
            }
            console.log(`[getMessage] Cache MISS untuk key: ${key.id || 'unknown'}`);
            return undefined;
        }
    });

    sessions[phoneNumber] = { sock, contactsMap, messageRetryCache };

    let pairingTimeout = null;

    if (!isGateway && !sock.authState.creds.registered) {
        console.log(`[${phoneNumber}] Meminta pairing code untuk nomor: ${phoneNumber}...`);
        setTimeout(async () => {
            try {
                const code = await sock.requestPairingCode(phoneNumber);
                const formattedCode = code?.match(/.{1,4}/g)?.join('-') || code;
                console.log(`[Pairing Code] untuk ${phoneNumber}: ${formattedCode}`);
                
                // Kirim kode ini ke nomor client via Gateway
                const gatewaySock = parentSock || (sessions['gateway'] ? sessions['gateway'].sock : null);
                
                if (gatewaySock && replyJid) {
                    console.log(`[Gateway] Mengirim Pairing Code ke JID: ${replyJid}`);
                    
                    const msgContent = { 
                        text: `🔄 *KODE TAUTAN SENTINEL ANDA*\n\nSilakan buka aplikasi WhatsApp Anda:\n1️⃣ Buka *Setelan* → *Perangkat Tertaut*\n2️⃣ Ketuk *Tautkan Perangkat*\n3️⃣ Pilih *Tautkan dengan Nomor Telepon*\n4️⃣ Masukkan kode berikut:\n\n*${formattedCode}*\n\n⚠️ Pastikan nomor ${phoneNumber} benar dan sesuai dengan akun WhatsApp Anda.\n_(Kode ini akan hangus dalam 3 menit)_` 
                    };
                    const sendOptions = parentMsg ? { quoted: parentMsg } : {};
                    
                    try {
                        const sentMsg = await gatewaySock.sendMessage(replyJid, msgContent, sendOptions);
                        console.log(`[Gateway] ✅ Pairing Code sendMessage() returned:`, JSON.stringify(sentMsg?.key || 'null'));
                        
                        if (sentMsg?.key?.id && sentMsg.message && sessions['gateway']) {
                            sessions['gateway'].messageRetryCache.set(sentMsg.key.id, sentMsg.message);
                        }
                    } catch (sendErr) {
                        console.error(`[Gateway] ❌ Gagal mengirim Pairing Code:`, sendErr.message);
                        console.error(`[Gateway] Stack:`, sendErr.stack);
                    }
                }

                // Auto-cleanup jika user tidak memasukkan kode dalam 3 menit
                pairingTimeout = setTimeout(async () => {
                    if (sessions[phoneNumber] && !sessions[phoneNumber].sock.authState.creds.registered) {
                        console.log(`[${phoneNumber}] Waktu pairing habis. Sesi dibatalkan.`);
                        try { sessions[phoneNumber].sock.ev.removeAllListeners('creds.update'); } catch(e){}
                        try { sessions[phoneNumber].sock.ws.close(); } catch(e){}
                        delete sessions[phoneNumber];
                        
                        setTimeout(() => {
                            const cleanupPath = path.join(__dirname, folderName);
                            if (fs.existsSync(cleanupPath)) fs.rmSync(cleanupPath, { recursive: true, force: true });
                        }, 2000);
                        
                        if (parentSock && replyJid) {
                            const sendOptions = parentMsg ? { quoted: parentMsg } : {};
                            try {
                                await parentSock.sendMessage(replyJid, { text: "⏳ *Waktu Habis*\n\nAnda tidak memasukkan kode tautan dalam waktu 3 menit. Sesi dibatalkan untuk menghemat memori server. Ketik /startSentinel jika ingin mencoba lagi." }, sendOptions);
                            } catch (sendErr) {
                                console.error(`[Gateway] Gagal kirim timeout notice:`, sendErr.message);
                            }
                        }
                    }
                }, 180000);

            } catch (err) {
                console.error(`Gagal request pairing code untuk ${phoneNumber}:`, err);
                const gatewaySock = parentSock || (sessions['gateway'] ? sessions['gateway'].sock : null);
                if (gatewaySock && replyJid) {
                    const sendOptions = parentMsg ? { quoted: parentMsg } : {};
                    try {
                        await gatewaySock.sendMessage(replyJid, { text: `❌ Gagal membuat kode tautan untuk ${phoneNumber}. Pastikan format nomor benar (awali dengan 62, tanpa 0 atau +).\n\nContoh benar: 6281234567890\nContoh salah: 081234567890, +6281234567890` }, sendOptions);
                    } catch (sendErr) {
                        console.error(`[Gateway] Gagal kirim error notice:`, sendErr.message);
                    }
                }
            }
        }, 2000); // Delay slightly to ensure socket initializes
    }

    sock.ev.on('connection.update', async (update) => {
        const { connection, qr } = update;
        
        // GATEWAY: Tampilkan QR Code
        if (qr && isGateway) {
            console.log('\n[GATEWAY] Scan QR ini untuk menghidupkan Bot Pusat Sentinel:');
            qrcode.generate(qr, { small: true });
        }

        if (connection === 'close') {
            const statusCode = update.lastDisconnect?.error?.output?.statusCode;
            console.log(`[${phoneNumber}] Koneksi terputus. Status Code: ${statusCode || 'unknown'}`);
            
            // 1. Jika Logged Out (401), JANGAN Reconnect. Hapus kredensial.
            if (statusCode === 401) {
                console.log(`[${phoneNumber}] Sesi LoggedOut (401). Menghapus kredensial.`);
                sock.ev.removeAllListeners('creds.update');
                delete sessions[phoneNumber];
                setTimeout(() => {
                    const cleanupPath = path.join(__dirname, folderName);
                    if (fs.existsSync(cleanupPath)) fs.rmSync(cleanupPath, { recursive: true, force: true });
                }, 2000);
                return;
            }

            // 2. Jika Akses Ditolak/Banned (403), JANGAN Reconnect.
            if (statusCode === 403) {
                console.log(`[${phoneNumber}] 🚨 AKSES DITOLAK (403). Nomor mungkin dibatasi. Menghentikan auto-reconnect untuk mencegah BANNED permanen.`);
                return;
            }

            // 3. Smart Backoff (Mencegah Spam / Infinite Reconnect Loop)
            let delay = 5000; // Default 5 detik
            
            if (statusCode === 515) {
                // 515: Restart Required (Aman, minta reconnect instan)
                delay = 2000;
            } else if (statusCode === 429) {
                // 429: Rate Limited (Tahan 1 menit)
                console.log(`[${phoneNumber}] ⚠️ Rate Limited (429). Menunda reconnect 1 menit...`);
                delay = 60000;
            } else if (statusCode === 440) {
                // 440: Connection Replaced (Tahan 30 detik)
                console.log(`[${phoneNumber}] ⚠️ Connection Replaced (440). Menunda reconnect 30 detik...`);
                delay = 30000;
            }

            // Pengecualian: Jika sedang dalam proses pairing, pertahankan koneksi
            if (!isGateway && !sock.authState.creds.registered) {
                console.log(`[${phoneNumber}] Koneksi terputus saat proses pairing. Menyambung ulang dalam ${delay/1000} detik...`);
                setTimeout(() => createSession(phoneNumber, isGateway), delay);
                return;
            }

            console.log(`[${phoneNumber}] Menyambung ulang dalam ${delay/1000} detik...`);
            setTimeout(() => createSession(phoneNumber, isGateway), delay);
        } else if (connection === 'open') {
            console.log(`[${phoneNumber}] 🚀 Terhubung ke WhatsApp!`);
            if (isGateway) {
                console.log(`[Gateway] Bot JID: ${sock.user.id}`);
                console.log(`[Gateway] Bot JID (normalized): ${jidNormalizedUser(sock.user.id)}`);
            }
            if (pairingTimeout) clearTimeout(pairingTimeout);
            
            if (!isGateway && !activeUsers.includes(phoneNumber)) {
                activeUsers.push(phoneNumber);
                saveActiveUsers(activeUsers);
                
                // Kirim pesan selamat datang ke client itu sendiri
                setTimeout(async () => {
                    const selfJid = jidNormalizedUser(sock.user.id);
                    console.log(`[${phoneNumber}] Mengirim welcome message ke self: ${selfJid}`);
                    try {
                        await sock.sendMessage(selfJid, { text: "✅ **Perlindungan SENTINEL Diaktifkan.**\nSistem kini memantau grup dan obrolan Anda secara siluman. Peringatan akan dikirim ke chat ini.\nKetik */stopSentinel* ke Bot Gateway kapan saja untuk mematikan layanan." });
                    } catch (err) {
                        console.error(`[${phoneNumber}] Gagal kirim welcome:`, err.message);
                    }
                }, 2000);
            }
        }
    });

    sock.ev.on('creds.update', saveCreds);

    // Monitor status pengiriman pesan (delivered/read/error)
    sock.ev.on('messages.update', (updates) => {
        for (const update of updates) {
            const statusMap = { 1: 'PENDING', 2: 'SERVER_ACK', 3: 'DELIVERED', 4: 'READ', 5: 'PLAYED' };
            const statusName = statusMap[update.update?.status] || update.update?.status || 'UNKNOWN';
            
            if (update.update?.status) {
                console.log(`[${phoneNumber}] 📨 Message ${update.key.id?.substring(0, 8)}... status: ${statusName} → ${update.key.remoteJid}`);
            }
            
            // Log error jika ada
            if (update.update?.status === 0 || update.update?.messageStubType) {
                console.warn(`[${phoneNumber}] ⚠️ Possible message error for ${update.key.id}:`, JSON.stringify(update.update));
            }
        }
    });

    // Sinkronisasi Kontak Client
    sock.ev.on('contacts.upsert', (contacts) => {
        for (const contact of contacts) {
            if (contact.id) contactsMap[contact.id] = contact.name || contact.notify || contact.verifiedName;
        }
    });
    sock.ev.on('contacts.update', (contacts) => {
        for (const contact of contacts) {
            if (contact.id && (contact.name || contact.notify)) {
                contactsMap[contact.id] = contact.name || contact.notify || contactsMap[contact.id];
            }
        }
    });

    sock.ev.on('messages.upsert', async m => {
        const msg = m.messages[0];
        if (!msg.message) return;

        // Cache untuk fix encryption retry bug
        if (msg.key?.id && msg.message) {
            messageRetryCache.set(msg.key.id, msg.message);
        }

        const sender_id = msg.key.remoteJid;
        const isFromMe = msg.key.fromMe;
        let text = msg.message.conversation || msg.message.extendedTextMessage?.text || "";

        // Log incoming messages di Gateway untuk debugging
        if (isGateway && text.trim()) {
            const jidType = sender_id?.includes('@lid') ? 'LID' : 
                           sender_id?.includes('@s.whatsapp.net') ? 'PN' : 
                           sender_id?.includes('@g.us') ? 'GROUP' : 'OTHER';
            console.log(`[Gateway] 📩 Pesan masuk dari ${jidType}: ${sender_id} | fromMe: ${isFromMe} | text: "${text.substring(0, 50)}"`);
        }

        // COMMAND HANDLING (HANYA GATEWAY)
        if (isGateway && text.trim().startsWith("/startSentinel")) {
            const args = text.trim().split(/\s+/);
            const explicitNumber = args[1];
            
            // Resolve reply JID — langsung gunakan sender JID asli (termasuk LID)
            const replyJid = getReplyJid(sock, msg);
            console.log(`[Gateway] /startSentinel — sender_id: ${sender_id} | replyJid: ${replyJid} | explicitNumber: ${explicitNumber || 'none'}`);

            // Untuk pairing code, nomor telepon HARUS diberikan secara eksplisit
            // karena requestPairingCode() memerlukan nomor telepon asli, bukan LID
            let clientNumber = explicitNumber;

            // Jika sender bukan LID, coba ekstrak nomor dari JID sebagai fallback
            if (!clientNumber && !sender_id.includes('@lid')) {
                clientNumber = extractPhoneFromJid(sender_id);
            }

            // Jika masih tidak ada nomor (karena LID), minta user ketik manual
            if (!clientNumber) {
                console.log(`[Gateway] Sender menggunakan LID, memerlukan nomor eksplisit`);
                try {
                    await sock.sendMessage(replyJid, { 
                        text: "⚠️ Akun Anda terdeteksi menggunakan fitur Privasi WhatsApp (LID).\nHarap ulangi dengan mengetik nomor Anda secara eksplisit.\n\nContoh: */startSentinel 628123456789*" 
                    }, { quoted: msg });
                } catch (sendErr) {
                    console.error(`[Gateway] ❌ Gagal kirim LID notice:`, sendErr.message);
                }
                return;
            }

            clientNumber = clientNumber.replace(/\D/g, '');

            // Validasi & auto-koreksi format nomor telepon
            // requestPairingCode() memerlukan format E.164 tanpa + (contoh: 6281234567890)
            if (clientNumber.startsWith('0')) {
                // 08xxx → 628xxx (asumsi Indonesia)
                clientNumber = '62' + clientNumber.substring(1);
                console.log(`[Gateway] Auto-koreksi nomor: 0${clientNumber.substring(2)} → ${clientNumber}`);
            }
            if (clientNumber.length < 10 || clientNumber.length > 15) {
                try {
                    await sock.sendMessage(replyJid, { 
                        text: `❌ Format nomor tidak valid: *${clientNumber}*\n\nNomor harus berformat internasional (10-15 digit).\nContoh: */startSentinel 6281234567890*` 
                    }, { quoted: msg });
                } catch (e) { console.error('[Gateway] Send error:', e.message); }
                return;
            }
            console.log(`[Gateway] Nomor tervalidasi: ${clientNumber}`);

            if (sessions[clientNumber]) {
                if (activeUsers.includes(clientNumber)) {
                    try {
                        await sock.sendMessage(replyJid, { text: "⚠️ Nomor Anda sudah terdaftar dan layanan sedang aktif." }, { quoted: msg });
                    } catch (e) { console.error('[Gateway] Send error:', e.message); }
                } else {
                    try {
                        await sock.sendMessage(replyJid, { text: "⚠️ Nomor Anda sedang dalam proses pairing. Silakan masukkan kode yang diberikan sebelumnya, atau tunggu 3 menit hingga sesi kadaluarsa sebelum mencoba lagi." }, { quoted: msg });
                    } catch (e) { console.error('[Gateway] Send error:', e.message); }
                }
                return;
            }

            try {
                await sock.sendMessage(replyJid, { text: `⏳ *Membuat Sesi Sentinel...*\n\nMohon tunggu beberapa detik, kami sedang membuat kode tautan (Pairing Code) 8-digit untuk nomor ${clientNumber}.` }, { quoted: msg });
                console.log(`[Gateway] ✅ "Membuat sesi" message sent to ${replyJid}`);
            } catch (sendErr) {
                console.error(`[Gateway] ❌ Gagal kirim "Membuat sesi":`, sendErr.message);
            }
            
            // Spawn new session using replyJid (bisa LID atau PN) untuk komunikasi balik
            createSession(clientNumber, false, replyJid, sock, msg);
            return;
        }

        if (isGateway && text.trim().startsWith("/stopSentinel")) {
            const args = text.trim().split(/\s+/);
            const explicitNumber = args[1];
            
            const replyJid = getReplyJid(sock, msg);

            let clientNumber = explicitNumber;
            if (!clientNumber && !sender_id.includes('@lid')) {
                clientNumber = extractPhoneFromJid(sender_id);
            }

            if (!clientNumber) {
                try {
                    await sock.sendMessage(replyJid, { 
                        text: "⚠️ Akun Anda terdeteksi menggunakan fitur Privasi WhatsApp (LID).\nHarap ulangi dengan mengetik nomor Anda secara eksplisit.\n\nContoh: */stopSentinel 628123456789*" 
                    }, { quoted: msg });
                } catch (e) { console.error('[Gateway] Send error:', e.message); }
                return;
            }

            clientNumber = clientNumber.replace(/\D/g, '');
            
            if (sessions[clientNumber]) {
                sessions[clientNumber].sock.ev.removeAllListeners('creds.update');
                sessions[clientNumber].sock.logout();
                delete sessions[clientNumber];
                setTimeout(() => {
                    const cleanupPath = path.join(__dirname, `auth_info_baileys_${clientNumber}`);
                    if (fs.existsSync(cleanupPath)) {
                        fs.rmSync(cleanupPath, { recursive: true, force: true });
                    }
                }, 2000);
            }
            
            activeUsers = activeUsers.filter(id => id !== clientNumber);
            saveActiveUsers(activeUsers);
            
            try {
                await sock.sendMessage(replyJid, { text: "❌ **Perlindungan SENTINEL Dinonaktifkan.**\nSesi tertaut Anda telah dihapus dari server." }, { quoted: msg });
            } catch (e) { console.error('[Gateway] Send error:', e.message); }
            return;
        }

        // THREAT DETECTION (HANYA CLIENT, GATEWAY TIDAK MEMANTAU CHAT)
        if (!isGateway) {
            let urls = extractUrls(text);
            let file_path = null;

            if (msg.message.documentMessage || msg.message.documentWithCaptionMessage) {
                let docMsg = msg.message.documentMessage || msg.message.documentWithCaptionMessage.message.documentMessage;
                try {
                    const stream = await downloadContentFromMessage(docMsg, 'document');
                    let buffer = Buffer.from([]);
                    for await (const chunk of stream) { buffer = Buffer.concat([buffer, chunk]); }
                    const fileName = docMsg.fileName || `temp_${Date.now()}.bin`;
                    file_path = path.join(__dirname, '..', fileName);
                    fs.writeFileSync(file_path, buffer);
                } catch (err) {
                    console.error(`[${phoneNumber}] Gagal mendownload file:`, err.message);
                }
            }

            if (urls.length > 0 || file_path) {
                try {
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

                    console.log(`[${phoneNumber}] Terdeteksi link/file dari: ${senderName}`);

                    await axios.post(SENTINEL_API_URL, {
                        sender_id: phoneNumber, // Laporan ditujukan ke client ini
                        platform: "whatsapp",
                        urls: urls,
                        file_path: file_path,
                        original_sender: senderName,
                        original_message: text
                    }, { headers: { 'X-API-Key': CORE_API_KEY } });

                } catch (err) {
                    console.error(`[${phoneNumber}] Error post ke Sentinel Core:`, err.message);
                }
            } else if (text.trim()) {
                // [P3] Obrolan Interaktif Khusus WhatsApp
                const selfJid = jidNormalizedUser(sock.user.id);
                // Hanya kirim ke AI jika pesan diketik oleh user (fromMe) di "Self-Chat" (pesan ke diri sendiri)
                if (isFromMe && sender_id === selfJid) {
                    try {
                        console.log(`[${phoneNumber}] Teks biasa terdeteksi di Self-Chat, mengirim ke AI Interaktif...`);
                        await axios.post("http://127.0.0.1:8000/webhook/chat", {
                            sender_id: phoneNumber,
                            platform: "whatsapp",
                            message: text,
                            msg_id: msg.key.id
                        }, { headers: { 'X-API-Key': CORE_API_KEY } });
                    } catch (err) {
                        console.error(`[${phoneNumber}] Error post chat interaktif:`, err.message);
                    }
                }
            }
        }
    });
}

// 3. API Webhook dari Sentinel Core
app.post('/api/send-message', authenticateApiKey, async (req, res) => {
    const { number, message } = req.body;
    
    if (!message || !number) {
        return res.status(400).send({ error: "Parameter 'number' dan 'message' wajib diisi" });
    }

    try {
        const session = sessions[number];
        if (!session) {
            console.log(`[Gateway] Sesi untuk ${number} tidak ditemukan.`);
            return res.status(404).send({ error: "Session not found" });
        }

        // Kirim ke self-chat milik client tersebut
        const selfJid = jidNormalizedUser(session.sock.user.id);
        console.log(`[API] Mengirim pesan ke self-chat: ${selfJid} untuk user ${number}`);
        const sentMsg = await session.sock.sendMessage(selfJid, { text: message });
        
        // Cache untuk fix encryption retry bug
        if (sentMsg?.key?.id && sentMsg.message) {
            session.messageRetryCache.set(sentMsg.key.id, sentMsg.message);
        }
        
        console.log(`[API] ✅ Pesan terkirim ke ${selfJid}, msgId: ${sentMsg?.key?.id}`);
        res.send({ status: "success" });
    } catch (err) {
        console.error("Gagal mengirim pesan via API:", err);
        res.status(500).send({ error: err.message });
    }
});

async function startServer() {
    console.log('================================================');
    console.log('  SENTINEL THREAT GATEWAY - WhatsApp Module');
    console.log('================================================');
    
    const baileys = await import('@whiskeysockets/baileys');
    makeWASocket = baileys.default;
    useMultiFileAuthState = baileys.useMultiFileAuthState;
    downloadContentFromMessage = baileys.downloadContentFromMessage;
    jidNormalizedUser = baileys.jidNormalizedUser;
    
    // isLidUser mungkin tersedia di v7, fallback jika tidak
    isLidUser = baileys.isLidUser || ((jid) => jid?.includes('@lid'));
    Browsers = baileys.Browsers;
    
    console.log(`[Init] Baileys loaded successfully`);
    console.log(`[Init] Available exports: ${Object.keys(baileys).filter(k => typeof baileys[k] === 'function').slice(0, 15).join(', ')}...`);

    // 1. Jalankan Gateway Utama
    createSession('gateway', true);

    // 2. Jalankan Sesi Client yang Sudah Ada
    loadActiveUsers();
    for (const clientNumber of activeUsers) {
        if (fs.existsSync(path.join(__dirname, `auth_info_baileys_${clientNumber}`))) {
            createSession(clientNumber, false);
        }
    }

    const PORT = 3000;
    app.listen(PORT, () => {
        console.log(`Multi-Session WA Gateway berjalan di port ${PORT}`);
    });
}

startServer();
