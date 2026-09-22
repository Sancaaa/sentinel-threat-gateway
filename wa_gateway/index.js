const express = require("express");
// Baileys loaded dynamically (ESM)
const pino = require("pino");
const axios = require("axios");
const fs = require("fs");
const path = require("path");
const qrcode = require("qrcode");
const qrcodeTerminal = require("qrcode-terminal");
const NodeCache = require("node-cache");

let makeWASocket,
  useMultiFileAuthState,
  downloadContentFromMessage,
  jidNormalizedUser,
  Browsers,
  fetchLatestWaWebVersion;

const app = express();
app.use(express.json());

require("dotenv").config({ path: path.join(__dirname, "..", ".env") });
const SENTINEL_API_URL = "http://127.0.0.1:8000/webhook/ingest";
const CORE_API_KEY =
  process.env.SENTINEL_WEBHOOK_API_KEY || "SuperSecretKey123";
const ACTIVE_USERS_FILE = path.join(__dirname, "wa_active_users.json");

let activeUsers = [];
function loadActiveUsers() {
  if (fs.existsSync(ACTIVE_USERS_FILE)) {
    try {
      activeUsers = JSON.parse(fs.readFileSync(ACTIVE_USERS_FILE, "utf8"));
    } catch (e) {}
  }
}
function saveActiveUsers(users) {
  fs.writeFileSync(ACTIVE_USERS_FILE, JSON.stringify(users), "utf8");
}
loadActiveUsers();

const sessions = {}; // Map sessionKey -> { sock, contactsMap, messageRetryCache }

// Identitas browser/device yang dilaporkan ke WhatsApp. Diisi di startServer()
// setelah modul Baileys (ESM) selesai dimuat — 'Windows'/'Desktop' membuat
// WhatsApp mengenali ini sebagai WhatsApp Desktop, bukan browser web biasa.
// Identitas browser/device yang dilaporkan ke WhatsApp. Nilai akhir diisi di
// startServer() setelah modul Baileys (ESM) dimuat — 'Windows'/'Desktop' membuat
// WhatsApp mengenali ini sebagai WhatsApp Desktop, bukan browser web biasa.
let BROWSER_IDENTITY = ["Windows", "Desktop", "10.0.22631"];
const GATEWAY_KEY = "gateway";
const LINK_REQUEST_TTL_MS = 3 * 60 * 1000; // QR dianggap kadaluarsa setelah 3 menit

// Permintaan linking yang sedang menunggu scan QR: replyJid -> { at, quoted }
const pendingLinks = new Map();

/** Ekstrak status code disconnect dari Boom/Error Baileys dalam berbagai bentuk. */
function getStatusCode(err) {
  return err?.output?.statusCode ?? err?.statusCode ?? err?.data?.code ?? null;
}

/**
 * Versi protokol WhatsApp Web yang dilaporkan saat handshake.
 *
 * Baileys membawa versi statis yang tertanam di library dan cepat kedaluwarsa.
 * Begitu versi kita di bawah minimum yang diterima server, WhatsApp menutup
 * koneksi SEBELUM mengirim <pair-device> — gejalanya 428 berulang dan QR tidak
 * pernah terbit. Karena itu versi live diambil saat runtime, dengan batas waktu
 * supaya kegagalan jaringan tidak menggantung proses.
 */
let WA_VERSION = null;

async function resolveWaVersion() {
  if (WA_VERSION) return WA_VERSION;

  try {
    const res = await Promise.race([
      fetchLatestWaWebVersion(),
      new Promise((_, reject) =>
        setTimeout(() => reject(new Error("timeout")), 15000),
      ),
    ]);
    if (res?.version?.length) {
      WA_VERSION = res.version;
      console.log(
        `[Init] Versi WhatsApp Web (live): ${WA_VERSION.join(".")}`,
      );
      return WA_VERSION;
    }
  } catch (e) {
    console.warn(
      `[Init] ⚠️ Gagal ambil versi WA live (${e.message}). Memakai versi bawaan Baileys.`,
    );
  }

  return undefined; // biarkan Baileys memakai versi defaultnya
}

/**
 * QR terakhir dari handshake gateway. QR dari handshake sebelumnya masih bisa
 * dipakai selama belum hangus, jadi /startSentinel saat socket sudah terhubung
 * tidak perlu memutus koneksi bot dan membuat semua client lain reconnect.
 */
let lastGatewayQr = null;

const QR_CAPTION =
  "🔗 *TAUTKAN SENTINEL KE WHATSAPP ANDA*\n\n" +
  "Buka aplikasi WhatsApp di HP nomor yang ingin dilindungi:\n" +
  "1️⃣ Ketuk *Setelan* → *Perangkat Tertaut*\n" +
  "2️⃣ Ketuk *Tautkan Perangkat*\n" +
  "3️⃣ Arahkan kamera ke QR di atas\n\n" +
  "⚠️ QR ini hangus dalam 3 menit.\n" +
  "_(Kalau sudah hangus, ketik /startSentinel lagi untuk minta QR baru)_";

/** Kirim string QR sebagai gambar ke satu JID. */
async function sendLinkQrTo(sock, replyJid, qrString, quoted) {
  console.log(`[Gateway] Mengirim QR tautan ke JID: ${replyJid}`);
  const imageBuffer = await qrcode.toBuffer(qrString, {
    width: 512,
    margin: 2,
  });
  const sentMsg = await sock.sendMessage(
    replyJid,
    {
      image: imageBuffer,
      mimetype: "image/png",
      caption: QR_CAPTION,
    },
    quoted ? { quoted } : {},
  );

  if (sentMsg?.key?.id && sentMsg.message && sessions[GATEWAY_KEY]) {
    sessions[GATEWAY_KEY].messageRetryCache.set(
      sentMsg.key.id,
      sentMsg.message,
    );
  }
  return sentMsg;
}

/**
 * Distribusikan QR baru ke semua pengirim yang menunggu di pendingLinks.
 * Dipanggil dari connection.update saat QR baru terbit.
 */
async function flushPendingLinks(qr) {
  const gatewaySock = sessions[GATEWAY_KEY]?.sock;
  if (!gatewaySock || !qr) return;

  const now = Date.now();
  for (const [replyJid, req] of pendingLinks.entries()) {
    pendingLinks.delete(replyJid);
    if (now - req.at > LINK_REQUEST_TTL_MS) {
      try {
        await gatewaySock.sendMessage(
          replyJid,
          {
            text: "⏳ *Waktu Habis*\n\nPermintaan QR tautan sudah kadaluarsa. Ketik */startSentinel* untuk mencoba lagi.",
          },
          req.quoted ? { quoted: req.quoted } : {},
        );
      } catch (e) {
        console.error("[Gateway] Gagal kirim timeout notice:", e.message);
      }
      continue;
    }
    try {
      await sendLinkQrTo(gatewaySock, replyJid, qr, req.quoted);
    } catch (err) {
      console.error(`[Gateway] ❌ Gagal kirim QR ke ${replyJid}:`, err.message);
    }
  }
}

const authenticateApiKey = (req, res, next) => {
  const apiKey = req.headers["x-api-key"];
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
 * Buat socket Baileys. Sekarang hanya satu sesi yang berjalan: bot utama
 * (gateway). Sesi client per-nomor sudah tidak dipakai karena penautan
 * dilakukan lewat QR, bukan kode 8 karakter.
 */
async function createSession(sessionKey, isGateway = false) {
  const folderName = isGateway
    ? "auth_info_baileys"
    : `auth_info_baileys_${sessionKey}`;
  const folderPath = path.join(__dirname, folderName);

  if (!fs.existsSync(folderPath)) {
    fs.mkdirSync(folderPath, { recursive: true });
  }

  const { state, saveCreds } = await useMultiFileAuthState(folderPath);

  const messageRetryCache = new NodeCache({ stdTTL: 600 });
  let contactsMap = {};

  // Tutup socket lama untuk nomor ini kalau ada. Tanpa ini, socket lama tetap
  // terdaftar di 'connection.update' dan ikut memicu reconnect -> dua socket
  // balapan menulis creds.json yang sama.
  const previous = sessions[sessionKey]?.sock;
  if (previous) {
    try {
      previous.ev.removeAllListeners("connection.update");
    } catch (e) {}
    try {
      previous.ev.removeAllListeners("creds.update");
    } catch (e) {}
    try {
      previous.ev.removeAllListeners("messages.upsert");
    } catch (e) {}
    try {
      previous.end(new Error("Superseded by new session"));
    } catch (e) {}
  }

  const waVersion = await resolveWaVersion();

  const sock = makeWASocket({
    auth: state,
    logger: pino({ level: isGateway ? "debug" : "silent" }),
    browser: BROWSER_IDENTITY,
    ...(waVersion ? { version: waVersion } : {}),
    markOnlineOnConnect: false,
    getMessage: async (key) => {
      if (key.id) {
        const cachedMessage = messageRetryCache.get(key.id);
        if (cachedMessage) {
          console.log(`[getMessage] Cache HIT untuk key: ${key.id}`);
          return cachedMessage;
        }
      }
      console.log(`[getMessage] Cache MISS untuk key: ${key.id || "unknown"}`);
      return undefined;
    },
  });

  sessions[sessionKey] = { sock, contactsMap, messageRetryCache };

  sock.ev.on("connection.update", async (update) => {
    const { connection, qr, lastDisconnect } = update;
    const statusCode = getStatusCode(lastDisconnect?.error);

    // GATEWAY: QR pairing. Bot utama sendiri TIDAK bisa menautkan device lain
    // lewat kode 8 karakter — hanya HP primary yang berhak. Karena itu QR yang
    // diterbitkan di sini adalah QR untuk bot utama; HP client yang memindainya.
    if (qr && isGateway) {
      lastGatewayQr = qr;

      // Bot utama belum punya creds.me = belum pernah login. Dalam keadaan ini
      // ia belum bisa mengirim pesan apa pun, jadi QR TIDAK mungkin dikirim
      // lewat chat. Cetak ke terminal supaya bisa dipindai langsung dari
      // `pm2 logs` — inilah jalur login pertama bot utama.
      const notLoggedIn = !sock.authState?.creds?.me?.id;
      if (notLoggedIn) {
        console.log(
          "\n[GATEWAY] 🔑 BOT UTAMA BELUM TERTAUT — pindai QR di bawah ini.",
        );
        console.log(
          "[GATEWAY] WhatsApp di HP nomor bot utama → Setelan → Perangkat Tertaut → Tautkan Perangkat\n",
        );
        qrcodeTerminal.generate(qr, { small: true });
        console.log(
          "\n[GATEWAY] ⏳ QR ini berganti otomatis. Biarkan terminal tetap terbuka.\n",
        );
        return;
      }

      // Bot utama sudah login: QR ini untuk client yang menunggu /startSentinel.
      console.log(
        "[GATEWAY] 🔑 QR tautan diterbitkan untuk permintaan client.",
      );
      flushPendingLinks(qr);
    }

    if (connection === "close") {
      console.log(
        `[${sessionKey}] Koneksi terputus. Status Code: ${statusCode || "unknown"}`,
      );

      // 1. Logged Out (401): JANGAN reconnect, hapus kredensial.
      if (statusCode === 401) {
        console.log(
          `[${sessionKey}] Sesi LoggedOut (401). Menghapus kredensial.`,
        );
        sock.ev.removeAllListeners("creds.update");
        delete sessions[sessionKey];
        setTimeout(() => {
          const cleanupPath = path.join(__dirname, folderName);
          if (fs.existsSync(cleanupPath))
            fs.rmSync(cleanupPath, { recursive: true, force: true });
        }, 2000);
        return;
      }

      // 2. Akses Ditolak/Banned (403): JANGAN reconnect.
      if (statusCode === 403) {
        console.log(
          `[${sessionKey}] 🚨 AKSES DITOLAK (403). Nomor mungkin dibatasi. Menghentikan auto-reconnect untuk mencegah BANNED permanen.`,
        );
        return;
      }

      // 3. Smart Backoff
      let delay = 5000;
      if (statusCode === 515) {
        delay = 2000; // Restart Required — server minta reconnect
      } else if (statusCode === 428) {
        // 428: Precondition Required — WhatsApp menahan koneksi (anti-spam).
        // Reconnect cepat justru memperpanjang penalti, jadi tunggu lama.
        console.log(
          `[${sessionKey}] ⚠️ Ditahan WhatsApp (428). Menunda reconnect 2 menit...`,
        );
        delay = 120000;
      } else if (statusCode === 429) {
        console.log(
          `[${sessionKey}] ⚠️ Rate Limited (429). Menunda reconnect 1 menit...`,
        );
        delay = 60000;
      } else if (statusCode === 440) {
        console.log(
          `[${sessionKey}] ⚠️ Connection Replaced (440). Menunda reconnect 30 detik...`,
        );
        delay = 30000;
      }

      // Sesi client per-nomor sudah tidak dipakai lagi (lihat catatan di
      // messages.upsert): hanya bot utama yang hidup.
      if (!isGateway) {
        console.log(
          `[${sessionKey}] Sesi client tidak lagi digunakan. Tidak reconnect.`,
        );
        return;
      }

      console.log(
        `[${sessionKey}] Menyambung ulang dalam ${delay / 1000} detik...`,
      );
      setTimeout(() => createSession(sessionKey, isGateway), delay);
    } else if (connection === "open") {
      console.log(`[${sessionKey}] 🚀 Terhubung ke WhatsApp!`);
      if (isGateway) {
        console.log(`[Gateway] Bot JID: ${sock.user.id}`);
        console.log(
          `[Gateway] Bot JID (normalized): ${jidNormalizedUser(sock.user.id)}`,
        );
      }
    }
  });

  sock.ev.on("creds.update", saveCreds);

  // Monitor status pengiriman pesan (delivered/read/error)
  sock.ev.on("messages.update", (updates) => {
    for (const update of updates) {
      const statusMap = {
        1: "PENDING",
        2: "SERVER_ACK",
        3: "DELIVERED",
        4: "READ",
        5: "PLAYED",
      };
      const statusName =
        statusMap[update.update?.status] || update.update?.status || "UNKNOWN";

      if (update.update?.status) {
        console.log(
          `[${sessionKey}] 📨 Message ${update.key.id?.substring(0, 8)}... status: ${statusName} → ${update.key.remoteJid}`,
        );
      }

      // Log error jika ada
      if (update.update?.status === 0 || update.update?.messageStubType) {
        console.warn(
          `[${sessionKey}] ⚠️ Possible message error for ${update.key.id}:`,
          JSON.stringify(update.update),
        );
      }
    }
  });

  // Sinkronisasi Kontak Client
  sock.ev.on("contacts.upsert", (contacts) => {
    for (const contact of contacts) {
      if (contact.id)
        contactsMap[contact.id] =
          contact.name || contact.notify || contact.verifiedName;
    }
  });
  sock.ev.on("contacts.update", (contacts) => {
    for (const contact of contacts) {
      if (contact.id && (contact.name || contact.notify)) {
        contactsMap[contact.id] =
          contact.name || contact.notify || contactsMap[contact.id];
      }
    }
  });

  sock.ev.on("messages.upsert", async (m) => {
    const msg = m.messages[0];
    if (!msg.message) return;

    // Cache untuk fix encryption retry bug
    if (msg.key?.id && msg.message) {
      messageRetryCache.set(msg.key.id, msg.message);
    }

    const sender_id = msg.key.remoteJid;
    const isFromMe = msg.key.fromMe;
    let text =
      msg.message.conversation || msg.message.extendedTextMessage?.text || "";

    // Log incoming messages di Gateway untuk debugging
    if (isGateway && text.trim()) {
      const jidType = sender_id?.includes("@lid")
        ? "LID"
        : sender_id?.includes("@s.whatsapp.net")
          ? "PN"
          : sender_id?.includes("@g.us")
            ? "GROUP"
            : "OTHER";
      console.log(
        `[Gateway] 📩 Pesan masuk dari ${jidType}: ${sender_id} | fromMe: ${isFromMe} | text: "${text.substring(0, 50)}"`,
      );
    }

    // COMMAND HANDLING (HANYA GATEWAY)
    if (isGateway && text.trim().startsWith("/startSentinel")) {
      const replyJid = getReplyJid(sock, msg);
      console.log(
        `[Gateway] /startSentinel dari ${sender_id} | replyJid: ${replyJid}`,
      );

      try {
        // QR dari handshake terakhir masih valid selama belum hangus.
        let qr = lastGatewayQr;
        if (!qr) {
          // Socket sudah terhubung lama & QR lama sudah hilang: minta QR baru.
          // Hanya aman dilakukan saat tidak ada sesi client yang bergantung.
          console.log(
            `[Gateway] QR lama tidak tersedia, menunggu QR baru dari server...`,
          );
          pendingLinks.set(replyJid, { at: Date.now(), quoted: msg });
          sock.ws.close(); // memicu reconnect 515 → handshake baru → QR baru
          return;
        }

        await sendLinkQrTo(sock, replyJid, qr, msg);
      } catch (err) {
        console.error(`[Gateway] ❌ Gagal kirim QR tautan:`, err.message);
        try {
          await sock.sendMessage(
            replyJid,
            {
              text: "❌ Gagal membuat QR tautan. Coba lagi sebentar lagi atau hubungi admin.",
            },
            { quoted: msg },
          );
        } catch (sendErr) {
          console.error(`[Gateway] Gagal kirim error notice:`, sendErr.message);
        }
      }
      return;
    }

    if (isGateway && text.trim().startsWith("/stopSentinel")) {
      const replyJid = getReplyJid(sock, msg);

      // Bot utama menautkan SEMUA nomor client, jadi /stopSentinel bernomor
      // menghapus nomor itu; tanpa nomor berarti hentikan seluruh layanan.
      const args = text.trim().split(/\s+/);
      const explicitNumber = args[1] ? args[1].replace(/\D/g, "") : null;

      if (explicitNumber) {
        activeUsers = activeUsers.filter((id) => id !== explicitNumber);
        saveActiveUsers(activeUsers);
        sessions[explicitNumber]?.sock?.ev?.removeAllListeners("creds.update");
        delete sessions[explicitNumber];

        try {
          await sock.sendMessage(
            replyJid,
            {
              text: `❌ *Perlindungan SENTINEL Dinonaktifkan untuk ${explicitNumber}.*`,
            },
            { quoted: msg },
          );
        } catch (e) {
          console.error("[Gateway] Send error:", e.message);
        }
        return;
      }

      // Tanpa nomor: cabut SEMUA device tertaut dengan logout().
      console.log(
        `[Gateway] /stopSentinel tanpa nomor — mencabut semua device tertaut.`,
      );
      activeUsers = [];
      saveActiveUsers(activeUsers);
      pendingLinks.clear();

      try {
        await sock.sendMessage(
          replyJid,
          {
            text: "❌ *Perlindungan SENTINEL Dinonaktifkan.*\nSesi bot utama dicabut. Ketik /startSentinel untuk menautkan ulang.",
          },
          { quoted: msg },
        );
      } catch (e) {
        console.error("[Gateway] Send error:", e.message);
      }

      setTimeout(() => {
        try {
          sock.logout();
        } catch (e) {
          console.error("[Gateway] logout error:", e.message);
        }
      }, 1500);
      return;
    }

    // THREAT DETECTION. Client tidak lagi punya socket sendiri, jadi bot utama
    // yang memantau SEMUA chat yang masuk ke nomornya, bukan cuma self-chat.
    // Nomor yang dilaporkan adalah nomor client tertaut (dari activeUsers),
    // supaya Sentinel Core bisa merutekan alert ke pemilik yang benar.
    {
      let urls = extractUrls(text);
      let file_path = null;

      if (
        msg.message.documentMessage ||
        msg.message.documentWithCaptionMessage
      ) {
        let docMsg =
          msg.message.documentMessage ||
          msg.message.documentWithCaptionMessage.message.documentMessage;
        try {
          const stream = await downloadContentFromMessage(docMsg, "document");
          let buffer = Buffer.from([]);
          for await (const chunk of stream) {
            buffer = Buffer.concat([buffer, chunk]);
          }
          const fileName = docMsg.fileName || `temp_${Date.now()}.bin`;
          file_path = path.join(__dirname, "..", fileName);
          fs.writeFileSync(file_path, buffer);
        } catch (err) {
          console.error(`[${sessionKey}] Gagal mendownload file:`, err.message);
        }
      }

      if (urls.length > 0 || file_path) {
        try {
          const actualSenderJid = msg.key.participant || sender_id;
          const contactName = contactsMap[actualSenderJid];
          let senderName =
            contactName || msg.pushName || "User Tidak Diketahui";

          let groupName = "Private Chat";
          if (sender_id.endsWith("@g.us")) {
            try {
              const groupMeta = await sock.groupMetadata(sender_id);
              groupName = groupMeta.subject;
              senderName = `${senderName} di Grup '${groupName}'`;
            } catch (e) {
              senderName = `${senderName} di Grup Tidak Diketahui`;
            }
          }

          // Laporan ditandai ke tiap client tertaut agar alert sampai ke mereka.
          const reportTargets = activeUsers.length > 0 ? activeUsers : [null];

          console.log(
            `[${sessionKey}] Terdeteksi link/file dari: ${senderName}`,
          );

          for (const target of reportTargets) {
            await axios.post(
              SENTINEL_API_URL,
              {
                sender_id: target, // null = pengirim tidak dikenal, biar Core yang putuskan
                platform: "whatsapp",
                urls: urls,
                file_path: file_path,
                original_sender: senderName,
                original_message: text,
              },
              { headers: { "X-API-Key": CORE_API_KEY } },
            );
          }
        } catch (err) {
          console.error(
            `[${sessionKey}] Error post ke Sentinel Core:`,
            err.message,
          );
        }
      } else if (text.trim()) {
        // [P3] Obrolan Interaktif — HANYA untuk pesan yang bot kirim sendiri
        // (Self-Chat), supaya percakapan pribadi client tidak ikut dikirim ke AI.
        const selfJid = jidNormalizedUser(sock.user.id);
        if (isFromMe && sender_id === selfJid) {
          try {
            console.log(
              `[${sessionKey}] Teks biasa terdeteksi di Self-Chat, mengirim ke AI Interaktif...`,
            );
            await axios.post(
              "http://127.0.0.1:8000/webhook/chat",
              {
                sender_id: activeUsers[0] || selfJid,
                platform: "whatsapp",
                message: text,
                msg_id: msg.key.id,
              },
              { headers: { "X-API-Key": CORE_API_KEY } },
            );
          } catch (err) {
            console.error(
              `[${sessionKey}] Error post chat interaktif:`,
              err.message,
            );
          }
        }
      }
    }
  });
}

// 3. API Webhook dari Sentinel Core
// Hanya satu socket (bot utama), jadi `number` di sini adalah nomor client
// yang jadi tujuan alert — bot mengirimnya dari nomornya sendiri.
app.post("/api/send-message", authenticateApiKey, async (req, res) => {
  const { number, message } = req.body;

  if (!message || !number) {
    return res
      .status(400)
      .send({ error: "Parameter 'number' dan 'message' wajib diisi" });
  }

  try {
    const session = sessions[GATEWAY_KEY];
    if (!session?.sock?.user?.id) {
      console.log(
        `[Gateway] Bot utama belum terhubung, pesan untuk ${number} dibatalkan.`,
      );
      return res
        .status(503)
        .send({ error: "Gateway belum terhubung ke WhatsApp" });
    }

    // Kirim ke self-chat nomor client. Kalau `number` bukan JID, bentuk JID-nya.
    const targetJid = number.includes("@")
      ? number
      : `${number.replace(/\D/g, "")}@s.whatsapp.net`;
    console.log(`[API] Mengirim pesan ke ${targetJid}`);
    const sentMsg = await session.sock.sendMessage(targetJid, {
      text: message,
    });

    // Cache untuk fix encryption retry bug
    if (sentMsg?.key?.id && sentMsg.message) {
      session.messageRetryCache.set(sentMsg.key.id, sentMsg.message);
    }

    console.log(
      `[API] ✅ Pesan terkirim ke ${targetJid}, msgId: ${sentMsg?.key?.id}`,
    );
    res.send({ status: "success" });
  } catch (err) {
    console.error("Gagal mengirim pesan via API:", err);
    res.status(500).send({ error: err.message });
  }
});

async function startServer() {
  console.log("================================================");
  console.log("  SENTINEL THREAT GATEWAY - WhatsApp Module");
  console.log("================================================");

  const baileys = await import("@whiskeysockets/baileys");
  makeWASocket = baileys.default;
  useMultiFileAuthState = baileys.useMultiFileAuthState;
  downloadContentFromMessage = baileys.downloadContentFromMessage;
  jidNormalizedUser = baileys.jidNormalizedUser;
  Browsers = baileys.Browsers;
  fetchLatestWaWebVersion = baileys.fetchLatestWaWebVersion;
  BROWSER_IDENTITY = Browsers.windows("Desktop");

  if (!fetchLatestWaWebVersion) {
    console.warn(
      "[Init] ⚠️ fetchLatestWaWebVersion tidak tersedia — memakai versi statis Baileys.",
    );
  }

  console.log(`[Init] Baileys loaded successfully`);
  console.log(
    `[Init] Available exports: ${Object.keys(baileys)
      .filter((k) => typeof baileys[k] === "function")
      .slice(0, 15)
      .join(", ")}...`,
  );

  // Hanya bot utama yang berjalan. Client tidak lagi dijalankan sebagai sesi
  // Baileys terpisah — mereka menautkan nomornya ke bot utama.
  const gatewayFolder = path.join(__dirname, "auth_info_baileys");
  if (!fs.existsSync(path.join(gatewayFolder, "creds.json"))) {
    console.log("[Init] ⚠️  Bot utama belum tertaut.");
    console.log(
      "[Init] QR login akan dicetak di terminal ini saat koneksi WhatsApp berhasil.",
    );
    console.log(
      "[Init] Pindai dengan HP nomor bot utama → Perangkat Tertaut → Tautkan Perangkat.",
    );
  }
  createSession(GATEWAY_KEY, true);

  const PORT = 3000;
  app.listen(PORT, () => {
    console.log(`WA Gateway (bot utama) berjalan di port ${PORT}`);
  });
}

startServer();
