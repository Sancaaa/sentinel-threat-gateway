const express = require("express");
// Baileys loaded dynamically (ESM)
const pino = require("pino");
const axios = require("axios");
const fs = require("fs");
const path = require("path");
const qrcodeTerminal = require("qrcode-terminal");
const NodeCache = require("node-cache");

// libsignal (dipakai Baileys) memanggil `console.info("Closing session:", session)`
// dan `console.warn("Session already closed", session)`, mencetak SELURUH objek
// sesi Signal — remoteIdentityKey, baseKey, rantai ratchet — ke log pm2. Kunci
// enkripsi tidak boleh pernah ada di log. Kalau pesan pertama menyebut
// "session", hanya argumen string yang diteruskan: judulnya tetap terlihat,
// objek kuncinya dibuang. Log kita sendiri (console.warn dipakai di banyak
// tempat) tidak tersentuh.
for (const level of ["info", "warn"]) {
  const asli = console[level].bind(console);
  console[level] = (...args) =>
    typeof args[0] === "string" && /session/i.test(args[0])
      ? asli(...args.filter((a) => typeof a === "string"))
      : asli(...args);
}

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

const ts = () => new Date().toISOString().slice(11, 23); // HH:MM:SS.mmm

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
  muatPetaLid(); // daftar client berubah -> pemetaan LID ikut berubah
}
loadActiveUsers();

/**
 * Peta LID -> nomor telepon, untuk SEMUA client tertaut yang punya sesi.
 *
 * ==================== KENAPA INI HARUS ADA ====================
 *
 * Bug nyata, dan akibatnya langsung dirasakan korban:
 *
 * WhatsApp memigrasi sebagian akun ke LID — pengenal yang **tidak memuat
 * nomor telepon sama sekali**. Nomor client `6281236405859` bisa muncul di
 * protokol sebagai `136747530891451@lid`, dan tidak ada satu pun digit nomor
 * telepon di dalam angka itu.
 *
 * `cocokNomorClient` mencocokkan NOMOR TELEPON terhadap `activeUsers`:
 *
 *     const angkaU = String(u).replace(/\D/g, "");   // "6281236405859"
 *     angkaLawan === angkaU || jidLawan.includes(angkaU)
 *
 * Untuk lawan berbentuk LID, keduanya gagal. Tidak ada `6281236405859` di
 * dalam `136747530891451`. Akibatnya **client tertaut ditolak sebagai orang
 * asing**, dan chatnya tidak pernah dibalas — persis yang terlihat di log:
 *
 *     ⏭️ Dilewati — lawan bicara bukan nomor client tertaut (lawan: 136747530891451)
 *
 * Angka itu adalah CLIENT SENDIRI, tapi sistem membacanya sebagai penyusup.
 *
 * Pemetaannya sudah tersedia sejak awal dan tidak pernah dipakai:
 * `creds.json` tiap sesi menyimpan `me.id` (nomor telepon) DAN `me.lid`:
 *
 *     me.id  = 6281236405859:45@s.whatsapp.net
 *     me.lid = 136747530891451:45@lid          <- pemetaan ini
 *
 * Jadi LID-nya dibaca dari sesi yang sudah ada, tanpa perlu API tambahan dan
 * tanpa perlu bertanya ke WhatsApp.
 *
 * ⚠️  YANG TIDAK DILAKUKAN DI SINI: peta ini HANYA berisi client yang nomornya
 * sudah ada di `activeUsers`. Sesi yang tertinggal dari nomor yang sudah
 * dihentikan TIDAK ikut dimasukkan — kalau ikut, `/stopSentinel` bisa dibatalkan
 * diam-diam oleh sesi lama yang masih ada di disk.
 */
let petaLid = new Map(); // lid -> nomor telepon

/**
 * Terjemahkan NOMOR TELEPON apa pun ke LID-nya, memakai pemetaan yang sudah
 * ditulis Baileys sendiri ke disk.
 *
 * ==================== KENAPA INI HARUS ADA ====================
 *
 * Ini bug yang memakan waktu paling lama untuk ditemukan di seluruh berkas ini,
 * dan bentuknya paling menipu: **penerjemahan LID berjalan satu arah**.
 *
 * Peta di atas dibangun dari `creds.json`, jadi ia hanya bisa menjawab
 * "LID X ini nomor siapa?" untuk client yang PUNYA FOLDER SESI — dalam praktik
 * hanya client yang tertaut dari mesin ini. Untuk arah sebaliknya pertanyaannya
 * berbeda dan tidak terjawab: "nomor `6285253628320` ini LID-nya berapa?"
 *
 * Bedanya menentukan, dan inilah kejadian nyatanya. Saat chatDenganBot
 * diperiksa, `sender_id` datang sebagai `137932975431824@lid` — LID milik
 * client 8320 — sementara yang dibandingkan adalah `me.id` bot yang berbentuk
 * NOMOR, `6287764286090`. Keduanya tidak akan pernah sama:
 *
 *   angkaBot  = 6287764286090            (dari creds.me.id)
 *   sender_id = 137932975431824          (LID, tidak memuat nomor apa pun)
 *
 * Akibatnya self-chat client 8320 dibaca sebagai "pesan keluar ke nomor lain"
 * dan ditolak. Bagi pemakainya ini terlihat persis seperti "chatbot tidak
 * menjawab" — dan memang tidak, selamanya.
 *
 * Pemetaannya SUDAH ADA dan ditulis Baileys sendiri, satu berkas per nomor:
 *
 *   lid-mapping-6285253628320.json            -> "137932975431824"
 *   lid-mapping-137932975431824_reverse.json  -> "6285253628320"
 *
 * Berkas-berkas itu tidak pernah dibaca kode mana pun sebelum ini. Tidak perlu
 * API tambahan, tidak perlu bertanya ke WhatsApp — cukup dibaca.
 *
 * ⚠️  PEMBATASAN YANG PERLU DIKETAHUI: berkas ini hanya ada untuk kontak yang
 * sudah pernah dilihat sesi ini. Kalau `lid-mapping-<nomor>.json` tidak ada,
 * fungsinya mengembalikan null dan pemanggil harus memutuskan sendiri — JANGAN
 * diam-diam menganggapnya cocok.
 */
function lidDariNomor(nomor) {
  const angka = String(nomor || "").replace(/\D/g, "");
  if (!angka) return null;

  // ⚠️  FOLDER SESI MANA YANG DIPAKAI — dan kenapa tidak boleh hanya satu.
  //
  // Versi pertama fungsi ini hanya membaca `auth_info_baileys/`, folder bot
  // utama. Itu SALAH, dan kegagalannya senyap.
  //
  // Buktinya dari folder sesi yang sungguhan:
  //
  //   auth_info_baileys/lid-mapping-*.json           -> 0 berkas
  //   auth_info_baileys_6281339619293/
  //       lid-mapping-6281236405859.json             -> ada di sini
  //       lid-mapping-6285253628320.json             -> ada di sini
  //
  // Baileys menyimpan pemetaan arah nomor -> LID di folder SESI YANG SEDANG
  // MEMPROSES percakapan itu, bukan di satu tempat terpusat. Bot utama punya
  // `*_reverse.json` (LID -> nomor), tapi bukan arah sebaliknya.
  //
  // Akibat kalau hanya satu folder dibaca: fungsinya selalu mengembalikan null,
  // dan SELURUH perbaikan LID yang bergantung padanya tidak berbuat apa-apa —
  // sementara kode tampak benar dan tidak ada error di mana pun.
  //
  // Jadi semua folder sesi diperiksa. Urutannya tidak masalah: pasangan
  // (nomor, LID) bersifat global, jadi hasilnya sama dari folder mana pun ia
  // dibaca.
  let isi;
  try {
    isi = fs.readdirSync(__dirname);
  } catch {
    return null;
  }

  for (const nama of isi) {
    if (nama !== "auth_info_baileys" && !nama.startsWith("auth_info_baileys_")) continue;
    try {
      const isiBerkas = JSON.parse(
        fs.readFileSync(path.join(__dirname, nama, `lid-mapping-${angka}.json`), "utf8"),
      );
      if (isiBerkas) return String(isiBerkas);
    } catch {
      // Folder ini belum punya pemetaannya — lanjut ke folder berikutnya.
      // "Tidak ada di sini" BUKAN "tidak ada sama sekali".
    }
  }
  return null; // belum pernah terlihat sesi mana pun — bukan kesalahan
}

/**
 * Benarkah pesan ini ditujukan ke NOMOR BOT SENDIRI (chat "Message yourself")?
 *
 * Dinamai sebagai fungsi, bukan diserak ke dalam satu ekspresi di Gerbang 0,
 * karena di sinilah bug LID satu arah itu terjadi — dan supaya jalur ini bisa
 * diuji langsung tanpa harus menyalin potongan kode.
 *
 * ⚠️  KENAPA `sessionKey` TIDAK DIPAKAI DI SINI, walau kelihatannya masuk akal.
 *
 * Pada sesi client, `sessionKey` memang bernilai nomor client itu sendiri —
 * jadi "sender_id == sessionKey" tampak seperti tes yang benar. Ia SALAH, dan
 * pernah terbukti salah:
 *
 *   1. Pada bot utama `sessionKey` berisi literal "gateway", bukan nomor.
 *   2. `sender_id` adalah JID GRUP (`...@g.us`) untuk pesan grup, sehingga
 *      pemeriksaan pertama di bawah selalu gagal untuk grup.
 *   3. Yang paling berbahaya: `sender_id` adalah **remoteJid** — identitas
 *      LAWAN BICARA, bukan pengirim. Untuk pesan masuk dari orang lain, tes itu
 *      membandingkan nomor ORANG LAIN dengan `sessionKey`, jadi apa pun yang
 *      kebetulan cocok akan lolos sebagai self-chat.
 *
 * Kenapa bahayanya bukan sekadar salah klasifikasi: cabang konsultasi memakai
 * `!isFromMe` sebagai pemutus loop. Apa pun yang lolos ke sana sebagai
 * self-chat akan ikut diproses, dan balasan bot SELALU berstatus `isFromMe` —
 * jadi setiap balasan melahirkan balasan berikutnya tanpa henti (lihat
 * penjelasan panjang di Gerbang 1).
 *
 * Yang dipakai di sini hanya identitas yang benar-benar milik sesi ini:
 * nomornya sendiri (`me.id`), dan LID-nya sendiri (`me.lid`, ditambah terjemahan
 * dari `me.id`). Nomor LAIN tidak pernah ikut lolos.
 */
function pesanKeBotSendiri(sock, sender_id) {
  const angkaPengirim = String(sender_id || "").split(":")[0].split("@")[0];
  if (!angkaPengirim) return false;

  const kred = sock?.authState?.creds;
  const nomorSesi = (sock?.user?.id || "").split(":")[0].split("@")[0];
  const lidDariCreds = (kred?.me?.lid || "").split(":")[0].split("@")[0];

  // ⚠️  NAMANYA SENGAJA BERBEDA DARI FUNGSINYA.
  //
  // Versi sebelumnya menulis `const lidDariNomor = ... lidDariNomor(nomorSesi)`.
  // Di JavaScript, `const lidDariNomor` menaungi (shadow) fungsi luar bernama
  // sama di SELURUH blok tempat ia dideklarasikan — bukan sejak baris itu saja.
  // Jadi pemanggilan di sisi kanan tanda `=` mengenai dirinya sendiri, yang saat
  // itu masih berada di Temporal Dead Zone, dan melempar ReferenceError dengan
  // pesan yang persis sama seperti deklarasi yang salah urutan:
  //
  //     ReferenceError: Cannot access 'lidDariNomor' before initialization
  //
  // Fungsinya sendiri sudah benar dan sudah dideklarasikan jauh di atas. Tidak
  // ada yang perlu dipindah — yang salah hanya nama variabel lokalnya.
  //
  // Dan yang membuat ini berbahaya: pemanggilnya ada di dalam handler
  // `messages.upsert`, jadi setiap pesan masuk sesudah penautan QR mematikan
  // handler sesi itu. Yang terlihat di chat bukan crash, melainkan bot yang
  // diam — bug yang persis sama bentuknya dengan yang sedang kita perbaiki.
  const lidSesi = nomorSesi ? lidDariNomor(nomorSesi) : null;

  return [nomorSesi, lidDariCreds, lidSesi]
    .filter(Boolean)
    .some((idSesi) => idSesi === angkaPengirim);
}

function muatPetaLid() {
  const baru = new Map();
  // `activeUsers` TIDAK dipakai di sini dengan sengaja — lihat penjelasan
  // panjang di dalam loop di bawah soal kenapa pembatasan itu justru merusak
  // client yang masih aktif.

  let isi;
  try {
    isi = fs.readdirSync(__dirname);
  } catch {
    return; // direktori tidak terbaca — peta kosong, perilaku lama dipertahankan
  }

  for (const nama of isi) {
    if (nama !== "auth_info_baileys" && !nama.startsWith("auth_info_baileys_")) continue;
    // ⚠️  `creds.json` DIBACA DI try/catch-NYA SENDIRI — dan itu bukan kerapian.
    //
    // Sebelumnya seluruh isi loop ada di dalam satu `try`, jadi `creds.json`
    // yang hilang melempar, `catch` menelannya, dan perulangan `lid-mapping` di
    // bawahnya IKUT TERLEWATI. Yang terlihat: folder bot utama tanpa creds
    // menghasilkan nol pemetaan, padahal 125 berkasnya ada di sana.
    //
    // Jadi `creds` boleh gagal; pembacaan `lid-mapping` tidak boleh ikut gagal.
    // Itu dua urusan berbeda yang kebetulan berada di folder yang sama.
    let creds = null;
    try {
      creds = JSON.parse(
        fs.readFileSync(path.join(__dirname, nama, "creds.json"), "utf8"),
      );
    } catch {
      // Belum pernah ditulis, sedang ditulis, atau rusak — ketiganya bukan
      // alasan melewati sisa folder ini.
      creds = null;
    }

    try {

      // 🔴 NOMOR SESI TIDAK SELALU ADA DI `me.id` — dan kalau kosong, `continue`
      // di sini membuang SELURUH folder bersama semua `lid-mapping` di dalamnya.
      //
      // Kenapa `creds.json` tidak boleh jadi SYARAT, hanya salah satu SUMBER:
      //
      //   - Folder sesi Baileys bersifat global. Pemetaan milik client 5859
      //     tersimpan di folder 9393, bukan di foldernya sendiri — jadi folder
      //     mana pun bisa menjadi satu-satunya pemilik pemetaan seorang client.
      //   - Nama folder sudah membawa nomornya (`auth_info_baileys_62812...`),
      //     sehingga nomor itu tetap terbaca walau `creds.json` hilang, kosong,
      //     belum selesai ditulis, atau baru saja dipindahkan.
      //   - Kalau `creds.json` hilang, `continue` membuat pemetaan di bawahnya
      //     tidak pernah dibaca — dan kegagalannya SUNYI: tidak ada error, tidak
      //     ada log, hanya client yang LID-nya tidak dikenali lalu chatbot diam.
      //
      // Jadi urutannya: coba `creds.json` dulu, dan kalau tidak menghasilkan
      // nomor, jatuhkan ke nama folder. Hanya berhenti kalau KEDUANYA gagal —
      // karena tanpa nomor, pasangan (LID, nomor) memang tidak bisa dibentuk.
      const nomor =
        (creds?.me?.id || "").split(":")[0].split("@")[0] ||
        (nama === "auth_info_baileys"
          ? ""
          : nama.slice("auth_info_baileys_".length).replace(/\D/g, ""));

      // ⚠️  `continue` DI SINI TIDAK BOLEH MENELAN FOLDER BOT UTAMA.
      //
      // Folder bot utama bernama persis `auth_info_baileys` — tanpa nomor.
      // `creds.me.id` juga tidak selalu terbaca. Jadi tanpa penjagaan ini,
      // folder itu di-`continue` dan SELURUH isinya dibuang:
      //
      //   auth_info_baileys/  -> 125 berkas `lid-mapping-628*.json` di server
      //
      // Angka 125 itu bukan hiasan: Baileys menulis pemetaan ke folder SESI
      // YANG SEDANG MEMPROSES percakapan, jadi folder bot utama adalah tempat
      // paling mungkin pemetaan client berada — justru karena bot utamalah
      // yang menerima pesan mereka.
      //
      // Akibat `continue` ini, chat client dibaca sebagai orang asing:
      // `petaLid` kosong untuk LID client -> `chatTarget` null -> chatbot diam,
      // tanpa satu pun error di log. Persis gejala "no resp".
      //
      // Jadi kalau nomor sesi tidak bisa ditentukan, JANGAN lewati folder ini.
      // Masih ada sumber kedua di bawah: nama berkas `lid-mapping-<nomor>.json`
      // dan pasangan `_reverse` — keduanya membawa nomor tanpa perlu creds.
      if (nomor) {

      // 🔴 BATAS `activeUsers` DI SINI ADALAH BUG — dan ini bug yang paling
      // sulit terlihat dari ketiganya.
      //
      // Maksud aslinya benar: jangan sampai sesi lama yang nomornya sudah
      // dihentikan ikut dipetakan, karena `/stopSentinel` bisa dibatalkan
      // diam-diam olehnya. TAPI caranya salah.
      //
      // Folder sesi Baileys bersifat GLOBAL, bukan milik satu nomor:
      //
      //   auth_info_baileys_6281339619293/lid-mapping-6285253628320.json
      //
      // Perhatikan — pemetaan untuk nomor 8320 disimpan di folder milik 9393.
      // Jadi begitu 9393 dihentikan (`/stopSentinel 6281339619293`), peta ini
      // berhenti dibaca, dan **8320 kehilangan pemetaannya** padahal 8320 masih
      // tertaut dan tidak diapa-apakan.
      //
      // Gejalanya: 8320 mengirim pesan, LID-nya tidak dikenali, chatTarget
      // menjadi null, dan chatbot diam untuknya — tanpa error apa pun, tanpa
      // hubungan yang jelas dengan 9393 yang dihentikan berhari-hari lalu.
      //
      // Karena itu pembatasannya TIDAK dipasang di sini. Penjaga `/stopSentinel`
      // tetap utuh karena `activeUsers` dibaca ulang saat itu juga, dan
      // `chatTarget` tetap menolak menebak (lihat gerbangnya di bawah). Yang
      // dikorbankan kalau peta ini sedikit lebih luas hanyalah pengenalan LID
      // milik sesi lama — jauh lebih ringan daripada client aktif yang buta.
      //
      //   1. `creds.me.lid` — LID sesi ini sendiri.
      //   2. `lid-mapping-<nomor>.json` — tulisan Baileys sendiri, dan ADA
      //      walaupun sesi client belum pernah didaftarkan ulang.
      //
      // Sumber pertama saja tidak cukup: client yang `creds.me.lid`-nya kosong
      // akan tetap ditolak sebagai orang asing, padahal pemetaannya sudah
      // tersedia di disk. Dua-duanya diisi, tidak ada yang menimpa yang lain.
        const lidCreds = (creds?.me?.lid || "").split(":")[0].split("@")[0];
        if (lidCreds) baru.set(lidCreds, nomor);

        const lidBerkas = lidDariNomor(nomor);
        if (lidBerkas) baru.set(String(lidBerkas), nomor);
      }

      // ─── Sumber kedua: berkas `lid-mapping-*.json` milik folder ini ───
      //
      // Dibaca TERLEPAS dari ada-tidaknya nomor sesi di atas, karena berkasnya
      // sendiri sudah membawa nomor — dan justru inilah satu-satunya isi folder
      // bot utama.
      //
      //   lid-mapping-6281236405859.json          -> "136747530891451"
      //   lid-mapping-136747530891451_reverse.json -> "6281236405859"
      //
      // Dua arah dibaca supaya salah satu bentuk saja yang tersedia tetap cukup:
      // folder bot utama di server punya 125 berkas `lid-mapping-628*`, sementara
      // folder lain bisa hanya punya bentuk `_reverse`-nya. Nomor diambil dari
      // NAMA BERKAS, jadi tidak perlu creds sama sekali.
      for (const berkas of fs.readdirSync(path.join(__dirname, nama))) {
        const cocok = /^lid-mapping-(.+)\.json$/.exec(berkas);
        if (!cocok) continue;

        let lid, nomorPasangan;
        try {
          lid = JSON.parse(
            fs.readFileSync(path.join(__dirname, nama, berkas), "utf8"),
          );
        } catch {
          continue; // berkas setengah tertulis — lewati, bukan alasan berhenti
        }
        if (!lid) continue;

        // Ambil polosnya SEKALI di sini — dipakai untuk menentukan arah, dan
        // untuk kedua sisi pasangan. Jangan pakai beberapa regex berbeda untuk
        // hal yang sama; di sinilah arah `_reverse` sempat tertukar.
        const polos = String(lid).replace(/\D/g, "");
        if (!polos) continue;

        const kunci = cocok[1];
        if (kunci.endsWith("_reverse")) {
          // nama = LID, isi = nomor
          lid = kunci.slice(0, -"_reverse".length).replace(/\D/g, "");
          nomorPasangan = polos;
        } else {
          // nama = nomor, isi = LID
          nomorPasangan = kunci;
          lid = String(lid).replace(/\D/g, "");
        }

        if (!lid || !nomorPasangan) continue;
        // ⚠️  JANGAN menebak arah dari pola digit.
        //
        // Percobaan pertama di sini memakai `/^\d{9,15}$/` untuk menebak mana
        // yang LID — dan itu SALAH: LID memang deretan angka (`136747530891451`),
        // jadi polanya membuang LID yang asli dan justru meloloskan nomor
        // telepon. Hasilnya dua client yang tadinya sudah terpetakan hilang lagi.
        //
        // Arah ditentukan oleh KUNCI yang dipakai di atas, bukan ditebak dari
        // isinya — dan kunci itu berasal dari nama berkas, satu-satunya sumber
        // yang memang tahu arah tanpa menebak. Jadi di sini tidak ada lagi
        // pemeriksaan bentuk; kalau `kunci` tidak diakhiri `_reverse`, berkasnya
        // memang `lid-mapping-<nomor>.json` dan isinya LID.
        //
        // Jangan menimpa entri yang sudah benar dari sumber pertama.
        if (!baru.has(lid)) baru.set(lid, nomorPasangan);
      }
    } catch {
      // Sesi tanpa creds.json yang bisa dibaca bukan alasan untuk berhenti;
      // sesi lain tetap dipetakan.
    }
  }

  petaLid = baru;
  if (baru.size) {
    logMsg("PETA-LID", {
      jumlah: baru.size,
      isi: [...baru.entries()].map(([l, n]) => `${l}->${n}`).join(","),
    });
  }
}

muatPetaLid();

const sessions = {}; // Map sessionKey -> { sock, contactsMap, messageRetryCache }

// Status koneksi terakhir per sesi: sessionKey -> { koneksi, kodeTerakhir, sejak }.
// Proses yang hidup belum membuktikan akun client sedang dipantau — ini yang
// menjawab pertanyaan itu (lihat GET /api/sessions).
const statusSesi = {};

// Anti-loop: id pesan yang SUDAH dianalisis, dan batas ukurannya.
//
// Bot utama memantau semua chat yang masuk, dan teks alert-nya selalu memuat
// URL yang dianalisis. Tanpa ingatan ini, alert yang bot kirim akan terbaca
// sebagai pesan masuk dan memicu analisis baru tanpa henti.
//
// ⚠️  KUNCINYA `${sessionKey}:${msg_id}`, BUKAN `msg_id` saja.
//
// Satu pesan grup diterima oleh SETIAP sesi client yang ada di grup itu, dengan
// id yang sama. Dengan kunci global, hanya sesi pertama yang memproses — client
// kedua di grup yang sama tidak pernah dilindungi. Tiap client adalah pemilik
// perlindungannya sendiri, jadi tiap sesi berhak atas analisisnya sendiri.
//
// Dulu di sini juga ada `ingatanGrup`: jeda 30 detik per grup. Itu DIHAPUS.
// Jeda itu diisi oleh obrolan teks biasa, jadi grup yang ramai bisa menahan
// pemindaian link berbahaya tanpa batas — persis kebalikan dari tujuannya.
// Pengulangan event saat reconnect sudah ditangani dedup per sesi di bawah.
const pesanTeranalisis = new Set();
const BATAS_INGATAN_PESAN = 5000;

function kunciDedup(sessionKey, idPesan) {
  return idPesan ? `${sessionKey}:${idPesan}` : null;
}

function tandaiTeranalisis(kunci) {
  if (!kunci) return;
  pesanTeranalisis.add(kunci);
  // Batasi ukuran supaya tidak tumbuh tanpa batas selama bot hidup.
  if (pesanTeranalisis.size > BATAS_INGATAN_PESAN) {
    pesanTeranalisis.delete(pesanTeranalisis.values().next().value);
  }
}

// Identitas browser/device yang dilaporkan ke WhatsApp.
//
// Dua konsumen memakai array ini dengan cara BERBEDA, dan itu sebabnya nilainya
// harus "Chrome":
//
// 1. QR / registrasi — `getPlatformType(browser)` (Utils/validate-connection.js)
//    meng-uppercase elemen kedua lalu mencarinya di enum DeviceProps.PlatformType.
//    "Chrome" -> 1 (CHROME), "Desktop" -> 7 (DESKTOP). Identitas CHROME inilah
//    yang terbukti bisa connect; `Browsers.windows('Desktop')` (commit 0d0cc23)
//    menghasilkan platformType 7 dan koneksi ditutup ~320ms setelah registrasi.
//
// 2. Pairing code — `requestPairingCode` mengirim `companion_platform_display`
//    = `${browser[1]} (${browser[0]})` (socket.js:642) dan
//    `getCompanionPlatformId(browser)` dari BROWSER_TO_COMPANION_WEB_CLIENT,
//    yang HANYA mengenali Chrome/Edge/Firefox/IE/Opera/Safari.
//
// "UWP" BUKAN jalur yang valid untuk keduanya: ia bukan kunci di map companion
// (jatuh ke OTHER_WEB_CLIENT = 9) dan bukan nama di enum PlatformType. Jangan
// dikembalikan. Nilai "Chrome"/"Windows" menghasilkan "Chrome (Windows)" dengan
// platform id 1 — nilai yang terukur diterima server pada jalur kode.
let BROWSER_IDENTITY = ["Windows", "Chrome", "10.0.22631"];
let getCompanionWebClientType = null; // diisi dari modul Baileys (ESM) di startServer()
const GATEWAY_KEY = "gateway";

/** Ekstrak status code disconnect dari Boom/Error Baileys dalam berbagai bentuk. */
function getStatusCode(err) {
  return err?.output?.statusCode ?? err?.statusCode ?? err?.data?.code ?? null;
}

// ---------------------------------------------------------------------------
// Logging
// ---------------------------------------------------------------------------

// Level log Baileys: 'debug' | 'info' | 'warn' | 'error'. Naikkan lewat
// WA_LOG_LEVEL=debug saat menelusuri masalah pairing — tanpa ini seluruh
// diagnostik handshake dari Baileys dibuang oleh pino dan log jadi buta.
const WA_LOG_LEVEL = process.env.WA_LOG_LEVEL || "info";


/** Log terstruktur untuk alur pairing/QR — satu baris, mudah di-grep. */
function logPair(event, fields = {}) {
  const parts = Object.entries(fields)
    .filter(([, v]) => v !== undefined && v !== null && v !== "")
    .map(([k, v]) => `${k}=${typeof v === "object" ? JSON.stringify(v) : v}`);
  console.log(`[PAIR ${ts()}] ${event}${parts.length ? " | " + parts.join(" | ") : ""}`);
}

/**
 * Ringkas JID menjadi bentuk yang bisa dibaca manusia dalam satu baris.
 *
 * Kenapa perlu: log lama menampilkan `lawan: 170184371384339` — angka yang
 * tidak memberi tahu apa pun. Pembaca tidak bisa membedakan apakah itu
 * nomor bot, nomor client, atau orang asing; dan tanpa tahu itu, pertanyaan
 * "kenapa pesan saya ditolak?" tidak bisa dijawab dari log.
 *
 * Yang dikembalikan menyebut JENISNYA sekaligus angkanya:
 *   `bot(gateway)`        → nomor bot utama sendiri
 *   `client(6285253628320)` → nomor client yang tertaut
 *   `grup(231391430234306)` → grup
 *   `asing(170184371384339)` → bukan keduanya
 *
 * Bentuk `@lid` dan `@s.whatsapp.net` sengaja DISAMAKAN: WhatsApp memigrasi
 * sebagian akun ke LID, jadi orang yang sama bisa muncul dalam dua bentuk.
 * Membiarkan keduanya tampil berbeda justru mengembalikan kebingungan yang
 * sedang kita hapus.
 */
function ringkasJid(jid, { nomorBot = null, lidBot = null, activeUsers = [] } = {}) {
  if (!jid) return "(tidak ada)";

  const angka = String(jid).split("@")[0].split(":")[0];
  const jenis = jid.endsWith("@g.us")
    ? "grup"
    : jid.endsWith("@broadcast") || jid.startsWith("status@")
      ? "status"
      : null;
  if (jenis) return `${jenis}(${angka})`;

  // ⚠️  URUTANNYA PENTING: cek LID dulu, baru nomor telepon.
  //
  // WhatsApp memigrasi sebagian akun ke LID — pengenal yang TIDAK memuat
  // nomor telepon sama sekali. Client 5859 punya DUA identitas sekaligus:
  //
  //     me.id  = 6281236405859@s.whatsapp.net     (nomor telepon)
  //     me.lid = 136747530891451@lid              (LID)
  //
  // Keduanya orang yang SAMA. Kalau `me.lid` tidak ikut dikenali, pesan dari
  // client sendiri akan terbaca sebagai orang asing — dan itulah yang
  // membuat log lama menyesatkan: `lawan: 136747530891451` tampak seperti
  // penyusup, padahal itu client tertaut.
  // ⚠️  Labelnya "nomor sesi ini", BUKAN "bot".
  //
  // Di sesi gateway, angka ini memang nomor bot. Tapi di sesi client, angka
  // ini adalah nomor CLIENT itu sendiri — dan menyebutnya "bot" di log akan
  // menyesatkan persis seperti `lawan: <angka>` yang sedang kita perbaiki.
  // Yang penting bagi pembaca: "ini nomor sesi yang menangani pesan", apa pun
  // perannya.
  if (lidBot && angka === lidBot) return "sesi-ini";
  if (nomorBot && angka === nomorBot) return "sesi-ini";

  const client = activeUsers.find((u) => String(u).replace(/\D/g, "") === angka);
  if (client) return `client(${angka})`;

  return `asing(${angka})`;
}

/**
 * Kumpulkan semua bentuk pengenal milik sesi yang sedang berjalan.
 *
 * Dipakai supaya setiap baris log bisa menjawab "ini bot atau bukan" tanpa
 * memanggil ulang `sock.user` di puluhan tempat. `lid` diambil dari creds
 * karena `sock.user.id` hanya memuat bentuk nomor telepon.
 */
function identitasSesi(sock) {
  return {
    nomorBot: (sock?.user?.id || "").split(":")[0].split("@")[0] || null,
    lidBot: (sock?.authState?.creds?.me?.lid || "").split(":")[0].split("@")[0] || null,
  };
}

/**
 * Log terstruktur untuk ROUTING PESAN — satu baris, menjawab
 * "pesan ini dari siapa ke siapa, dan kenapa diproses/ditolak".
 *
 * Kenapa helper ini ada: menelusuri kenapa chat tidak dibalas sebelumnya
 * menghabiskan berjam-jam karena log hanya menyebut `lawan: <angka>` tanpa
 * konteks. Kita sempat salah menyimpulkan bahwa masalahnya pairing dan
 * kredensial, padahal yang terjadi adalah Gerbang 0 menolak pesan itu di
 * sesi yang salah. Semua itu terlihat dalam satu detik kalau lognya
 * menyebut dari= / ke= / sesi=.
 *
 * Format `[MSG]` sengaja dipisah dari `[PAIR]` supaya `grep '\[MSG'` dan
 * `grep '\[PAIR'` bisa dipakai terpisah.
 */
function logMsg(event, fields = {}) {
  const parts = Object.entries(fields)
    .filter(([, v]) => v !== undefined && v !== null && v !== "")
    .map(([k, v]) => `${k}=${typeof v === "object" ? JSON.stringify(v) : v}`);
  console.log(`[MSG  ${ts()}] ${event}${parts.length ? " | " + parts.join(" | ") : ""}`);
}

/**
 * Logger untuk Baileys. Pino tidak boleh di-spread (metode internalnya hilang),
 * jadi kita pakai pino langsung dan menambahkan tag sesi lewat opsi `base`.
 *
 * Catatan: level 'silent' pada sesi client membuat SELURUH diagnostik handshake
 * hilang — itulah sebabnya kegagalan pairing sebelumnya tidak meninggalkan jejak
 * apa pun di log.
 */
function makeBaileysLogger(sessionKey, level) {
  return pino({ level, base: { mod: "baileys", sess: sessionKey } });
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
 * QR terakhir dari handshake gateway. Dipakai HANYA untuk login pertama bot
 * utama (dicetak ke terminal). QR ini tidak pernah dikirim ke client: satu QR
 * hanya berlaku untuk satu slot device, dan slot itu sudah dipakai bot utama
 * saat login.
 */
let lastGatewayQr = null;

const authenticateApiKey = (req, res, next) => {
  const apiKey = req.headers["x-api-key"];
  if (!apiKey || apiKey !== CORE_API_KEY) {
    return res.status(401).send({ error: "Unauthorized: Invalid API Key" });
  }
  next();
};

// ─── Deteksi link ─────────────────────────────────────────────────────────
//
// ==================== KENAPA TIDAK CUKUP `http://` DAN `www.` ====================
//
// Versi lama hanya mengenali link yang diawali `http(s)://` atau `www.`.
// Padahal bentuk yang PALING sering dipakai penipu di WhatsApp justru tanpa
// keduanya — dan WhatsApp tetap menampilkannya sebagai link yang bisa diklik:
//
//     "bit.ly/hadiah123"                -> dulu: tidak terdeteksi
//     "klik bca-verifikasi.xyz/login"   -> dulu: tidak terdeteksi
//     "s.id/promo"                      -> dulu: tidak terdeteksi
//
// Dan link tanpa skema yang SUDAH terdeteksi (`www.x.com`) pun dikirim ke Core
// apa adanya: `urlparse("www.x.com/a").netloc == ""` dan `requests` menolaknya
// (MissingSchema). Pemeriksaan TLD, pembacaan halaman, dan rantai redirect
// gagal diam-diam. Karena itu semua link tanpa skema dinormalisasi ke
// `http://...` sebelum dikirim — `http` supaya rantai redirect ke `https`
// tetap bisa diikuti.

// Domain polos TANPA path hanya diterima kalau TLD-nya nyata. Tanpa daftar ini
// "laporan.pdf", "Pak.Budi", atau "node.js" ikut dipindai. Dengan path/port
// (`xxx.yyy/...`) TLD apa pun diterima: itu sinyal link yang kuat.
const TLD_NEGARA = new Set(
  ("ac ad ae af ag ai al am ao aq ar as at au aw ax az ba bb bd be bf bg bh bi bj bm bn bo br bs " +
    "bt bw by bz ca cc cd cf cg ch ci ck cl cm cn co cr cu cv cw cx cy cz de dj dk dm do dz ec ee " +
    "eg er es et eu fi fj fk fm fo fr ga gd ge gf gg gh gi gl gm gn gp gq gr gs gt gu gw gy hk hm " +
    "hn hr ht hu id ie il im in io iq ir is it je jm jo jp ke kg kh ki km kn kp kr kw ky kz la lb " +
    "lc li lk lr ls lt lu lv ly ma mc md me mg mh mk ml mm mn mo mp mq mr ms mt mu mv mw mx my mz " +
    "na nc ne nf ng ni nl no np nr nu nz om pa pe pf pg ph pk pl pm pn pr ps pt pw py qa re ro rs " +
    "ru rw sa sb sc sd se sg sh si sk sl sm sn so sr ss st su sv sx sy sz tc td tf tg th tj tk tl " +
    "tm tn to tr tt tv tw tz ua ug uk us uy uz va vc ve vg vi vn vu wf ws ye yt za zm zw").split(" "),
);
// gTLD umum, ditambah yang sering disalahgunakan untuk phishing. `zip` dan
// `mov` sengaja ADA walau bentrok dengan nama berkas: domain seperti
// "microsoft-update.zip" adalah teknik phishing nyata, dan salah tangkap hanya
// berarti satu pemindaian yang berakhir SAFE (senyap), bukan alert palsu.
const TLD_GENERIK = new Set(
  ("com net org info biz gov edu int mil app dev xyz top site online shop store click link live " +
    "club icu buzz vip fun space website tech cloud work life today world win bid loan zip mov lol " +
    "cam rest bar monster cyou sbs cfd quest beauty hair skin mobi pro asia bio blog news email " +
    "support services digital network center company solutions agency media group web page one " +
    "best help host press tel name").split(" "),
);

// Karakter tak terlihat yang bisa disisipkan ke dalam link supaya lolos
// deteksi (mis. "bit​.ly/x") sementara tetap terbaca oleh korban.
const KARAKTER_TAK_TERLIHAT = /[­​-‍⁠﻿]/g;

const POLA_URL_BERSKEMA = /https?:\/\/[^\s<>"]+/giu;

// Label domain: huruf/angka Unicode (menangkap homograf seperti "bса.com" yang
// memakai huruf Kirilik) dan tanda hubung di tengah. `(?<!...)` mencegah
// potongan email ("budi@gmail.com") dan potongan token lain ikut tertangkap.
// Tidak ada kuantifier bertumpuk yang bisa saling berebut karakter, jadi
// tidak rentan ReDoS (diuji dengan input jahat).
const POLA_DOMAIN_POLOS =
  /(?<![\p{L}\p{N}@._\-\/:])((?:[\p{L}\p{N}](?:[\p{L}\p{N}-]{0,61}[\p{L}\p{N}])?\.)+(?:(\p{L}{2,24})|(xn--[a-z0-9-]{1,59}))|(?:\d{1,3}\.){3}\d{1,3})(:\d{2,5})?([\/?#][^\s<>"]*)?/giu;

// Satu pesan berisi ratusan link bukan percakapan wajar — itu cara membanjiri
// scanner dan kuota VirusTotal/LLM. Sepuluh pertama sudah cukup untuk alert.
const BATAS_URL_PER_PESAN = 10;

/** Buang tanda baca penutup kalimat yang ikut menempel di akhir link. */
function rapikanAkhirUrl(url) {
  let hasil = url.replace(/[.,;:!?'"»”’…]+$/u, "");
  const pasangan = { ")": "(", "]": "[", "}": "{" };
  for (;;) {
    const akhir = hasil.slice(-1);
    const buka = pasangan[akhir];
    if (!buka) break;
    // Kurung penutup hanya dibuang kalau tidak punya pasangan di dalam link
    // itu sendiri — "wiki/Foo_(bar)" harus tetap utuh.
    if (hasil.split(buka).length >= hasil.split(akhir).length) break;
    hasil = hasil.slice(0, -1).replace(/[.,;:!?'"»”’…]+$/u, "");
  }
  return hasil;
}

function ipv4Sah(ip) {
  return ip.split(".").every((b) => Number(b) <= 255);
}

function extractUrls(text) {
  const bersih = String(text || "").replace(KARAKTER_TAK_TERLIHAT, "");
  const hasil = [];

  // 1. Link berskema: diambil apa adanya (termasuk host yang tidak lazim,
  //    mis. `http://localhost:8080`), lalu DIHAPUS dari teks supaya domainnya
  //    tidak terhitung dua kali di langkah 2.
  const sisa = bersih.replace(POLA_URL_BERSKEMA, (cocok) => {
    const url = rapikanAkhirUrl(cocok);
    if (/^https?:\/\/[^\/?#\s]/i.test(url)) hasil.push(url);
    return " ";
  });

  // 2. Domain polos tanpa skema.
  for (const m of sisa.matchAll(POLA_DOMAIN_POLOS)) {
    const [, host, tldHuruf, tldPunycode, port, jalur] = m;
    const adaJalurAtauPort = Boolean(jalur || port);
    const adalahIp = !tldHuruf && !tldPunycode;

    let diterima;
    if (adalahIp) {
      // IP polos tanpa path/port terlalu sering berupa angka biasa.
      diterima = adaJalurAtauPort && ipv4Sah(host);
    } else {
      const tld = (tldHuruf || tldPunycode).toLowerCase();
      diterima =
        adaJalurAtauPort ||
        /^www\./i.test(host) ||
        Boolean(tldPunycode) ||
        TLD_NEGARA.has(tld) ||
        TLD_GENERIK.has(tld);
    }
    if (!diterima) continue;

    const url = rapikanAkhirUrl(m[0]);
    hasil.push(`http://${url}`);
  }

  return [...new Set(hasil)].slice(0, BATAS_URL_PER_PESAN);
}

/**
 * Buka pembungkus pesan sampai ke isi yang sebenarnya.
 *
 * WhatsApp membungkus pesan dalam beberapa lapis: pesan sementara
 * (`ephemeralMessage`, sering dipakai di grup), sekali-lihat (`viewOnce*`),
 * dan dokumen ber-caption. Tanpa dibuka, `conversation` dan
 * `extendedTextMessage` di lapis luar kosong — teksnya terbaca "" dan link
 * phishing di dalamnya tidak pernah terdeteksi.
 */
function bukaIsiPesan(message) {
  let isi = message;
  for (let i = 0; i < 5 && isi; i++) {
    const dalam =
      isi.ephemeralMessage?.message ||
      isi.viewOnceMessage?.message ||
      isi.viewOnceMessageV2?.message ||
      isi.viewOnceMessageV2Extension?.message ||
      isi.documentWithCaptionMessage?.message;
    if (!dalam) break;
    isi = dalam;
  }
  return isi || {};
}

/**
 * Lampiran yang perlu dipindai isinya: { media, jenis } untuk
 * downloadContentFromMessage, atau null.
 */
function ambilLampiran(isi) {
  if (isi.documentMessage) return { media: isi.documentMessage, jenis: "document" };
  // Gambar diunduh supaya QR di dalamnya terbaca (modus "scan QR untuk klaim
  // hadiah"). Foto di atas batas diabaikan tanpa laporan: foto bukan program,
  // dan QR penipuan tidak butuh gambar belasan MB. Core tidak memanggil LLM
  // untuk foto tanpa QR/temuan, jadi volume foto grup tidak membebani biaya.
  if (isi.imageMessage && Number(isi.imageMessage.fileLength || 0) <= BATAS_UKURAN_GAMBAR) {
    return { media: isi.imageMessage, jenis: "image" };
  }
  return null;
}

const BATAS_UKURAN_GAMBAR = 10 * 1024 * 1024;

/** Teks yang bisa memuat link: isi chat, atau caption gambar/video/dokumen. */
function ambilTeksPesan(isi) {
  return (
    isi.conversation ||
    isi.extendedTextMessage?.text ||
    isi.imageMessage?.caption ||
    isi.videoMessage?.caption ||
    isi.documentMessage?.caption ||
    ""
  );
}

/**
 * Folder karantina HARUS sama dengan `QUARANTINE_DIR` di main.py — Core
 * menolak (HTTP 400) setiap `file_path` di luar folder itu. Path relatif di
 * `.env` dibaca relatif ke ROOT PROJECT, bukan cwd (kontrak §2.2 di
 * docs/PEMBAGIAN_TUGAS_DEV_RAMA.md).
 */
const QUARANTINE_DIR = path.resolve(
  path.join(__dirname, ".."),
  process.env.SENTINEL_QUARANTINE_DIR || "./quarantine",
);

/**
 * Nama internal berkas karantina: tanpa folder, tanpa karakter aneh, dan unik.
 * Nama asli dari pengirim TIDAK dipercaya — ia bisa memuat `../` atau nama
 * yang sengaja bentrok dengan berkas lain.
 */
function namaFileKarantina(namaAsli) {
  const dasar = path
    .basename(String(namaAsli || "berkas.bin"))
    .replace(/[^\w.\-]+/g, "_")
    .replace(/^\.+/, "")
    .slice(-120);
  const acak = Math.random().toString(36).slice(2, 8);
  return `${Date.now()}_${acak}_${dasar || "berkas.bin"}`;
}

// Batas unduhan dokumen (bawaan 150 MB; SENTINEL_BATAS_UNDUH_MB di .env).
//
// ⚠️  DULU 32 MB, dengan alasan "sama dengan batas unggah VirusTotal". Alasan
// itu keliru sejak APK dibongkar di server sendiri: kasus nyata 2026-09-26,
// `app-arm64-v8a-release.apk` 44 MB (build Flutter — ukuran seperti ini biasa
// untuk APK sungguhan) tidak pernah sampai ke pembongkar APK, sehingga user
// hanya menerima "belum diperiksa". Cek hash juga tidak dibatasi ukuran.
//
// Satu batas untuk SEMUA dokumen, tidak dibedakan per ekstensi: nama file
// dikendalikan pengirim, jadi APK 44 MB yang dinamai `foto.jpg` akan lolos
// kalau batas besar hanya berlaku untuk `.apk`. Batas tetap ada supaya
// pengirim tidak bisa membanjiri disk server.
const BATAS_UKURAN_BERKAS = (Number(process.env.SENTINEL_BATAS_UNDUH_MB) || 150) * 1024 * 1024;

/**
 * Unduh lampiran ke folder karantina. TIDAK PERNAH melempar. Mengembalikan:
 *   { path }                                  -> berhasil
 *   { path: null, dilewati: {nama, ukuran_byte, alasan} } -> tidak diunduh
 *
 * ⚠️  `dilewati` WAJIB diteruskan ke Core. Versi sebelumnya mengembalikan null
 * saja, lalu pemanggil membuang pesannya: APK 40 MB tidak dipindai DAN tidak
 * dilaporkan — padahal "terlalu besar untuk diperiksa" adalah informasi yang
 * justru paling perlu diketahui korban sebelum menginstal.
 */
async function unduhKeKarantina(media, sessionKey, jenisMedia = "document") {
  const nama = String(media.fileName || (jenisMedia === "image" ? "gambar.jpg" : "lampiran"));
  const ukuran = Number(media.fileLength || 0);
  const lewati = (alasan) => ({
    path: null,
    dilewati: { nama, ukuran_byte: ukuran, alasan },
  });

  const batas = jenisMedia === "image" ? BATAS_UKURAN_GAMBAR : BATAS_UKURAN_BERKAS;
  const teksBatas = `melebihi batas pemindaian ${Math.round(batas / 1024 / 1024)} MB`;

  if (ukuran > batas) {
    console.warn(
      `[${sessionKey}] ⚠️  Lampiran ${ukuran} byte melebihi batas ` +
        `${batas} byte — tidak diunduh, dilaporkan ke Core.`,
    );
    return lewati(teksBatas);
  }

  // Ditulis BERTAHAP ke disk, tidak ditampung utuh di memori: beberapa
  // lampiran 150 MB sekaligus bisa membuat proses gateway kehabisan memori.
  const file_path = path.join(QUARANTINE_DIR, namaFileKarantina(nama));
  let fd = null;
  try {
    fs.mkdirSync(QUARANTINE_DIR, { recursive: true });
    const stream = await downloadContentFromMessage(media, jenisMedia);
    fd = fs.openSync(file_path, "w");
    let total = 0;
    for await (const chunk of stream) {
      total += chunk.length;
      // `fileLength` datang dari pengirim, jadi tidak dipercaya penuh.
      if (total > batas) throw new Error("melebihi batas ukuran");
      fs.writeSync(fd, chunk);
    }
    fs.closeSync(fd);
    fd = null;
    return { path: file_path };
  } catch (err) {
    console.error(`[${sessionKey}] Gagal mengunduh lampiran: ${err.message}`);
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch (e) {}
    }
    // Berkas setengah jadi tidak boleh tertinggal di karantina.
    try {
      fs.rmSync(file_path, { force: true });
    } catch (e) {}
    return lewati(err.message === "melebihi batas ukuran" ? teksBatas : "gagal diunduh dari WhatsApp");
  }
}

/**
 * Apakah JID ini nomor BOT UTAMA? Dipakai sesi client supaya alert yang
 * dikirim bot ke client (selalu memuat URL yang dianalisis) tidak dipindai
 * ulang sebagai "pesan masuk dari orang lain" — itu akan jadi loop tanpa henti:
 *
 *   alert bot -> masuk ke sesi client -> dipindai -> alert baru -> ...
 */
function dariBotUtama(jid) {
  const gw = sessions[GATEWAY_KEY]?.sock;
  if (!gw || !jid) return false;
  const angka = String(jid).split(":")[0].split("@")[0];
  if (!angka) return false;
  const { nomorBot, lidBot } = identitasSesi(gw);
  const lidDariNomorBot = nomorBot ? lidDariNomor(nomorBot) : null;
  return [nomorBot, lidBot, lidDariNomorBot].filter(Boolean).includes(angka);
}

/**
 * Pesan yang tertunda saat sesi offline dikirim Baileys sebagai
 * `type: "append"` (messages-recv: `node.attrs.offline ? 'append' : 'notify'`).
 * Itu justru pesan yang masuk selama restart/deploy — harus tetap dipindai,
 * tapi dibatasi umurnya supaya reconnect tidak membanjiri client dengan alert
 * untuk pesan berhari-hari lalu.
 */
const BATAS_UMUR_PESAN_OFFLINE_S = 24 * 60 * 60;

function pesanMasihRelevan(msg, tipe) {
  if (tipe === "notify") return true;
  if (tipe !== "append") return false;
  const detik = Number(msg.messageTimestamp || 0);
  if (!detik) return false;
  return Date.now() / 1000 - detik <= BATAS_UMUR_PESAN_OFFLINE_S;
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

// ---------------------------------------------------------------------------
// Penautan client
// ---------------------------------------------------------------------------
//
// Kenapa sesi terpisah: kode 8 karakter maupun QR harus diterbitkan dari sesi
// yang MEMANG milik nomor itu. requestPairingCode(nomor) membangun creds.me dari
// argumennya dan mengirim `link_code_companion_reg` lewat socket pemanggil —
// kalau socket itu milik nomor lain, server menolak. Karena itu tiap nomor
// client mendapat sesi Baileys-nya sendiri.
//
// Sesi gateway hanya bertugas mengirim kode/QR ke user, bukan menerbitkan
// kredensial atas nama nomor lain.

const PAIRING_TIMEOUT_MS = 3 * 60 * 1000; // kode/QR dianggap gagal setelah 3 menit

/** Penautan yang sedang berjalan: nomor -> { replyJid, quoted, timer, mode, code } */
const pairingJobs = new Map();

// id iq `link_code_companion_reg` -> { number }. Diisi tepat sebelum
// requestPairingCode() dipanggil, dibaca (dan dihapus) oleh hook "CB:iq,,".
// Hanya untuk diagnostik: apakah server MENERIMA companion_hello atau menolaknya.
const awaitingCompanionReg = new Map();

/** Normalisasi nomor telepon jadi digit saja (mis. "+62 812-345" -> "62812..."). */
function normalizePhoneNumber(raw) {
  if (!raw) return null;
  const digits = String(raw).replace(/\D/g, "");
  // Buang awalan 0 gaya lokal Indonesia: 0812... -> 62812...
  const normalized = digits.startsWith("0") ? `62${digits.slice(1)}` : digits;
  // Nomor WA minimal 8 digit, maksimal 15 (E.164).
  if (normalized.length < 8 || normalized.length > 15) return null;
  return normalized;
}

/**
 * Penjaga terakhir: bot TIDAK PERNAH boleh mengirim apa pun ke grup.
 *
 * Sudah ada tiga lapis yang seharusnya mencegahnya — grup tidak dibalas di
 * Gerbang 0, `/webhook/chat` ditutup untuk grup, dan alert selalu dikirim ke
 * nomor client. Penjaga ini ada karena ketiganya adalah KODE, dan kode bisa
 * berubah. Yang dijaga di sini adalah akibatnya: bot bukan anggota grup mana
 * pun, ia hanya membaca lewat akun client, jadi satu pesan nyasar ke grup
 * berarti bicara di depan semua orang dengan identitas client — sekaligus
 * membocorkan bahwa nomor itu dipantau.
 *
 * Ditempatkan di sini, bukan di pemanggil, supaya SETIAP jalur kirim ikut
 * terjaga tanpa perlu diingat satu per satu.
 */
function tolakKirimKeGrup(jid, konteks) {
  if (!String(jid || "").endsWith("@g.us")) return;
  console.error(
    `[Gateway] ⛔ DIBLOKIR: percobaan kirim "${konteks}" ke grup ${jid}. ` +
      `Bot tidak pernah boleh membalas ke grup — laporan hanya boleh lewat DM client.`,
  );
  const err = new Error("Pengiriman ke grup diblokir oleh SENTINEL");
  err.sentinelBlokirGrup = true;
  throw err;
}

/** Kirim pesan teks lewat gateway, dengan fallback error yang tidak melempar. */
async function sendGatewayText(text, quoted, context) {
  const gatewaySock = sessions[GATEWAY_KEY]?.sock;
  if (!gatewaySock) {
    console.error(`[Gateway] ❌ Tidak bisa kirim "${context}": socket gateway tidak ada.`);
    return null;
  }
  try {
    tolakKirimKeGrup(text.jid, context);
    return await gatewaySock.sendMessage(
      text.jid,
      { text: text.body },
      quoted ? { quoted } : {},
    );
  } catch (err) {
    console.error(`[Gateway] ❌ Gagal kirim "${context}": ${err.message}`);
    return null;
  }
}

/**
 * Batalkan penautan yang sedang berjalan untuk sebuah nomor: bersihkan timer,
 * tutup socket-nya, dan hapus folder auth supaya tidak menumpuk.
 */
function cancelPairing(number, reason) {
  const job = pairingJobs.get(number);
  if (job) {
    clearTimeout(job.timer);
    pairingJobs.delete(number);
    if (reason) logPair("pairing:cancel", { number, reason });
  }

  const existing = sessions[number];
  if (existing?.sock) {
    try {
      existing.sock.ev.removeAllListeners("connection.update");
      existing.sock.ev.removeAllListeners("creds.update");
      existing.sock.ev.removeAllListeners("messages.upsert");
      existing.sock.end(new Error("Pairing cancelled"));
    } catch (e) {}
    delete sessions[number];
  }

  // Folder auth sesi client yang belum selesai dipakai: hapus agar tidak
  // menumpuk kredensial gagal (nomor salah ketik, pairing timeout, dsb).
  const folderPath = path.join(__dirname, `auth_info_baileys_${number}`);
  setTimeout(() => {
    if (fs.existsSync(folderPath)) {
      fs.rmSync(folderPath, { recursive: true, force: true });
      logPair("pairing:cleanup", { number });
    }
  }, 1500);
}

/**
 * Hentikan pemantauan satu client SECARA NYATA.
 *
 * Versi lama `/stopSentinel <nomor>` hanya menghapus nomor dari `activeUsers`
 * dan menghapus entri `sessions` — socket-nya tetap hidup, listener
 * `messages.upsert`-nya tetap terpasang, dan akun client TETAP dibaca server.
 * Bagi pemilik akun itu, "dinonaktifkan" ternyata bohong.
 *
 * Yang dilakukan di sini:
 *   1. Lepas semua listener supaya tidak ada pesan yang diproses lagi dan
 *      penutupan socket tidak memicu reconnect.
 *   2. `logout()` — mencabut perangkat tertaut dari akun client di sisi
 *      WhatsApp, sehingga kredensial di disk tidak berlaku lagi.
 *   3. Hapus folder kredensial. Kredensial yang bisa membaca WhatsApp orang
 *      lain tidak boleh tertinggal di server setelah pemiliknya berhenti.
 */
async function hentikanSesiClient(number) {
  const sock = sessions[number]?.sock;
  delete sessions[number];

  if (sock) {
    for (const ev of ["messages.upsert", "connection.update", "creds.update"]) {
      try {
        sock.ev.removeAllListeners(ev);
      } catch (e) {}
    }
    try {
      await sock.logout();
    } catch (e) {
      // Socket sedang tidak tersambung: logout gagal, perangkat masih terlihat
      // di HP client sampai dicabut manual. Tetap tutup socket-nya.
      logPair("session:logout-failed", { number, err: e.message });
      try {
        sock.end(new Error("Sentinel dihentikan"));
      } catch (e2) {}
    }
  }

  const folderPath = path.join(__dirname, `auth_info_baileys_${number}`);
  setTimeout(() => {
    if (fs.existsSync(folderPath)) {
      fs.rmSync(folderPath, { recursive: true, force: true });
      logPair("session:stopped-cleanup", { number });
    }
  }, 1500);
}

/**
 * Dipanggil saat user tidak menyelesaikan penautan dalam batas waktu.
 * Kemungkinan penyebab tersering: nomor salah ketik, sehingga kode yang terbit
 * tidak pernah cocok dengan HP yang memasukkannya.
 */
async function onPairingTimeout(number) {
  const job = pairingJobs.get(number);
  if (!job) return;

  // Kalau server sudah mengirim pair-success, penautan SUDAH berhasil dan yang
  // tersisa cuma reconnect. Jangan pernah batalkan sesi yang sudah tertaut
  // hanya karena timer belum sempat dihentikan.
  const paired = sessions[number]?.sock?.authState?.creds?.me?.id;
  if (paired) {
    logPair("pairing:timeout-ignored", { number, me: paired });
    return;
  }

  logPair("pairing:timeout", { number });

  await sendGatewayText(
    {
      jid: job.replyJid,
      body:
        `⏳ *Waktu Habis*\n\n` +
        `Penautan untuk *${number}* tidak selesai dalam 3 menit, jadi kodenya ` +
        `sudah hangus.\n\n` +
        `Kemungkinan penyebabnya:\n` +
        `• Nomor *${number}* salah ketik\n` +
        `• Kode tidak sempat dimasukkan\n\n` +
        `Ketik */startSentinel ${number}* untuk membuat kode baru. ` +
        `Pastikan nomornya sudah benar.`,
    },
    job.quoted,
    "notice timeout",
  );

  cancelPairing(number, "timeout");
}

/**
 * Terbitkan kode 8 karakter untuk sesi client dan kirimkan ke user.
 *
 * Kapan dipanggil: saat server mengirim `pair-device` (lihat hook XMPP di
 * createSession). Itulah titik socket sudah siap menerima node — dan penting,
 * `connection === 'open'` BUKAN pemicu yang benar: sesi yang belum pernah
 * login tidak akan pernah 'open' sebelum pairing selesai, jadi menunggu 'open'
 * berarti menunggu hasil sebelum menyebabkan sebabnya.
 *
 * requestPairingCode() -> sendNode() -> sendRawMessage() melempar
 * `Connection Closed` bila ws belum open, jadi pengaman ws.isOpen tetap ada.
 */
async function issuePairingCode(sock, sessionKey) {
  if (sock.authState?.creds?.registered) return; // sudah tertaut, tidak perlu

  const job = pairingJobs.get(sessionKey);
  if (!job) return; // sesi ini tidak sedang dalam proses pairing

  // Kode hanya boleh diterbitkan SEKALI per job. Percobaan kedua atas socket
  // yang sama akan menimpa creds.pairingCode — dan link_code_pairing_nonce
  // selalu '0', jadi companion_hello kedua memakai nonce basi dan ditolak.
  // Job di-reset oleh cancelPairing() saat gagal/timeout, bukan di sini.
  if (job.codeIssued) return;

  // Setelah pair-success, server mengirim `pair-device` LAGI saat reconnect
  // (terlihat di log: 15:12:39). Menerbitkan kode baru di titik itu akan
  // menimpa kode yang sudah dipakai HP dan membingungkan pengguna; yang
  // dibutuhkan sesi ini hanyalah login.
  if (sock.authState?.creds?.me?.id) return;

  if (sock.ws?.isOpen !== true) {
    logPair("pairing:skip-not-open", { number: sessionKey });
    return;
  }

  try {
    // Catat id iq yang akan dikirim requestPairingCode supaya balasannya bisa
    // dikenali di hook "CB:iq,,". Baileys memakai generateMessageTag() untuk
    // setiap node ber-id, jadi kita pakai tag yang sama sebagai prediktor.
    const iqId = typeof sock.generateMessageTag === "function"
      ? sock.generateMessageTag()
      : null;
    if (iqId) {
      awaitingCompanionReg.set(iqId, { number: sessionKey });
      setTimeout(() => awaitingCompanionReg.delete(iqId), 60_000);
    }

    const code = await sock.requestPairingCode(sessionKey);
    job.codeIssued = true;
    job.code = code;
    clearTimeout(job.timer);
    job.timer = setTimeout(
      () => onPairingTimeout(sessionKey),
      PAIRING_TIMEOUT_MS,
    );
    logPair("pairing:code-issued", { number: sessionKey });

    await sendGatewayText(
      {
        jid: job.replyJid,
        body:
          `🔑 *KODE TAUTAN SENTINEL*\n\n` +
          `Nomor: *${sessionKey}*\n` +
          `Kode: *${code}*\n\n` +
          `Cara memasukkan:\n` +
          `1️⃣ Buka WhatsApp di HP nomor di atas\n` +
          `2️⃣ *Setelan* → *Perangkat Tertaut*\n` +
          `3️⃣ *Tautkan Perangkat* → *Tautkan dengan Nomor Telepon*\n` +
          `4️⃣ Masukkan kode di atas\n\n` +
          `⚠️ Kode hangus dalam 3 menit.`,
      },
      job.quoted,
      "kode tautan",
    );
  } catch (err) {
    // requestPairingCode mengisi creds.me SEBELUM mengirim node. Kalau
    // pengirimannya gagal, creds.me tertinggal terisi padahal belum terdaftar —
    // sesi ini sudah tidak bisa dipakai lagi. Buang sesi + folder auth-nya
    // supaya percobaan berikutnya mulai bersih.
    logPair("pairing:code-failed", {
      number: sessionKey,
      err: err?.message,
      statusCode: getStatusCode(err),
      credsMePoisoned: !!sock.authState?.creds?.me,
    });
    await sendGatewayText(
      {
        jid: job.replyJid,
        body:
          `❌ *Gagal membuat kode tautan untuk ${sessionKey}.*\n\n` +
          `Coba lagi dengan */startSentinel ${sessionKey}*.`,
      },
      job.quoted,
      "notice gagal",
    );
    cancelPairing(sessionKey, "code-request-failed");
  }
}

/**
 * Buat socket Baileys. Bot utama memakai GATEWAY_KEY; tiap nomor client
 * memakai nomornya sendiri sehingga punya folder auth dan kredensial terpisah.
 */
async function createSession(sessionKey, isGateway = false, opts = {}) {
  const folderName = isGateway
    ? "auth_info_baileys"
    : `auth_info_baileys_${sessionKey}`;
  const folderPath = path.join(__dirname, folderName);

  if (!fs.existsSync(folderPath)) {
    fs.mkdirSync(folderPath, { recursive: true });
  }

  const { state, saveCreds } = await useMultiFileAuthState(folderPath);

  // Reconnect pasca-pair-success (515 restart required).
  //
  // Baileys memilih handshake lewat `if (!creds.me)`: ADA creds.me -> login
  // (generateLoginNode, TANPA devicePairingData); TIDAK ADA -> registrasi
  // (generateRegistrationNode, DENGAN devicePairingData).
  //
  // Masalahnya configureSuccessfulPairing() (validate-connection.js:191) TIDAK
  // PERNAH mengisi creds.registered = true. Jadi setelah pair-success, creds.me
  // terisi tapi registered tetap false — dan setiap reconnect memakai jalur
  // login yang tidak pernah mengirim devicePairingData lagi. Device sebenarnya
  // SUDAH terdaftar di server (itulah yang dikonfirmasi pair-success), tapi
  // client tidak pernah menyelesaikan login-nya, dan HP akhirnya melaporkan
  // "couldn't link device".
  //
  // Solusinya: pada restart pertama setelah pair-success, buang creds.me dari
  // state in-memory sehingga jalur REGISTRASI terpilih kembali dan
  // devicePairingData terkirim ulang. Kunci-kunci signal (noiseKey, signed
  // identity, prekey) TIDAK disentuh — justru itu yang membuat server mengenali
  // device yang sama.
  let postPairRestart = false;
  if (opts.afterPairSuccess && !isGateway && state.creds?.me && state.creds.registered !== true) {
    postPairRestart = true;
    delete state.creds.me;
    logPair("session:post-pair-restart", {
      key: sessionKey,
      resendPairingData: true,
      hadMe: true,
    });
  }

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

  logPair("session:create", {
    key: sessionKey,
    isGateway,
    folder: folderName,
    browser: BROWSER_IDENTITY.join("/"),
    // Nilai yang benar-benar dikirim ke server. `display` dipakai apa adanya
    // sebagai companion_platform_display dan DIVALIDASI server pada jalur kode;
    // `platformId` != 1/7/8 berarti identitas ini akan ditolak.
    display: `${BROWSER_IDENTITY[1]} (${BROWSER_IDENTITY[0]})`,
    platformId: getCompanionWebClientType(BROWSER_IDENTITY),
    version: waVersion?.join("."),
    logLevel: isGateway ? WA_LOG_LEVEL : WA_LOG_LEVEL,
  });

  const sock = makeWASocket({
    auth: state,
    logger: makeBaileysLogger(sessionKey, isGateway ? WA_LOG_LEVEL : WA_LOG_LEVEL),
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

  // Sekali sesi terbukti teracuni (creds.me terisi tanpa registered), jangan
  // proses lagi — listener ini bisa terpanggil berkali-kali saat reconnect.
  let pairingFailed = false;
  // Server sudah mengonfirmasi penautan (pair-success). Setelah ini creds.me
  // terisi dan registered baru true setelah login — jadi flag inilah yang
  // membedakan "pairing berhasil, sedang login" dari "sesi teracuni".
  let sawPairSuccess = false;

  sock.ev.on("connection.update", async (update) => {
    const { connection, qr, lastDisconnect, isNewLogin, receivedPendingNotifications } = update;
    const statusCode = getStatusCode(lastDisconnect?.error);

    // Hanya socket yang MASIH terdaftar untuk sesi ini yang boleh menulis
    // status — socket lama yang sedang ditutup tidak boleh menimpanya.
    if (connection && sessions[sessionKey]?.sock === sock) {
      statusSesi[sessionKey] = {
        koneksi: connection,
        kodeTerakhir: statusCode || null,
        sejak: new Date().toISOString(),
      };
    }

    // Jejak lengkap setiap transisi koneksi. Sebelumnya hanya `connection`
    // yang dicetak, sehingga tahap registrasi/pairing tidak terlihat sama sekali.
    logPair("connection.update", {
      key: sessionKey,
      connection,
      qr: qr ? `yes(len=${qr.length})` : undefined,
      isNewLogin,
      receivedPendingNotifications,
      statusCode,
      errMsg: lastDisconnect?.error?.message,
      errData: lastDisconnect?.error?.data
        ? JSON.stringify(lastDisconnect.error.data).slice(0, 400)
        : undefined,
    });

    // --- Sesi GATEWAY: QR login pertama --------------------------------
    //
    // Bot utama harus login dulu sebelum bisa mengirim pesan apa pun, jadi QR
    // login-nya tidak mungkin dikirim lewat chat. Cetak ke terminal.
    if (qr && isGateway) {
      lastGatewayQr = qr;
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
      }
    }

    // Deteksi sesi yang teracuni: requestPairingCode() mengisi creds.me dan
    // creds.registered = false SEBELUM server mengonfirmasi apa pun. Begitu
    // creds.me terisi, validateConnection memilih jalur LOGIN
    // (generateLoginNode, tanpa devicePairingData) untuk semua reconnect
    // berikutnya — sehingga device tidak akan pernah terdaftar, kode tidak akan
    // pernah cocok, dan yang tersisa hanya 408 -> 401 LoggedOut.
    //
    // Jadi melihat creds.me terisi pada sesi yang belum registered berarti sesi
    // ini sudah mati; tidak ada gunanya menunggu sisa timeout 3 menit.
    if (!isGateway && connection === "connecting" && !pairingFailed) {
      const creds = sock.authState?.creds;
      // Hanya anggap teracuni kalau BELUM ada pair-success. Setelah pair-success,
      // creds.me juga terisi (dan registered masih false sampai login selesai) —
      // itu kondisi NORMAL, bukan keracunan.
      if (creds?.me && creds.registered !== true && !sawPairSuccess) {
        const job = pairingJobs.get(sessionKey);
        // Abaikan kalau companion_hello belum pernah terkirim pada job ini:
        // creds.me bisa berasal dari sisa proses sebelumnya yang belum dibersihkan.
        if (job?.codeIssued) {
          pairingFailed = true;
          logPair("pairing:creds-poisoned", {
            number: sessionKey,
            credsMe: creds.me?.id,
            pairingCode: creds.pairingCode,
          });
          await sendGatewayText(
            {
              jid: job.replyJid,
              body:
                `❌ *Tautan untuk ${sessionKey} ditolak WhatsApp.*\n\n` +
                `Sesi ini sudah tidak bisa dilanjutkan. Ketik ` +
                `*/startSentinel ${sessionKey}* untuk memulai ulang dengan sesi bersih.`,
            },
            job.quoted,
            "notice sesi teracuni",
          );
          cancelPairing(sessionKey, "creds-me-poisoned");
          return;
        }
      }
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

        // Client mencabut perangkat SENTINEL dari HP-nya. Tanpa ini nomornya
        // tetap tercatat "aktif" padahal tidak ada lagi yang memantau — dan
        // pemiliknya mengira masih terlindungi.
        if (!isGateway && activeUsers.includes(sessionKey) && !pairingJobs.has(sessionKey)) {
          activeUsers = activeUsers.filter((id) => id !== sessionKey);
          saveActiveUsers(activeUsers);
          logPair("session:revoked", { number: sessionKey });
          await sendGatewayText(
            {
              jid: `${sessionKey}@s.whatsapp.net`,
              body:
                `⚠️ *Perlindungan SENTINEL untuk ${sessionKey} berhenti.*\n\n` +
                `Perangkat tertaut SENTINEL sudah dicabut dari akun ini, jadi ` +
                `pesan yang masuk tidak lagi dipindai.\n\n` +
                `Ketik */startSentinel ${sessionKey}* untuk mengaktifkannya lagi.`,
            },
            null,
            "notice sesi dicabut",
          );
        }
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
        // 428 = DisconnectReason.connectionClosed — konstanta INTERNAL Baileys
        // yang berarti "TCP ditutup", BUKAN pesan dari WhatsApp. Jangan diberi
        // label "ditahan WhatsApp"; itu menyesatkan saat membaca log.
        console.log(
          `[${sessionKey}] ⚠️ Koneksi ditutup (428 / connectionClosed). Menunda reconnect 2 menit...`,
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

      // Sesi client yang masih menunggu pairing.
      if (!isGateway) {
        const job = pairingJobs.get(sessionKey);
        if (job) {
          // 515 "restart required" SETELAH pair-success BUKAN kegagalan — itu
          // langkah normal pasca-penautan: WhatsApp meminta socket reconnect
          // supaya login memakai kredensial yang baru saja diterbitkan. Log
          // membuktikannya: me.id 628...:44@s.whatsapp.net + isNewLogin=true +
          // pair-success, baru 515.
          //
          // Membatalkan pairing di sini berarti kita memutus HP tepat saat ia
          // menyelesaikan penautan, dan HP melaporkan "couldn't link device".
          // Jadi: kalau creds sudah punya device id, ini reconnect normal.
          const pairConfirmed = !!sock.authState?.creds?.me?.id;
          if (statusCode === 515 && pairConfirmed) {
            logPair("pairing:restart-required", {
              number: sessionKey,
              me: sock.authState.creds.me.id,
              action: "reconnect-with-pairing-data",
            });
            // afterPairSuccess: buang creds.me di sesi baru supaya jalur
            // registrasi terpilih dan devicePairingData terkirim ulang.
            // Tanpa ini reconnect memakai jalur login dan tidak pernah selesai.
            setTimeout(
              () => createSession(sessionKey, false, { afterPairSuccess: true }),
              1000,
            );
            return;
          }

          logPair("pairing:connection-lost", {
            number: sessionKey,
            statusCode,
            pairConfirmed,
            companionHelloSent: !!job.codeIssued,
          });
          await sendGatewayText(
            {
              jid: job.replyJid,
              body:
                `⚠️ *Koneksi terputus saat menyiapkan tautan untuk ${sessionKey}.*\n\n` +
                `Ketik */startSentinel ${sessionKey}* untuk membuat kode baru.`,
            },
            job.quoted,
            "notice koneksi pairing",
          );
          cancelPairing(sessionKey, "connection-lost-during-pairing");
          return;
        }

        // Sesi client yang sudah tertaut: reconnect normal.
        console.log(
          `[${sessionKey}] Menyambung ulang dalam ${delay / 1000} detik...`,
        );
        setTimeout(() => createSession(sessionKey, false), delay);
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

      // Sesi client berhasil tertaut: hentikan timer, catat di activeUsers,
      // dan kirim konfirmasi ke pengirim perintah.
      if (!isGateway) {
        const job = pairingJobs.get(sessionKey);
        if (job) {
          clearTimeout(job.timer);
          pairingJobs.delete(sessionKey);
        }

        if (!activeUsers.includes(sessionKey)) {
          activeUsers.push(sessionKey);
          saveActiveUsers(activeUsers);
        }

        logPair("pairing:success", {
          number: sessionKey,
          jid: sock.user?.id,
        });

        if (job) {
          await sendGatewayText(
            {
              jid: job.replyJid,
              body:
                `✅ *SENTINEL AKTIF*\n\n` +
                `Nomor *${sessionKey}* berhasil ditautkan dan kini dipantau.\n\n` +
                `Kalau ada file atau link mencurigakan yang masuk, SENTINEL akan ` +
                `menganalisisnya dan mengirim peringatan ke chat ini.`,
            },
            job.quoted,
            "konfirmasi sukses",
          );
        }
      }
    }
  });

  // Jejak stanza handshake penautan. Baileys menerima `pair-device` dari server
  // (berisi ref untuk QR) dan `pair-success` saat HP selesai memindai. Sebelumnya
  // dua peristiwa ini tidak pernah tercetak, sehingga "pairing failed" di HP
  // tidak meninggalkan jejak apa pun di log.
  const wsRef = sock.ws;
  if (wsRef && typeof wsRef.on === "function") {
    wsRef.on("CB:iq,type:set,pair-device", (stanza) => {
      logPair("xmpp:pair-device", {
        key: sessionKey,
        id: stanza?.attrs?.id,
        from: stanza?.attrs?.from,
      });
      // Server baru saja menyiapkan QR untuk sesi ini — artinya socket siap
      // menerima node. Inilah saat yang tepat meminta kode 8 karakter; ia akan
      // menggantikan jalur QR (requestPairingCode mengisi creds.me).
      if (!isGateway) {
        void issuePairingCode(sock, sessionKey);
      }
    });
    wsRef.on("CB:iq,,pair-success", (stanza) => {
      logPair("xmpp:pair-success", {
        key: sessionKey,
        id: stanza?.attrs?.id,
      });
      // Server sudah menerima penautan. Hentikan hitungan mundur kode: yang
      // tersisa hanyalah reconnect 515 dan login. Membiarkan timer berjalan
      // berisiko membatalkan sesi yang sebenarnya sudah berhasil.
      if (!isGateway) {
        sawPairSuccess = true;
        const job = pairingJobs.get(sessionKey);
        if (job) clearTimeout(job.timer);
      }
    });
    // Balasan server untuk SELURUH iq ber-id, termasuk link_code_companion_reg.
    //
    // Ini satu-satunya cara melihat penolakan pada jalur kode: requestPairingCode
    // membuat kode secara lokal SEBELUM node dikirim dan tidak menunggu ack,
    // jadi ia tetap "berhasil" walau server membalas error. Tanpa hook ini,
    // penolakan config (400 bad-request) dan regresi protokol WhatsApp
    // menghasilkan log yang identik.
    wsRef.on("CB:iq,,", (stanza) => {
      if (stanza?.attrs?.type !== "result") return;
      const id = stanza?.attrs?.id;
      if (!id || !awaitingCompanionReg.has(id)) return;
      const expected = awaitingCompanionReg.get(id);
      awaitingCompanionReg.delete(id);
      logPair("xmpp:companion-reg-reply", {
        key: sessionKey,
        number: expected.number,
        result: "result/accepted",
      });
    });
    wsRef.on("CB:xmlstreamend", () => {
      logPair("xmpp:stream-end", { key: sessionKey });
    });
    wsRef.on("CB:failure", (node) => {
      logPair("xmpp:failure", {
        key: sessionKey,
        reason: node?.attrs?.reason,
        code: node?.attrs?.code,
      });
    });
  }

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

  // ─── Penerima pesan ────────────────────────────────────────────────────
  //
  // `m.messages` adalah ARRAY. Versi lama hanya membaca `m.messages[0]`, jadi
  // pesan lain dalam satu batch (umum saat reconnect) hilang tanpa jejak.
  //
  // Dua peran, dua jalur — SENGAJA dipisah:
  //   - gateway (nomor bot): perintah, konsultasi, dan link yang dikirim
  //     client ke bot untuk dicek. Aturan Gerbang 0 berlaku di sini.
  //   - client (akun yang dilindungi): pemantauan pasif. Pemilik perlindungan
  //     SELALU `sessionKey`; pengirim boleh siapa saja. Tidak pernah membalas,
  //     tidak pernah konsultasi.
  //
  // Dulu keduanya berbagi Gerbang 0, yang menanyakan "apakah PENGIRIM client
  // tertaut?". Di sesi client itu pertanyaan yang salah: link dari orang asing
  // ditolak, dan hanya pengujian antar-nomor yang sama-sama tertaut yang
  // "berhasil". Lihat laporan_claude.md, akar masalah 1 dan 2.
  sock.ev.on("messages.upsert", async (m) => {
    for (const msg of m.messages || []) {
      // Cache untuk fix encryption retry bug — untuk SEMUA pesan, apa pun jenisnya.
      if (msg?.key?.id && msg.message) {
        messageRetryCache.set(msg.key.id, msg.message);
      }
      if (!msg?.message || !pesanMasihRelevan(msg, m.type)) continue;

      // Satu pesan yang gagal tidak boleh menghentikan pesan lain di batch.
      try {
        if (isGateway) await tanganiPesanGateway(msg);
        else await tanganiPesanClient(msg);
      } catch (err) {
        console.error(
          `[${sessionKey}] ❌ Gagal memproses pesan ${msg.key?.id || "?"}: ${err.message}`,
        );
      }
    }
  });

  /**
   * Pemantauan pasif di sesi CLIENT: setiap link/berkas yang MASUK ke akun
   * yang dilindungi dikirim ke Core, dan alertnya selalu untuk `sessionKey`.
   */
  async function tanganiPesanClient(msg) {
    // Nomor yang sudah /stopSentinel tidak dipantau lagi, walau socket-nya
    // entah bagaimana masih hidup.
    if (!activeUsers.includes(sessionKey)) return;

    const remoteJid = String(msg.key.remoteJid || "");
    if (!remoteJid || remoteJid === "status@broadcast" || remoteJid.endsWith("@newsletter")) {
      return;
    }

    // Pesan yang dikirim client SENDIRI (dari HP-nya) bukan ancaman bagi dirinya.
    // Ini juga menutup pesan client ke bot utama — itu urusan sesi gateway.
    if (msg.key.fromMe) return;

    const dariGrup = remoteJid.endsWith("@g.us");
    const jidPengirim = dariGrup ? String(msg.key.participant || "") : remoteJid;

    // Alert dari bot utama SELALU memuat URL yang dianalisis. Kalau dipindai
    // lagi, setiap alert melahirkan alert baru tanpa henti.
    if (dariBotUtama(jidPengirim)) return;

    const isi = bukaIsiPesan(msg.message);
    const text = ambilTeksPesan(isi);
    const urls = extractUrls(text);
    const lampiran = ambilLampiran(isi);

    // Teks biasa (tanpa link/berkas) tidak diteruskan ke mana pun: percakapan
    // pribadi client dengan orang lain bukan urusan Sentinel, dan TIDAK BOLEH
    // sampai ke LLM konsultasi.
    if (urls.length === 0 && !lampiran) return;

    const kunci = kunciDedup(sessionKey, msg.key.id);
    if (kunci && pesanTeranalisis.has(kunci)) {
      console.log(`[${sessionKey}] ⏭️  Pesan ${msg.key.id} sudah dianalisis — dilewati.`);
      return;
    }
    // Ditandai SEBELUM await supaya dua event beruntun untuk id yang sama tidak
    // lolos keduanya; dilepas lagi kalau Core gagal menerimanya.
    tandaiTeranalisis(kunci);

    let file_path = null;
    let lampiran_dilewati = null;
    try {
      if (lampiran) {
        const unduhan = await unduhKeKarantina(lampiran.media, sessionKey, lampiran.jenis);
        file_path = unduhan.path;
        lampiran_dilewati = unduhan.dilewati || null;
      }

      let senderName =
        contactsMap[jidPengirim] || msg.pushName || "User Tidak Diketahui";
      if (dariGrup) {
        let groupName = "Tidak Diketahui";
        try {
          groupName = (await sock.groupMetadata(remoteJid)).subject || groupName;
        } catch (e) {}
        senderName = `${senderName} di Grup '${groupName}'`;
      }

      logMsg("PANTAU", {
        sesi: sessionKey,
        sumber: dariGrup ? "grup" : "dm",
        dari: ringkasJid(jidPengirim, { ...identitasSesi(sock), activeUsers }),
        urls: urls.length,
        berkas: file_path ? "ya" : lampiran_dilewati ? "dilewati" : "tidak",
        msg: msg.key.id,
      });

      await axios.post(
        SENTINEL_API_URL,
        {
          // Tujuan alert = pemilik akun yang dilindungi. Selalu DM, tidak
          // pernah JID grup (kontrak §2.1).
          sender_id: sessionKey,
          platform: "whatsapp",
          urls,
          file_path,
          original_sender: senderName,
          original_message: text,
          msg_id: msg.key.id,
          lampiran_dilewati,
        },
        { headers: { "X-API-Key": CORE_API_KEY }, timeout: 15000 },
      );
    } catch (err) {
      // Core tidak menerima pekerjaan ini: jangan tandai selesai, supaya
      // pengiriman ulang event yang sama masih bisa dianalisis.
      pesanTeranalisis.delete(kunci);
      if (file_path) fs.rm(file_path, { force: true }, () => {});
      console.error(`[${sessionKey}] Error post ke Sentinel Core: ${err.message}`);
    }
  }

  /**
   * Jalur sesi GATEWAY (nomor bot): perintah, konsultasi, dan link yang
   * dikirim client ke bot untuk dicek.
   */
  async function tanganiPesanGateway(msg) {
    const sender_id = msg.key.remoteJid;
    const isFromMe = msg.key.fromMe;
    const isi = bukaIsiPesan(msg.message);
    let text = ambilTeksPesan(isi);

    // Log incoming messages di Gateway untuk debugging. Isi pesan TIDAK
    // ditulis — hanya panjangnya. Log pm2 bukan tempat menyimpan chat user.
    if (isGateway && text.trim()) {
      const jidType = sender_id?.includes("@lid")
        ? "LID"
        : sender_id?.includes("@s.whatsapp.net")
          ? "PN"
          : sender_id?.includes("@g.us")
            ? "GROUP"
            : "OTHER";
      console.log(
        `[Gateway] 📩 Pesan masuk dari ${jidType}: ${sender_id} | fromMe: ${isFromMe} | panjang=${text.length}`,
      );
    }

    // COMMAND HANDLING (HANYA GATEWAY)
    if (isGateway && text.trim().startsWith("/startSentinel")) {
      const replyJid = getReplyJid(sock, msg);
      const args = text.trim().split(/\s+/);
      const rawNumber = args[1];
      const number = normalizePhoneNumber(rawNumber);

      logPair("cmd:startSentinel", {
        from: sender_id,
        replyJid,
        arg: rawNumber,
        parsed: number,
      });

      if (!number) {
        await sendGatewayText(
          {
            jid: replyJid,
            body:
              `❌ *Format nomor tidak valid.*\n\n` +
              `Gunakan format internasional tanpa tanda baca, contoh:\n` +
              `*/startSentinel 6281234567890*\n\n` +
              `Nomor harus terdiri dari 8–15 digit.`,
          },
          msg,
          "notice nomor invalid",
        );
        return;
      }

      const existingJob = pairingJobs.get(number);
      if (existingJob && existingJob.code) {
        // Kode masih berlaku — kirim ulang daripada membuat yang baru dan
        // membatalkan kode yang mungkin sudah setengah dimasukkan user.
        await sendGatewayText(
          {
            jid: replyJid,
            body:
              `🔑 *Kode tautan untuk ${number} masih berlaku:*\n\n` +
              `*${existingJob.code}*\n\n` +
              `Masukkan lewat WhatsApp → *Setelan* → *Perangkat Tertaut* → ` +
              `*Tautkan dengan Nomor Telepon*.\n\n` +
              `Kalau mau kode baru, tunggu kode ini hangus (± 3 menit).`,
          },
          msg,
          "kode ulang",
        );
        return;
      }

      try {
        // Sesi baru khusus nomor ini. Kode pairing akan diterbitkan dari sesi
        // ini (lihat handler connection.update), bukan dari sesi gateway.
        pairingJobs.set(number, {
          replyJid,
          quoted: msg,
          at: Date.now(),
          mode: "code",
          code: null,
          codeIssued: false, // dikunci true oleh issuePairingCode()
          timer: setTimeout(() => onPairingTimeout(number), PAIRING_TIMEOUT_MS),
        });

        await sendGatewayText(
          {
            jid: replyJid,
            body:
              `⏳ *Menyiapkan tautan untuk ${number}...*\n\n` +
              `Kode akan dikirim ke chat ini dalam beberapa detik.`,
          },
          msg,
          "notice menyiapkan",
        );

        await createSession(number, false);
      } catch (err) {
        console.error(`[Gateway] ❌ Gagal menyiapkan sesi ${number}:`, err.message);
        cancelPairing(number, "session-setup-failed");
        await sendGatewayText(
          {
            jid: replyJid,
            body:
              `❌ *Gagal menyiapkan tautan untuk ${number}.*\n\n` +
              `Coba lagi sebentar lagi. Kalau terus gagal, hubungi admin.`,
          },
          msg,
          "notice gagal sesi",
        );
      }
      return;
    }

    if (isGateway && text.trim().startsWith("/stopSentinel")) {
      const replyJid = getReplyJid(sock, msg);

      // Bot utama menautkan SEMUA nomor client, jadi /stopSentinel bernomor
      // menghapus nomor itu; tanpa nomor berarti hentikan seluruh layanan.
      const args = text.trim().split(/\s+/);
      const explicitNumber = args[1] ? normalizePhoneNumber(args[1]) : null;

      // 🔒 OTORISASI. Dulu SIAPA PUN yang mengirim chat ke nomor bot bisa
      // mematikan perlindungan nomor orang lain (`/stopSentinel <nomor korban>`)
      // atau me-logout bot utama (`/stopSentinel` tanpa nomor). Bagi penipu,
      // itu cara termudah mematikan pelindung sasarannya sebelum menyerang.
      //
      //   - pemilik nomor bot (pesan `fromMe` dari HP bot) boleh keduanya;
      //   - client hanya boleh menghentikan NOMORNYA SENDIRI.
      const pemilikBot = isFromMe === true;
      const angkaPeminta = String(sender_id || "").split(":")[0].split("@")[0];
      const nomorPeminta = petaLid.get(angkaPeminta) || angkaPeminta;
      const berhak = pemilikBot || (explicitNumber && nomorPeminta === explicitNumber);

      if (!berhak) {
        logMsg("STOP-DITOLAK", {
          peminta: ringkasJid(sender_id, { ...identitasSesi(sock), activeUsers }),
          target: explicitNumber || "(semua)",
        });
        await sendGatewayText(
          {
            jid: replyJid,
            body: explicitNumber
              ? `⛔ Anda hanya bisa menghentikan perlindungan untuk nomor Anda sendiri.`
              : `⛔ Perintah ini hanya untuk pengelola SENTINEL. Untuk berhenti, ketik ` +
                `*/stopSentinel <nomor Anda>*.`,
          },
          msg,
          "notice stop ditolak",
        );
        return;
      }

      if (explicitNumber) {
        activeUsers = activeUsers.filter((id) => id !== explicitNumber);
        saveActiveUsers(activeUsers);
        const jobTertunda = pairingJobs.get(explicitNumber);
        if (jobTertunda) {
          clearTimeout(jobTertunda.timer);
          pairingJobs.delete(explicitNumber);
        }
        await hentikanSesiClient(explicitNumber);

        await sendGatewayText(
          {
            jid: replyJid,
            body:
              `❌ *Perlindungan SENTINEL Dinonaktifkan untuk ${explicitNumber}.*\n\n` +
              `Perangkat tertaut SENTINEL sudah dicabut dari akun ini. Kalau masih ` +
              `terlihat di *Setelan → Perangkat Tertaut*, hapus secara manual.`,
          },
          msg,
          "konfirmasi stop",
        );
        return;
      }

      // Tanpa nomor: cabut SEMUA device tertaut dengan logout().
      console.log(
        `[Gateway] /stopSentinel tanpa nomor — mencabut semua device tertaut.`,
      );
      activeUsers = [];
      saveActiveUsers(activeUsers);
      // Batalkan semua penautan yang sedang berjalan supaya tidak ada sesi
      // client yang tertinggal setelah layanan dihentikan.
      for (const number of [...pairingJobs.keys()]) {
        cancelPairing(number, "stopSentinel-all");
      }
      // Sesi client yang SUDAH tertaut juga dicabut — tanpa ini socket mereka
      // tetap hidup dan terus membaca akun client setelah "semua dihentikan".
      for (const number of Object.keys(sessions)) {
        if (number !== GATEWAY_KEY) await hentikanSesiClient(number);
      }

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

    // THREAT DETECTION — JALUR GATEWAY SAJA. Yang sampai di sini hanyalah chat
    // ke NOMOR BOT (client yang meminta link dicek, atau konsultasi).
    // Pemantauan pasif akun client (DM dari siapa pun, dan grup) TIDAK lewat
    // sini — itu dikerjakan `tanganiPesanClient` di sesi client masing-masing.
    // Nomor yang dilaporkan adalah nomor client tertaut (dari activeUsers),
    // supaya Sentinel Core bisa merutekan alert ke pemilik yang benar.
    //
    // ============ DUA GERBANG WAJIB — JANGAN DIHAPUS ============
    //
    // BUG yang diperbaiki di sini: blok ini dulu memindai pesan dari SIAPA PUN,
    // termasuk pesan bot sendiri. Karena teks alert SENTINEL SELALU memuat URL
    // yang sedang dianalisis, bot memicu dirinya sendiri tanpa henti:
    //
    //   link masuk -> alert keluar (memuat link itu)
    //     -> alert itu pesan BOT sendiri -> dipindai lagi -> alert lagi -> ...
    //
    // Tiap putaran memanggil DeepSeek dan tool agent, jadi loop ini membakar
    // kuota LLM tanpa henti. Dan chat biasa pun memicunya kalau mengandung link.
    //
    // Gerbang 1 (isFromMe + ADA URL): pesan bot sendiri yang MEMUAT TAUTAN tidak
    // pernah dianalisis. Ini memutus loop di sumbernya.
    //
    // Kenapa syaratnya "ada URL", bukan sekadar isFromMe: self-chat (user
    // mengobrol ke nomornya sendiri) JUGA berstatus isFromMe, dan itu justru
    // jalur konsultasi yang harus dilayani — lihat cabang teks di bawah. Yang
    // berbahaya hanyalah pesan bot yang memuat URL, karena teks alert SENTINEL
    // selalu memuat URL yang dianalisis.
    //
    // ⚠️  KOREKSI — ASUMSI DI ATAS SALAH, dan ini pernah jadi bug nyata.
    //
    // Dulu di sini tertulis: "pesan bot TANPA url tidak mungkin memicu loop,
    // karena cabang teks hanya mengirim ke /webhook/chat, bukan membuat alert
    // baru." Kalimat itu benar soal ALERT, tapi keliru soal CHAT.
    //
    // Balasan konsultasi bot memang tidak memuat URL — jadi ia lolos Gerbang 1,
    // lolos juga Gerbang 2 (id-nya selalu baru), lalu diproses /webhook/chat,
    // AI menjawab lagi, balasan itu masuk lagi sebagai isFromMe, dan seterusnya:
    //
    //   bot balas -> balasan itu isFromMe -> diproses -> bot balas lagi -> ...
    //
    // Hasilnya persis yang terlihat di chat: bot mengobrol dengan dirinya
    // sendiri ("Sepertinya ada pantulan pesan berulang..."), sampai rate limit
    // chat_guard yang menahannya. Rate limit hanya MENGHAMBAT, tidak memutus.
    //
    // Karena itu pemutusnya ada di cabang teks bawah: hanya !isFromMe yang
    // boleh masuk ke /webhook/chat. Jangan dilonggarkan lagi.
    //
    // ============================================================
    // GERBANG 0 — HANYA CHAT DENGAN BOT. INI YANG PALING PENTING.
    // ============================================================
    //
    // Bug nyata yang diperbaiki di sini, dan ini yang paling parah dari semua
    // yang pernah ada di berkas ini:
    //
    // Bot ini sebelumnya meneruskan SETIAP pesan yang masuk ke nomornya, dari
    // siapa pun, ke Sentinel Core. Akibatnya percakapan PRIBADI client dengan
    // orang lain ikut diproses — pesan temannya DAN pesan client sendiri,
    // semuanya dilabeli nomor client. Core memanggil LLM dengan teks itu, bot
    // membalas ke chat pribadi tersebut, dan lawan bicaranya melihat balasan
    // yang seolah-olah datang dari client.
    //
    // Bukti dari log server:
    //   [Chat] Memproses balasan dari 6281236405859: "Harus meluangkan waktu untuk nlp ni..."
    //   [Chat] Memproses balasan dari 6281236405859: "oalah..."
    //
    // Nomor client = benefactor (pemilik nomor yang menautkan bot). Hanya
    // balasan dari benefactor yang boleh dilayani. Teks di luar itu BUKAN
    // urusan bot, sekalipun tampak seperti percakapan wajar.
    const selfJidAwal = jidNormalizedUser(sock.user.id);

    // Chat dengan nomor bot sendiri: di HP muncul sebagai "Message yourself",
    // di protokol berstatus isFromMe. Hubungi lewat nomor bot -> ini sah.
    //
    // Disamakan lewat ANGKA, bukan string JID: logger/Baileys bisa memakai
    // bentuk yang berbeda (`@lid` vs `@s.whatsapp.net`) untuk orang yang sama,
    // dan perbandingan string mentah akan menolak chat yang sah.
    //
    // 🔴 MEMBANDINGKAN NOMOR SAJA TIDAK CUKUP, dan ini penyebab sebenarnya dari
    // "chatbot tidak menjawab" pada session client:
    //
    //   angkaBot  = 6287764286090        <- dari creds.me.id, berbentuk NOMOR
    //   sender_id = 137932975431824      <- LID, TIDAK memuat satu pun digit
    //                                       nomor telepon di dalamnya
    //
    // Keduanya tidak akan pernah sama, jadi self-chat client selalu ditolak.
    // `pesanKeBotSendiri()` juga memeriksa LID sesi ini dan terjemahan
    // nomornya — lihat penjelasan lengkap di fungsinya.
    const chatDenganBot = pesanKeBotSendiri(sock, sender_id);

    // Chat pribadi: hanya jika LAWAN BICARA-nya adalah pemilik nomor yang
    // tertaut. "Benefactor" = nomor yang menautkan perangkat ini.
    //
    // Kenapa sender_id / participant menerima DUA bentuk: WhatsApp memigrasi
    // sebagian akun ke LID (`<id>@lid`) alih-alih nomor telepon. Jadi nomor
    // client bisa muncul sebagai `6281236405859`, `6281236405859@s.whatsapp.net`,
    // atau `136747530891451@lid`. Ketiganya harus dikenali sebagai satu orang.
    const jidLawan = msg.key.participant || sender_id;
    const angkaLawan = (jidLawan || "").split("@")[0].split(":")[0];

    // ⚠️  JANGAN tambahkan syarat "angkaLawan === sessionKey" di sini.
    //
    // `sessionKey` adalah kunci SESI, bukan verifikasi identitas. Pada bot
    // utama ia berisi literal "gateway" (lihat createSession(GATEWAY_KEY, true)),
    // dan pada sesi client ia berisi nomor itu sendiri — sehingga syarat itu
    // TIDAK PERNAH memblokir siapa pun, hanya menambah satu jalan lolos.
    // Uji sempat membuktikan bahayanya: nomor yang kebetulan sama dengan
    // sessionKey ikut LOLOS walau ia bukan client tertaut.
    //
    // Yang menentukan keanggotaan hanyalah daftar client tertaut.
    //
    // 🔴 PEMETAAN LID DIPAKAI DI SINI, dan tanpa itu baris ini adalah bug besar.
    //
    // WhatsApp memigrasi sebagian akun ke LID, dan LID **tidak memuat satu pun
    // digit nomor telepon**. Client `6281236405859` muncul di protokol sebagai
    // `136747530891451@lid`. Dua syarat di bawah sama-sama mustahil terpenuhi
    // untuk bentuk itu:
    //
    //   angkaLawan === "6281236405859"      -> "136747530891451" !== itu
    //   jidLawan.includes("6281236405859")  -> tidak ada nomor telepon di LID
    //
    // Akibatnya CLIENT SENDIRI ditolak sebagai orang asing dan tidak pernah
    // dilayani. `petaLid` (lihat muatPetaLid) membangun terjemahannya dari
    // `creds.me.lid` tiap sesi yang sudah tersimpan di disk.
    //
    // Bentuk `:NN` sesekali ikut terbawa di participant (nomor device); ia
    // dibuang sebelum dipetakan, karena lid di creds disimpan tanpa device.
    //
    // Bentuk ber-device (`136747530891451:45@lid`) muncul di creds.json, dan
    // `msg.key.participant` bisa membawa bentuk yang sama. Karena itu
    // perbandingan dilakukan pada ANGKA-nya saja, bukan string JID penuh —
    // persis alasan yang sama dengan kenapa `chatDenganBot` memakai angka.
    const jidLawanTanpaDevice = String(jidLawan || "").split(":")[0];
    const angkaLidLawan = jidLawanTanpaDevice.split("@")[0];

    // ⚠️  `petaLid` MENERJEMAHKAN. IA TIDAK MENENTUKAN SIAPA YANG TERTAUT.
    //
    // Versi sebelumnya menjadikan peta ini sebagai penentu keanggotaan
    // (`Boolean(nomorDariLid) || [...petaLid.keys()].some(...)`). Itu keliru,
    // dan keliru dengan cara yang paling berbahaya: SENYAP lalu MEMBUKA.
    //
    // Kenapa: `muatPetaLid` membaca SEMUA folder sesi yang ada di disk — di
    // laptop pengembang peta ini berisi 3255 entri, dari sesi-sesi yang sudah
    // lama tidak dipakai. Jadi begitu peta dijadikan penentu, syarat "lawan
    // bicara adalah client tertaut" berubah artinya menjadi "lawan bicara
    // pernah lewat di sesi mana pun" — dan bot memproses pesan dari nomor yang
    // tidak pernah dipasangkan sama sekali.
    //
    // Yang benar, dan sesuai keputusan pemilik proyek:
    //
    //   keanggotaan  -> `activeUsers` SAJA. Diisi `/startSentinel`, dihapus
    //                   `/stopSentinel`. Itu satu-satunya daftar client tertaut.
    //   penerjemahan -> `petaLid`. Menjawab "LID ini nomor berapa", tidak
    //                   pernah menjawab "nomor ini boleh dilayani atau tidak".
    //
    // Jadi alurnya: terjemahkan LID lawan bicara ke nomor lewat peta, LALU
    // tanyakan ke `activeUsers` apakah nomor itu tertaut. Peta membuka pintu
    // untuk membaca identitas; daftar client yang memutuskan pintunya dibuka.
    //
    // Efeknya untuk kasus yang memang diinginkan: nomor asing mana pun yang
    // mengirim ke client tertaut TETAP diproses (pemilik proyek: "orang lain
    // ngirim ke client"), karena yang dinilai adalah nomor YANG MENERIMA,
    // bukan pengirimnya.
    // ⚠️  KUNCI PETA ADALAH ANGKA POLOS, BUKAN JID.
    //
    // `jidLawanTanpaDevice` hanya membuang `:device`, jadi untuk lawan bicara
    // berbentuk LID ia masih berisi `"136747530891451@lid"` — sementara
    // `muatPetaLid` menyimpan kuncinya sebagai `"136747530891451"` (lihat
    // `.replace(/\D/g, "")` di sana). `petaLid.get()` dengan JID utuh karena itu
    // SELALU meleset, dan seluruh terjemahan LID mati tanpa error apa pun.
    //
    // Ini bug yang sama yang sudah dua kali muncul di berkas ini, dalam bentuk
    // berbeda: `split(":")` tidak cukup kalau ada `@` yang belum dibuang.
    const nomorDariLid =
      petaLid.get(jidLawanTanpaDevice) || petaLid.get(angkaLidLawan) || null;

    // ⚠️  JANGAN pakai `angkaLawan || nomorDariLid`.
    //
    // Untuk lawan bicara berbentuk LID, `angkaLawan` TIDAK kosong — ia berisi
    // LID-nya sendiri (`"136747530891451"`), karena `angkaLawan` hanya membuang
    // `@...` dan `:...`, bukan LID-nya. Jadi `||` tidak pernah jatuh ke
    // `nomorDariLid`, dan LID itu dibandingkan langsung dengan nomor telepon
    // client — tidak akan pernah sama, dan client tertaut ditolak.
    //
    // Bentuk kegagalannya sama persis dengan dua bug LID sebelumnya di berkas
    // ini: kode tampak benar, tidak ada error, dan yang terlihat hanya bot yang
    // diam. Karena itu kedua kandidat diperiksa TERPISAH, tidak dipilih dengan
    // `||` — kalau salah satu cocok, itu cukup.
    const cocokNomorClient = activeUsers.some((u) => {
      const angkaU = String(u).replace(/\D/g, "");
      if (!angkaU) return false;
      return (
        angkaLawan === angkaU ||
        nomorDariLid === angkaU ||
        jidLawan.includes(angkaU)
      );
    });

    // Grup: DIBACA, TIDAK PERNAH DIBALAS.
    //
    // Dulu baris ini langsung menolak. Itu membuang sumber sinyal terpenting
    // yang dimiliki client: grup adalah tempat penipuan paling sering masuk,
    // dan justru di sanalah bot paling berguna. Link dan berkas berbahaya yang
    // beredar di grup sekarang tetap dianalisis dan alertnya tetap dikirim —
    // ke DM client, bukan ke grup.
    //
    // Yang tetap dilarang, dan tidak boleh dilonggarkan: bot TIDAK PERNAH
    // mengirim pesan apa pun ke grup.
    //
    // Kenapa: bot bukan anggota grup, ia hanya ikut membaca lewat akun client.
    // Membalas berarti bicara di depan semua orang dengan identitas client —
    // mempermalukan pemilik akun dan membocorkan bahwa nomornya dipantau.
    // Pertahanannya berlapis, bukan satu syarat:
    //   1. `prosesGrup` hanya boleh sampai POST ke Core, tidak pernah ke
    //      /webhook/chat (lihat gerbang `!diGrup` di cabang konsultasi).
    //   2. POST ke Core mengirim `sender_id = reportTarget` — nomor client —
    //      sehingga balasan Core selalu pergi ke DM client, bukan ke grup.
    //   3. `dariGrup` di bawah tetap memaksa jalur konsultasi ditutup.
    const dariGrup = sender_id.endsWith("@g.us");

    // Pesan yang dikirim DARI nomor bot ke nomor lain (bukan self-chat).
    // Ini adalah balasan bot sendiri, atau pesan yang dikirim client dari
    // perangkat lain. Keduanya bukan konsultasi masuk.
    //
    // ⚠️  GRUP DIKECUALIKAN — dan ini pernah lolos dari analisis.
    //
    // Pesan di grup SELALU berstatus `fromMe` saat dilihat dari akun client:
    // yang mengirim adalah perangkat client itu sendiri, sama seperti mengirim
    // DM. Tanpa pengecualian ini, seluruh isi grup dibuang sebagai "pesan
    // keluar" sebelum sempat diperiksa — jadi membuka grup untuk dibaca tidak
    // akan menghasilkan apa pun, dan kita akan menyimpulkan lagi bahwa
    // masalahnya ada di tempat lain.
    //
    // Balasan bot sendiri TIDAK bisa menyusup lewat celah ini: teks alert
    // SENTINEL selalu dikirim ke nomor client sebagai DM (`@s.whatsapp.net`),
    // tidak pernah ke `@g.us`. Dan kalau bot sampai mengirim ke grup, yang
    // menangkapnya adalah larangan mengirim di `/api/send-message` — bukan
    // gerbang ini.
    const keluarKeOrangLain =
      isFromMe === true && !chatDenganBot && !dariGrup;

    // Grup bukan chat dengan bot, jadi `chatDenganBot` tidak pernah berlaku
    // untuknya. Ia lolos lewat `prosesGrup`, dengan kewenangan yang lebih
    // sempit: boleh diproses, tidak boleh dibalas.
    //
    // Sudah cukupkah "ada client tertaut" sebagai syarat? Ya, dan itu memang
    // syarat yang tepat: `sender_id` grup hanya sampai ke bot kalau AKUN
    // CLIENT ada di grup itu. Bot tidak pernah jadi anggota grup mana pun, jadi
    // grup yang pesannya diterima bot PASTI berisi client tertaut. Kalau tidak
    // ada client tertaut sama sekali, tidak ada tujuan alert yang sah.
    const prosesGrup = dariGrup && activeUsers.length > 0;

    // Self-chat (`chatDenganBot`) LOLOS lebih dulu.
    //
    // Tanpa pengecualian ini, self-chat SELALU tertolak: lawan bicaranya
    // adalah nomor bot, dan nomor bot tidak pernah ada di activeUsers.
    // Uji sempat menangkapnya.
    // ─── Jalur "SURUH PAIRING" ───────────────────────────────────────────
    //
    // Keputusan pemilik proyek: "kalo belum pairing, suruh pairing, kalo g
    // pairing g akan di serve."
    //
    // Yang dimaksud adalah nomor TUJUAN pesan (lawan bicara) yang belum
    // tertaut. Pesannya sendiri datang dari ORANG LAIN — jadi yang perlu
    // dipasangkan adalah pemilik nomor tujuan, bukan pengirimnya.
    //
    // Ini satu-satunya tempat bot mengirim pesan ke nomor yang BUKAN client
    // tertaut, dan itu memang tujuannya: memberi tahu cara mendaftar. Isinya
    // ajakan pairing, BUKAN hasil pemindaian — tidak ada analisis apa pun yang
    // bocor ke orang yang belum mendaftar, dan pesannya tidak memuat link.
    //
    // Kenapa diletakkan SEBELUM `bukanChatDenganBot` dan bukan di dalam
    // cabang penolakan: penolakan di bawah `return` lebih dulu, jadi tidak ada
    // jalan masuk ke sana. Menaruhnya setelah `logMsg("DITOLAK")` berarti
    // pesannya tidak pernah terkirim.
    //
    // Syaratnya sengaja ketat supaya tidak salah tembak:
    //   - `interaksiKeNomorSendiri`  : pengirim LAH yang belum tertaut, dan ia
    //                                  menghubungi nomor bot — bukan orang
    //                                  ketiga yang cuma kebetulan lewat.
    //   - `!cocokNomorClient`        : lawan bicaranya memang belum tertaut.
    //   - bukan grup                 : bot tidak pernah menulis ke grup.
    //   - ada teks                   : tidak membalas stiker/media kosong.
    //   - `activeUsers.length`       : kalau belum ada satu pun client, ini
    //                                  bot yang belum siap — jangan berjanji.
    // ⚠️  `cocokNomorClient` TIDAK DIPAKAI DI SINI — dan bukan karena lupa.
    //
    // Saat orang asing menghubungi nomor bot, `jidLawan` adalah NOMOR BOT, dan
    // nomor bot SELALU ada di `petaLid` (dari `creds.me.lid`). Jadi
    // `cocokNomorClient` bernilai true — dan gerbang `!cocokNomorClient` yang
    // saya pasang di sini menolak justru kasus yang paling harus dilayani.
    // Uji menangkapnya, bukan pembacaan kode.
    //
    // Yang perlu ditanyakan di sini bukan "apakah lawan bicara client tertaut",
    // melainkan "apakah percakapan ini dengan BOT, bukan dengan client lain".
    // Untuk itu yang benar adalah `!nomorDariLid` — apakah lawan bicaranya
    // terpetakan ke nomor CLIENT mana pun. Nomor bot terpetakan ke dirinya
    // sendiri (6287764286090), yang tidak pernah ada di `activeUsers`, jadi
    // client sungguhan tetap dikenali lewat pemeriksaan yang sama.
    //
    // Hasilnya: percakapan bot<->client tetap tidak memicu (client ada di
    // activeUsers), dan percakapan bot<->orang-asing memicu.
    const lawanBicaraClientTertaut =
      Boolean(nomorDariLid) &&
      activeUsers.some((u) => String(u).replace(/\D/g, "") === nomorDariLid);

    const interaksiKeNomorSendiri =
      isFromMe === true && !dariGrup && !chatDenganBot;

    const suruhPairing =
      isGateway &&
      interaksiKeNomorSendiri &&
      !lawanBicaraClientTertaut &&
      activeUsers.length > 0 &&
      Boolean(text.trim());

    if (suruhPairing) {
      const replyJid = getReplyJid(sock, msg);
      const nomorDitawarkan =
        nomorDariLid || (angkaLawan && angkaLawan.length >= 8 ? angkaLawan : null);

      logMsg("SURUH-PAIRING", {
        dari: ringkasJid(sender_id, { ...identitasSesi(sock), activeUsers }),
        ke: ringkasJid(jidLawan, { ...identitasSesi(sock), activeUsers }),
        nomorDitawarkan: nomorDitawarkan || "(tidak diketahui)",
      });

      try {
        await sendGatewayText(
          {
            jid: replyJid,
            body:
              `👋 *SENTINEL*\n\n` +
              `Nomor ini belum terdaftar, jadi pesan Anda belum bisa ` +
              `dipindai — dan kami tidak memproses pesan dari nomor yang ` +
              `belum mendaftar.\n\n` +
              (nomorDitawarkan
                ? `Untuk mengaktifkan perlindungan pada nomor ini, ketik:\n\n` +
                  `*/startSentinel ${nomorDitawarkan}*\n\n`
                : `Untuk mendaftar, kirim perintah */startSentinel* ` +
                  `diikuti nomor Anda, contoh:\n\n` +
                  `*/startSentinel 6281234567890*\n\n`) +
              `Setelah itu Anda akan menerima kode tautan untuk dimasukkan ` +
              `lewat *Setelan → Perangkat Tertaut*.\n\n` +
              `_Pesan ini hanya dikirim sekali untuk nomor yang belum terdaftar._`,
          },
          msg,
          "notice suruh pairing",
        );
      } catch (err) {
        // Gagal mengirim ajakan BUKAN kegagalan pemrosesan — jangan sampai
        // mematikan handler pesan untuk sesi ini.
        console.error(
          `[Gateway] Gagal mengirim ajakan pairing ke ${replyJid}:`,
          err.message,
        );
      }
      return;
    }

    const bukanChatDenganBot =
      !chatDenganBot &&
      !prosesGrup &&
      (keluarKeOrangLain || !cocokNomorClient);

    const alasanTolak = keluarKeOrangLain
      ? "pesan keluar (isFromMe) ke nomor lain"
      : dariGrup
        ? activeUsers.length > 0
          ? "pesan grup (tidak dibalas)"
          : "pesan grup tapi tidak ada client tertaut — tidak ada tujuan alert"
        : !cocokNomorClient
          ? "lawan bicara bukan nomor client tertaut"
          : "";

    if (bukanChatDenganBot) {
      // Diringkas: satu baris per pesan, TANPA isi pesan. Log yang memuat isi
      // percakapan pribadi hanya memindahkan kebocoran dari LLM ke berkas log.
      //
      // ⚠️  TAPI "tanpa isi pesan" BUKAN "tanpa konteks". Versi sebelumnya
      // hanya menulis `lawan: <angka>`, dan angka itu tidak bisa dibaca: kita
      // tidak tahu apakah lawannya nomor bot, nomor client, atau orang asing.
      // Akibatnya kita sempat menyimpulkan masalahnya pairing, padahal Gerbang
      // 0 sedang menolak pesan yang seharusnya lolos. Sekarang dari=/ke=
      // ditulis lengkap dengan JENISNYA, dan isi pesan tetap tidak pernah
      // ditulis.
      logMsg("DITOLAK", {
        sebab: alasanTolak || "tidak diketahui",
        sesi: sessionKey,
        peran: isGateway ? "gateway" : "client",
        dari: ringkasJid(sender_id, { ...identitasSesi(sock), activeUsers }),
        ke: ringkasJid(jidLawan, { ...identitasSesi(sock), activeUsers }),
        fromMe: isFromMe,
      });
      return;
    }
    // ============================================================
    // Lulus Gerbang 0: ini pasti chat antara client dan bot.
    // ============================================================
    //
    // Dicatat juga. Tanpa baris ini, "pesan ditolak" dan "pesan lolos tapi
    // tidak menghasilkan apa-apa" terlihat sama saja di log — dua keadaan
    // yang sangat berbeda dan butuh penanganan berbeda.
    logMsg("LOLOS", {
      sesi: sessionKey,
      peran: isGateway ? "gateway" : "client",
      dari: ringkasJid(sender_id, { ...identitasSesi(sock), activeUsers }),
      ke: ringkasJid(jidLawan, { ...identitasSesi(sock), activeUsers }),
      fromMe: isFromMe,
      adaTeks: text.trim() ? "ya" : "tidak",
    });

    const adaUrl = extractUrls(text).length > 0;
    const lampiranGateway = ambilLampiran(isi);
    const adaDokumen = Boolean(lampiranGateway);
    const pesanDariBot = isFromMe === true && (adaUrl || adaDokumen);

    // Gerbang 2 (dedup msg_id): satu pesan hanya dianalisis SEKALI. Ini sabuk
    // pengaman kedua kalau Gerbang 1 jebol — misalnya Baileys memancarkan
    // ulang event yang sama saat reconnect. Tanpa ini, satu pesan bisa diproses
    // berkali-kali dan tiap kali mengirim alert baru.
    const idPesan = msg.key?.id || null;
    const kunci = kunciDedup(sessionKey, idPesan);
    const sudahDianalisis = kunci ? pesanTeranalisis.has(kunci) : false;

    if (pesanDariBot) {
      // Sengaja tidak dicatat sebagai log biasa — kalau tidak, setiap alert
      // yang terkirim akan menghasilkan satu baris log tambahan di sini.
      void 0;
    } else if (sudahDianalisis) {
      console.log(
        `[Gateway] ⏭️  Pesan ${idPesan} sudah pernah dianalisis — dilewati (anti-loop).`,
      );
    } else {
      // Tandai SEBELUM memproses, bukan sesudah. Kalau ditandai sesudah, dua
      // event untuk id yang sama yang datang beruntun bisa lolos keduanya.
      // Dilepas lagi kalau Core gagal menerima (lihat catch di bawah).
      tandaiTeranalisis(kunci);

      let urls = extractUrls(text);
      let file_path = null;
      let lampiran_dilewati = null;

      if (lampiranGateway) {
        const unduhan = await unduhKeKarantina(
          lampiranGateway.media, sessionKey, lampiranGateway.jenis,
        );
        file_path = unduhan.path;
        lampiran_dilewati = unduhan.dilewati || null;
      }

      if (urls.length > 0 || file_path || lampiran_dilewati) {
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

          // Tujuan alert = NOMOR CLIENT yang mengirim link ini ke bot untuk
          // dicek — BUKAN `sessionKey` (di sesi ini isinya literal "gateway",
          // dan Core memakai `sender_id` sebagai tujuan kirim).
          //
          // Urutan: identitas yang dikenali PERSIS dulu (terjemahan LID, lalu
          // nomor telepon lawan bicara), baru "hanya satu client tertaut".
          // Versi lama memakai `activeUsers.find(u => sender_id.includes(u))`
          // sehingga hasilnya bergantung pada urutan daftar dan gagal untuk LID.
          //
          // Grup TIDAK dilayani di sesi gateway: bot bukan anggota grup client,
          // dan pesan grup milik client sudah dipantau oleh sesi client-nya
          // sendiri (tanganiPesanClient). Grup yang menambahkan bot secara
          // sengaja tidak punya pemilik perlindungan yang jelas.
          const angkaAktif = activeUsers.map((u) => String(u).replace(/\D/g, ""));
          let reportTarget = null;
          if (!dariGrup) {
            if (nomorDariLid && angkaAktif.includes(nomorDariLid)) {
              reportTarget = nomorDariLid;
            } else if (angkaAktif.includes(angkaLawan)) {
              reportTarget = angkaLawan;
            } else if (chatDenganBot && angkaAktif.length === 1) {
              // Self-chat nomor bot: hanya tidak ambigu kalau client cuma satu.
              reportTarget = angkaAktif[0];
            }
          }

          if (!reportTarget) {
            console.warn(
              `[${sessionKey}] ⚠️  Link/file terdeteksi dari ${senderName}, ` +
                `TAPI tujuan alert tidak dapat ditentukan ` +
                `(${dariGrup ? "pesan grup di sesi gateway" : `client tertaut: ${activeUsers.length}`}). ` +
                `Tidak dikirim ke Core.`,
            );
            pesanTeranalisis.delete(kunci);
            if (file_path) fs.rm(file_path, { force: true }, () => {});
          } else {
            console.log(
              `[${sessionKey}] Terdeteksi link/file dari: ${senderName} ` +
                `(laporan untuk ${reportTarget})`,
            );

            await axios.post(
              SENTINEL_API_URL,
              {
                sender_id: reportTarget,
                platform: "whatsapp",
                urls: urls,
                file_path: file_path,
                original_sender: senderName,
                original_message: text,
                msg_id: idPesan,
                lampiran_dilewati,
                // Client sendiri mengirim link ini ke bot untuk dicek, jadi
                // hasil SAFE pun harus dijawab. Pemantauan pasif
                // (tanganiPesanClient) TIDAK mengirim flag ini: di sana SAFE
                // tetap senyap supaya client tidak dibanjiri pesan "aman".
                diminta_user: true,
              },
              { headers: { "X-API-Key": CORE_API_KEY }, timeout: 15000 },
            );
          }
        } catch (err) {
          // Core tidak menerima pekerjaan ini: jangan tandai selesai.
          pesanTeranalisis.delete(kunci);
          if (file_path) fs.rm(file_path, { force: true }, () => {});
          console.error(
            `[${sessionKey}] Error post ke Sentinel Core:`,
            err.message,
          );
        }
      } else if (text.trim()) {
        // [P3] KONSULTASI — user mengobrol balik, mis. "saya kepencet linknya".
        //
        // HANYA pesan MASUK (!isFromMe) yang dilayani. Ini pemutus loop, bukan
        // sekadar kerapian.
        //
        // Kenapa: balasan bot SELALU berstatus isFromMe. Kalau ia boleh masuk
        // ke sini, setiap balasan melahirkan balasan berikutnya tanpa henti —
        // lihat penjelasan panjang di Gerbang 1 atas. Bot akan terlihat
        // mengobrol dengan dirinya sendiri.
        //
        // Yang kita lepas: jalur self-chat (user mengobrol ke nomornya
        // sendiri). Itu jalur yang DIHAPUS, karena secara sinyal ia tidak bisa
        // dibedakan dari pesan bot sendiri — keduanya isFromMe pada JID yang
        // sama. Memilih keselamatan loop daripada satu jalur masuk tambahan.
        //
        // Yang tetap jalan, dan itu yang sebenarnya dibutuhkan: client membalas
        // ALERT dari HP-nya (chat dengan nomor bot -> !isFromMe). Justru itu
        // momen paling berguna — user baru kena dan sedang bertanya.
        const selfJid = jidNormalizedUser(sock.user.id);
        const isSelfChat = isFromMe && sender_id === selfJid;
        const dariBot = isFromMe === true;

        // ⛔ GRUP TIDAK PERNAH MASUK KE SINI. Ini gerbang kedua setelah
        // `prosesGrup`, dan sengaja dibuat berlapis.
        //
        // /webhook/chat membalas lewat /api/send-message, yang mengirim ke
        // NOMOR CLIENT — jadi secara teknis balasannya tidak akan mendarat di
        // grup. Tapi membiarkan pesan grup masuk ke sini tetap salah:
        // percakapan grup bukan percakapan dengan bot, dan jawaban AI atas
        // obrolan orang lain akan muncul sebagai DM tak diminta dari nomor
        // client. Lebih baik tidak ada balasan sama sekali.
        const diGrup = dariGrup;
        // (Dulu di sini `ingatanGrup` diisi oleh setiap obrolan teks grup, dan
        // itu menahan pemindaian link di grup yang sama selama 30 detik. Sudah
        // dihapus — lihat komentar di `pesanTeranalisis`.)

        // sender_id yang dikirim ke Core adalah TUJUAN BALASAN (Core memakainya
        // di send_alert_to_user), jadi harus nomor client — bukan JID bot
        // sendiri. Kalau tidak ada client tertaut, tidak ada yang bisa dibalas.
        //
        // 🔴 BUG YANG DIPERBAIKI DI SINI — dan ini yang membuat chatbot terlihat
        // mati total sesudah penautan berhasil.
        //
        //   sender_id = 136747530891451@lid        <- client 5859, bentuk LID
        //   activeUsers = ["6281236405859", ...]
        //   sender_id.includes("6281236405859") = false
        //
        // LID tidak memuat satu pun digit nomor telepon, jadi pencocokan dengan
        // `includes` SELALU gagal untuk client yang sudah dimigrasi. chatTarget
        // menjadi null, cabang konsultasi menulis peringatan, dan TIDAK ADA
        // permintaan balasan yang dikirim ke Core.
        //
        // Gejalanya di chat: `LOLOS` tercetak (pesannya memang diterima), lalu
        // senyap total — tidak ada balasan, tidak ada error. Persis yang
        // dilaporkan: "masih no resp".
        //
        // Ini kemunculan KETIGA dari bug LID yang sama di berkas ini
        // (cocokNomorClient, pesanKeBotSendiri, dan di sini). Karena itu
        // pencocokannya sekarang memakai `petaLid` — terjemahan yang sama yang
        // dipakai dua tempat lain — bukan `includes` mentah.
        //
        // ⚠️  TIDAK ADA fallback "kalau ragu pakai activeUsers[0]". Menebak di
        // sini berarti mengirim balasan konsultasi satu orang ke nomor orang
        // lain. Lebih baik tetap senyap dan tercatat di log.
        // ⚠️  `split(":")` SAJA TIDAK CUKUP — dan ini sempat membuat perbaikan
        // di atas tidak berbuat apa-apa.
        //
        //   sender_id = "136747530891451@lid"
        //   split(":")[0] = "136747530891451@lid"   <- TANDA @lid MASIH MENEMPEL
        //
        // `jidLawanTanpaDevice` hanya membuang bagian device (`:45`), bukan
        // domain (`@lid`). Padahal kunci di `petaLid` disimpan TANPA domain —
        // dibangun dari `creds.me.lid` yang sudah di-`split("@")`.
        //
        // Jadi pencariannya selalu meleset walau LID-nya ADA di peta: kuncinya
        // "136747530891451@lid", sedangkan yang tersimpan "136747530891451".
        // Gejalanya identik dengan bug aslinya — senyap, tanpa error.
        //
        // Karena itu domainnya dibuang lebih dulu, persis seperti waktu kunci
        // itu dibuat. Kalau cara membuat kunci berubah, baris ini harus ikut.
        const angkaLidLawan = jidLawanTanpaDevice.split("@")[0];
        let chatTarget = null;
        const nomorDariLidLawan = petaLid.get(angkaLidLawan) || null;

        if (nomorDariLidLawan) {
          // Jalur paling andal: LID-nya dikenali langsung. Tidak perlu menebak
          // berapa client yang tertaut.
          chatTarget = nomorDariLidLawan;
        } else if (activeUsers.length === 1) {
          // Tanpa terjemahan LID, "hanya satu client tertaut" adalah satu-satunya
          // keadaan yang tidak ambigu: apa pun pengirimnya, hanya ada satu nomor
          // yang mungkin. Ini juga yang membuat self-chat tetap bekerja untuk
          // client yang pemetaan LID-nya belum ada di disk.
          chatTarget = activeUsers[0];
        } else if (activeUsers.length > 1) {
          chatTarget = activeUsers.find((u) => u && sender_id.includes(u)) || null;
        }

        if (dariBot) {
          // Satu baris saja, dan tanpa emoji peringatan — kalau tidak, tiap
          // balasan konsultasi menghasilkan log tambahan di sini.
          console.log(
            `[${sessionKey}] ⏭️  Pesan keluar (isFromMe) dilewati — bukan konsultasi masuk.`,
          );
        } else if (diGrup) {
          // ⚠️  TIDAK boleh memakai `senderName` di sini. Variabel itu
          // dideklarasikan dengan `let` DI DALAM cabang "ada url/file" di atas,
          // jadi di cabang ini ia tidak ada sama sekali — dan karena `let`
          // adalah deklarasi blok, memakainya melempar ReferenceError, bukan
          // `undefined`.
          //
          // Ini pernah jadi crash nyata: setiap pesan TEKS di grup (tanpa
          // link/file) mematikan handler `messages.upsert` untuk sesi itu,
          // sehingga pesan-pesan berikutnya tidak diproses sama sekali sampai
          // bot di-restart. Yang membuatnya berbahaya: penyebabnya pesan grup
          // biasa, jadi crash-nya tampak seperti "bot kadang mati sendiri".
          //
          // Yang dipakai di sini hanya hal yang PASTI ada: JID grup dan
          // pengirimnya. Nama grup butuh panggilan jaringan, dan itu tidak
          // sebanding nilainya untuk sebuah baris log.
          console.log(
            `[${sessionKey}] 🔇 Pesan teks di grup ${sender_id} dari ` +
              `${
                msg.key?.participant
                  ? ringkasJid(msg.key.participant, {
                      ...identitasSesi(sock),
                      activeUsers,
                    })
                  : "pengirim tidak diketahui"
              } dilewati untuk konsultasi — bot tidak pernah membalas ke grup.`,
          );
        } else if (!chatTarget) {
          console.warn(
            `[${sessionKey}] ⚠️  Pesan teks masuk tapi tidak ada client ` +
              `tertaut — konsultasi dilewati (balasannya tidak akan sampai ` +
              `ke siapa pun).`,
          );
        } else {
          try {
            console.log(
              `[${sessionKey}] 💬 Konsultasi dari ${isSelfChat ? "Self-Chat" : sender_id} ` +
                `-> dibalas ke ${chatTarget}...`,
            );
            await axios.post(
              "http://127.0.0.1:8000/webhook/chat",
              {
                sender_id: chatTarget,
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
    // } <- penutup Gerbang 1/2 di atas sudah menutup blok THREAT DETECTION
  }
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

    // Alert dikirim dari sesi BOT UTAMA ke nomor client, jadi yang muncul di HP
    // client adalah chat dengan bot utama SENTINEL — bukan "Message yourself".
    // Ini disengaja: chat dengan bot selalu terlihat di daftar chat, sedangkan
    // self-chat tersembunyi sampai client membukanya sendiri. Kalau `number`
    // sudah berupa JID, pakai apa adanya.
    const targetJid = number.includes("@")
      ? number
      : `${number.replace(/\D/g, "")}@s.whatsapp.net`;

    // Penjaga terakhir sebelum benar-benar terkirim. Sampai di sini berarti
    // ada jalur di Sentinel Core yang mengirim dengan tujuan JID grup — dan
    // itu tidak boleh pernah terjadi. Kegagalannya harus TERLIHAT (500 +
    // baris log), bukan diabaikan diam-diam: kalau ini pernah terpicu, ada
    // yang perlu diperbaiki di pemanggilnya.
    if (targetJid.endsWith("@g.us")) {
      console.error(
        `[API] ⛔ DIBLOKIR: permintaan kirim ke GRUP ${targetJid}. ` +
          `Alert SENTINEL hanya boleh dikirim ke nomor client.`,
      );
      return res.status(400).send({
        error: "Pengiriman ke grup tidak diizinkan — alert hanya lewat DM client",
      });
    }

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

/**
 * Hidupkan kembali sesi setiap client aktif dari kredensial yang tersimpan.
 *
 * ==================== KENAPA INI HARUS ADA ====================
 *
 * Pemantauan pasif hanya berjalan lewat socket MILIK CLIENT — bot utama tidak
 * pernah melihat DM atau grup client. Dulu startup hanya membuat sesi gateway,
 * jadi setiap restart/deploy/crash mematikan seluruh pemantauan secara
 * senyap: chatbot tetap menjawab, HP client tetap menampilkan perangkat
 * tertaut, tapi tidak ada satu pun link yang dipindai.
 *
 * Dijeda beberapa detik per sesi: membuka banyak koneksi sekaligus dari IP
 * yang sama memancing 428/429 dari WhatsApp.
 */
const JEDA_PEMULIHAN_MS = 3000;

function pulihkanSesiClient() {
  let urutan = 0;
  for (const nomor of activeUsers) {
    const credsPath = path.join(__dirname, `auth_info_baileys_${nomor}`, "creds.json");
    let tertaut = false;
    try {
      tertaut = Boolean(JSON.parse(fs.readFileSync(credsPath, "utf8"))?.me?.id);
    } catch (e) {}

    if (!tertaut) {
      // Tidak dihapus dari activeUsers secara otomatis: kredensial yang
      // hilang bisa karena disk/permission, bukan karena client berhenti.
      // Tapi harus TERLIHAT — ini client yang mengira dirinya terlindungi.
      console.warn(
        `[Init] ⚠️  Client ${nomor} terdaftar aktif tapi kredensialnya tidak ada ` +
          `— TIDAK dipantau. Minta client menjalankan /startSentinel ${nomor} lagi.`,
      );
      statusSesi[nomor] = {
        koneksi: "tanpa-kredensial",
        kodeTerakhir: null,
        sejak: new Date().toISOString(),
      };
      continue;
    }

    const jeda = JEDA_PEMULIHAN_MS * ++urutan;
    console.log(`[Init] Memulihkan sesi client ${nomor} dalam ${jeda / 1000} detik...`);
    setTimeout(() => {
      // Bisa saja dihentikan (/stopSentinel) selama menunggu giliran.
      if (activeUsers.includes(nomor) && !sessions[nomor]) {
        createSession(nomor, false).catch((err) =>
          console.error(`[Init] ❌ Gagal memulihkan sesi ${nomor}: ${err.message}`),
        );
      }
    }, jeda);
  }
}

// Status pemantauan per akun. Dilindungi API key: daftar nomor client adalah
// data pribadi.
app.get("/api/sessions", authenticateApiKey, (req, res) => {
  const daftar = [GATEWAY_KEY, ...activeUsers].map((kunci) => ({
    sesi: kunci,
    peran: kunci === GATEWAY_KEY ? "gateway" : "client",
    socketAda: Boolean(sessions[kunci]?.sock),
    ...(statusSesi[kunci] || { koneksi: "belum-dimulai" }),
  }));
  res.send({ sesi: daftar });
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
  getCompanionWebClientType = baileys.getCompanionWebClientType;
  // Jangan pakai Browsers.windows("Desktop") di sini: helper itu mengisi
  // elemen kedua dengan "Desktop", yang oleh getPlatformType() dipetakan ke
  // enum DESKTOP (7), dan koneksi ditutup tepat setelah registrasi dikirim.
  // Biarkan BROWSER_IDENTITY seperti yang dideklarasikan di atas.
  console.log(
    `[Init] Identitas device: os=${BROWSER_IDENTITY[0]} platform=${BROWSER_IDENTITY[1]} ` +
      `display="${BROWSER_IDENTITY[1]} (${BROWSER_IDENTITY[0]})" ` +
      `companionPlatformId=${getCompanionWebClientType?.(BROWSER_IDENTITY) ?? "?"}`,
  );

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
  pulihkanSesiClient();

  const PORT = 3000;
  app.listen(PORT, () => {
    console.log(`WA Gateway (bot utama) berjalan di port ${PORT}`);
  });
}

startServer();
