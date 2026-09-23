# Plan: Penautan Client yang Benar (Per-Sesi) untuk SENTINEL WA Gateway

Status: **DIIMPLEMENTASIKAN** — 2026-09-22
Tanggal: 2026-09-22

Keputusan user sebelum implementasi:
- Yang mengetik `/startSentinel NO_TELP_WA` adalah **user client sendiri** ke bot
  utama (rancangan awal user).
- Salah ketik nomor **ditangani lewat timeout**, bukan validasi ketat: pairing
  gagal → timeout → user diberi tahu → user ulangi `/startSentinel`.

### Ringkasan implementasi

| Komponen | Lokasi | Fungsi |
|---|---|---|
| `normalizePhoneNumber()` | `index.js` | Normalisasi & validasi nomor (0… → 62…) |
| `pairingJobs` | `index.js` | Map nomor → job pairing (replyJid, timer, kode) |
| `cancelPairing()` | `index.js` | Bersihkan timer/socket/folder auth sesi gagal |
| `onPairingTimeout()` | `index.js` | Beri tahu user saat 3 menit habis |
| `/startSentinel` | `messages.upsert` | Buat sesi per-nomor (bukan kirim QR gateway) |
| Blok sesi CLIENT | `connection.update` | `requestPairingCode(nomor)` → kirim kode ke user |
| Blok `open` sesi client | `connection.update` | Daftarkan ke `activeUsers` + konfirmasi |
| Reconnect sesi client | `connection.update` | Batalkan pairing bila terputus saat menunggu |

Dihapus karena jadi jalur mati: `sendLinkQrTo()`, `flushPendingLinks()`,
`pendingLinks`, `LINK_REQUEST_TTL_MS`, `QR_CAPTION`, import `qrcode`.
`lastGatewayQr` **dipertahankan** — masih dipakai untuk QR login pertama bot utama.

---

## 1. Tujuan Sistem (dinyatakan ulang oleh user)

Nomor WhatsApp client dapat **dipantau secara pasif**. Jika seseorang mengirim
file atau link ke nomor client tersebut, isi pesan otomatis dianalisis SENTINEL
dan peringatan dikirim ke client.

Kebutuhan UX yang eksplisit dari user:

> "saya juga mau agar client gampang pairingnya, makanya saya ada bot utama
> ngebantu mereka, dan itu juga alasan sebelumnya 8 char, lebih gampang di
> paste, sedangkan kalo scan qr dapet di wa hp, gimana mau scannya pake hp juga"

Artinya: **gencatan QR tidak boleh jadi satu-satunya jalan.** Client non-teknis
harus bisa menautkan tanpa harus memindai layar HP-nya sendiri dengan HP itu juga.

---

## 2. Temuan Teknis (terverifikasi dari kode Baileys v7.0.0-rc14)

### 2.1 Kenapa QR gagal — SATU QR = SATU SLOT DEVICE

`/startSentinel` mengirim `lastGatewayQr` — QR milik sesi **gateway itu sendiri**
(log: `qr:send | src=gateway-own`). QR itu sudah dikonsumsi saat bot utama login.
Slot device-nya terisi. Saat HP client memindai, WhatsApp menolak.

**Satu QR tidak bisa dipakai dua kali untuk dua device.** Ini bukan bug
identitas device/platformType; ini kesalahan arsitektur di pihak kita.

### 2.2 Kenapa kode 8 karakter gagal (versi lama)

`lastWaLog.txt` menunjukkan alur lama memanggil `requestPairingCode` pada
**sesi gateway** (`6287764286090`). Kode yang terbit karena itu milik nomor
*gateway*, bukan nomor client (`6281236405859`). Server menolak: kode tidak
cocok dengan nomor yang memasukkannya.

Diperparah bug `if (!creds.me)`: `requestPairingCode` mengisi `creds.me`
(`socket.js:601-605`), sehingga pada reconnect 515 socket mengirim *login node*
tanpa `devicePairingData` → device tidak pernah terdaftar → `408` → `401`.

### 2.3 Kode 8 karakter SEBENARNYA bisa dipakai ulang — dengan syarat

`requestPairingCode(phoneNumber)` (`socket.js:596-653`) membangun
`creds.me` dari `phoneNumber` yang **diberikan sebagai argumen**, dan mengirim
`link_code_companion_reg` dengan `stage: 'companion_hello'`.

**Syaratnya:** socket yang memanggilnya harus merupakan sesi untuk nomor itu.
Kalau sesi gateway (nomor A) memanggil `requestPairingCode("628...B")`, kode
akan terbit atas nama B tapi handshake-nya milik A → ditolak. Ini persis
kegagalan lama.

**Kesimpulan: kode 8 karakter butuh sesi per-nomor, sama seperti QR.**
Keduanya bergantung pada hal yang sama — sesi Baileys terpisah per client.

### 2.4 Platform ID untuk kode 8 karakter

`getCompanionPlatformId(browser)` (`companion-reg-client-utils.js`):

```
['Ubuntu','Chrome']   → CHROME (1)   ← WhatsApp Web biasa
['Windows','Desktop'] → UWP (8)
['Mac OS','Desktop']  → ELECTRON (7)
```

`['Ubuntu','Chrome']` → **1 (CHROME)**. Ini identitas WhatsApp Web normal dan
akan tampil di HP client sebagai "Chrome (Ubuntu)" — familiar bagi pengguna.
Identitas ini juga **sudah terbukti bisa connect** (era 8-char berhasil login).

---

## 3. Akar Masalah Sesungguhnya

Ketiga kegagalan punya satu sebab yang sama:

> **Gateway mencoba menerbitkan kredensial untuk nomor LAIN dari sesi miliknya sendiri.**

Baik kode 8 karakter maupun QR, keduanya harus diterbitkan dari **sesi yang
memang milik nomor client itu**. Sesi gateway hanya boleh mengirim pesan
(termasuk kode/QR) — bukan menerbitkan kredensial atas nama nomor lain.

---

## 4. Solusi yang Diusulkan

### 4.1 Perubahan inti: sesi per-nomor client

`createSession(sessionKey, isGateway)` sudah menerima `sessionKey` dan membuat
folder auth terpisah per sesi. Fondasinya ada; yang salah hanya **dari mana
kredensial diambil**.

Alur baru:

```
Client kirim: /startSentinel 6281236405859   (dari HP mana pun)
      │
      ▼
[1] Gateway setujui & buat sesi BARU:  createSession("6281236405859", false)
      │   auth folder: auth_info_6281236405859/
      ▼
[2] Sesi baru connect → pilih mode:
      ├─ MODE CODE (default, UX lebih mudah)
      │    sock.requestPairingCode("6281236405859")  → kode 8 char
      │    Gateway kirim kode ke pengirim perintah
      │    Client: WhatsApp → Perangkat Tertaut → Tautkan dengan Nomor Telepon
      │
      └─ MODE QR (fallback)
           QR dari SESI CLIENT (bukan lastGatewayQr) → dikirim sebagai gambar
           Client scan dari HP lain, atau dari HP yang sama via screenshot
      │
      ▼
[3] connection.update → open pada sesi client
      → nomor masuk activeUsers, welcome message dikirim
      │
      ▼
[4] messages.upsert pada sesi client → threat detection → webhook SENTINEL
```

### 4.2 Kenapa MODE CODE menyelesaikan masalah UX

Ini menjawab keberatan utama user. Client **tidak perlu memindai apa pun**:

1. Bot utama kirim kode 8 karakter ke chat client
2. Client buka WhatsApp → **Perangkat Tertaut** → **Tautkan dengan Nomor Telepon**
3. Client **paste** kode yang sudah ada di chat-nya

Kode datang ke HP client sebagai pesan WhatsApp, dan dimasukkan di HP yang sama.
Tidak perlu memindai apa pun dengan HP kedua. Ini persis alasan kode 8 karakter
dipilih sejak awal — dan sekarang kita tahu syarat yang membuatnya benar-benar
bekerja.

### 4.3 Titik kritis: kode harus milik sesi yang benar

Perbedaan dari implementasi lama (yang gagal):

| | Lama (gagal) | Baru |
|---|---|---|
| Socket pemanggil | sesi gateway (`6287764286090`) | sesi client (`6281236405859`) |
| Argumen `requestPairingCode` | nomor client | nomor client (**sama dengan socket**) |
| `creds.me` vs `link_code_companion_reg` | **tidak cocok** → ditolak | **cocok** → diterima |

### 4.4 Penanganan bug `if (!creds.me)` pada reconnect

`requestPairingCode` mengisi `creds.me`, sehingga reconnect berikutnya memilih
`generateLoginNode` (tanpa `devicePairingData`) dan device tidak pernah
terdaftar. Perbaikan: pada sesi client yang belum selesai pairing, saat
reconnect harus **ulangi `requestPairingCode`**, bukan reconnect diam-diam.

Deteksi: `creds.me` ada TAPI `creds.registered !== true` → pairing belum
selesai → terbitkan kode baru.

### 4.5 Verifikasi keberhasilan pairing

Karena client TIDAK punya websocket ke kita, keberhasilan dideteksi dari sisi
sesi client:

- `connection.update → open` pada sesi client ⇒ berhasil
- `CB:iq,,pair-success` (sudah di-hook) ⇒ konfirmasi server-level
- Timeout (mis. 3 menit) tanpa `open` ⇒ kirim pesan gagal + bersihkan folder auth

---

## 5. Yang Berubah di Kode

| Lokasi | Perubahan |
|---|---|
| `/startSentinel` | Buat `createSession(nomor, false)`; jangan kirim `lastGatewayQr` |
| `connection.update` (non-gateway) | Saat pertama connect & belum registered → `requestPairingCode(nomor)` → kirim kode ke `replyJid` |
| `connection.update` (non-gateway) | `open` → daftarkan ke `activeUsers` + welcome message |
| Reconnect sesi client | Jika `!registered` → ulangi pairing, bukan login biasa |
| `pendingLinks` / `lastGatewayQr` | Hapus untuk jalur client; **pertahankan** untuk login pertama bot utama |
| `messages.upsert` | Threat detection jalan untuk **sesi client** (sudah unconditional) |
| `activeUsers` | Isi saat sesi client `open`, bukan saat QR dikirim |
| Logging | Pertahankan `[PAIR ...]`; tambah nomor & mode (code/qr) di setiap event |

**Yang TIDAK berubah:** alur login pertama bot utama (QR di terminal),
`/api/send-message`, `loadActiveUsers`/`saveActiveUsers`, mekanisme backoff.

---

## 6. Yang Perlu Dikonfirmasi Sebelum Implementasi

### 6.1 Nomor client harus diketahui

MODE CODE butuh nomor client sebagai argumen `requestPairingCode`. Di log,
pengirim perintah datang dari LID `136747530891451`, dan perintahnya berisi
`6281236405859`.

**Yang perlu dipastikan:** nomor yang di-`paste` user di `/startSentinel`
adalah nomor HP yang akan **memasukkan kode**. Kalau user salah ketik nomor,
kode tidak akan cocok. Perlu validasi + konfirmasi balik ke user.

### 6.2 Siapa yang memicu /startSentinel

Kalau client mengetik sendiri `/startSentinel` dari HP-nya, nomor bisa diambil
otomatis (tanpa paste) — tapi LID menyulitkan pemetaan ke nomor telepon.
Kalau bot utama yang mengetik, nomor harus dari argumen.

**Perlu diputuskan** sebelum implementasi. Ini menentukan apakah argumen nomor
wajib atau bisa dihilangkan.

---

## 7. Alternatif yang Dipertimbangkan (dan ditolak)

### 7.1 Tetap QR, kirim ke HP client, client screenshot lalu scan

Ditolak: dua HP. Tidak menyelesaikan keberatan UX user.

### 7.2 Client jalankan sendiri Baileys-nya

Ditolak: tidak realistis untuk pengguna non-teknis.

### 7.3 Bot utama menautkan (kode 8 char dari sesi gateway)

Ditolak: inilah yang gagal. `link_code_companion_reg` harus berasal dari sesi
nomor yang bersangkutan. Juga: device QR-linked tidak boleh menautkan device lain.

### 7.4 Pairing lewat WA Business API / Cloud API

Di luar scope. Mengubah arsitektur total dan berbiaya.

---

## 8. Verifikasi (rencana uji)

1. **Uji MODE CODE:** `/startSentinel <nomor>` dari HP bot utama
   - Harapan: kode 8 char terkirim; masukkan di HP client → `pair-success` →
     `open` → nomor masuk `wa_active_users.json`
2. **Uji kegagalan code:** masukkan kode di HP nomor berbeda → harus gagal,
   dan log harus menunjukkan sebabnya jelas
3. **Uji deteksi ancaman:** kirim link dari HP client ke nomor lain →
   `POST /webhook/ingest` terpanggil, alert sampai
4. **Uji reconnect:** restart gateway saat sesi client aktif →
   sesi client pulih tanpa pairing ulang
5. **Uji `/stopSentinel <nomor>`:** sesi client ditutup, folder auth dibersihkan

---

## 9. Risiko

| Risiko | Mitigasi |
|---|---|
| WhatsApp membatasi jumlah linked device per akun | Tangani error dengan pesan jelas ke user |
| Kode 8 char kedaluwarsa sebelum dimasukkan | TTL pendek + tombol/kirim ulang |
| Banyak sesi Baileys = konsumsi memori naik | Batasi jumlah sesi aktif; pantau |
| Sesi client terputus diam-diam | Auto-reconnect + notifikasi ke admin |
| Folder auth menumpuk untuk nomor gagal | Bersihkan saat timeout |

---

## 10. Ringkasan Satu Paragraf

Kegagalan penautan client punya satu sebab: gateway menerbitkan kredensial
untuk nomor lain dari sesi miliknya sendiri, sedangkan WhatsApp mensyaratkan
kredensial (kode 8 karakter maupun QR) berasal dari sesi nomor yang
bersangkutan. Solusinya adalah membuat sesi Baileys terpisah per nomor client,
lalu menerbitkan kode dari sesi itu. Ini mengembalikan UX "paste kode 8
karakter" yang diinginkan user — tanpa perlu memindai QR dengan HP yang sama —
sekaligus membuka jalur pemantauan pasif yang jadi tujuan sistem.
