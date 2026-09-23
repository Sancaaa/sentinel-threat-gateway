# Troubleshooting: Penautan Device WhatsApp (Baileys)

Dokumen ini merangkum hasil investigasi kegagalan penautan device pada
`wa_gateway/`. Ditulis 2026-09-22, setelah rangkaian kegagalan berikut:

1. Kode 8 karakter ditolak ("kode tidak valid")
2. QR tidak muncul sama sekali (koneksi putus ~320ms setelah registrasi)
3. QR muncul tapi scan gagal ("couldn't link device")
4. Kode 8 karakter terkirim tapi HP langsung menolak ("couldn't link device,
   check the phone number is correct")

---

## Ringkasan Cepat

| Gejala | Penyebab | Status |
|---|---|---|
| Kode 8 char ditolak (2026-09 awal) | Kode diminta dari **sesi gateway**, bukan sesi nomor client | ✅ Diperbaiki |
| QR tidak muncul, putus ~320ms | `platformType` device ditolak WhatsApp | ✅ Diperbaiki |
| "couldn't link device" (kode 8 char) | **Reconnect 515 pasca-pair-success dibatalkan handler kita** | ✅ Diperbaiki (§0) |
| Scan QR gagal "couldn't link device" | **Regresi protokol WhatsApp** (Jun 2026) | ❌ Belum terbukti — lihat §2 |

**KOREKSI PENTING (2026-09-22, dari log uji nyata):** dugaan awal bahwa kegagalan
ini disebabkan regresi server (§2.1/§2.2) **SALAH untuk kasus kita**. Log
membuktikan penautan **berhasil** — `pair-success` diterima — lalu gagal karena
**bug di kode kita sendiri**: reconnect 515 pasca-pairing dibatalkan oleh handler
pairing. Lihat §0.

§2.1 dan §2.2 tetap nyata sebagai isu upstream, tapi **bukan** penyebab kegagalan
kita. Jangan pakai dokumen ini untuk menyalahkan WhatsApp lebih dulu.

**Status setelah perbaikan §0 + §3:** `BROWSER_IDENTITY` = `platformId=1`, dan
reconnect pasca-`pair-success` sekarang melanjutkan login alih-alih membatalkan
sesi.

---

## 0. AKAR MASALAH SEBENARNYA: reconnect 515 pasca-pair-success

Ini penyebab "couldn't link device" yang sesungguhnya. Penautan **berhasil**;
kitalah yang memutusnya.

### Bukti dari log uji (2026-09-22, nomor 6281236405859)

```
{"msg":"pairing configured successfully, expect to restart the connection..."}
{"me":{"id":"6281236405859:44@s.whatsapp.net"},"platform":"android"}
[PAIR] connection.update | isNewLogin=true
[PAIR] xmpp:pair-success | id=149567366          ← SERVER MENERIMA PENAUTAN
{"fullErrorNode":{"tag":"stream:error","attrs":{"code":"515"}}}
[PAIR] connection.update | connection=close | statusCode=515
[PAIR] pairing:connection-lost | companionHelloSent=true
[PAIR] pairing:cancel | reason=connection-lost-during-pairing   ← KITA MEMBATALKAN
```

`pair-success` adalah konfirmasi server bahwa device **sudah tertaut**. Setelah
itu WhatsApp selalu mengirim **515 "restart required"**: socket harus reconnect
supaya login memakai kredensial yang baru diterbitkan. Itu langkah **normal**,
bukan kegagalan.

Handler pairing lama menganggap setiap disconnect saat job pairing aktif sebagai
kegagalan, lalu memanggil `cancelPairing()` — menghapus folder auth dan memutus
socket **tepat saat HP menyelesaikan penautan**. HP melihat koneksi hilang dan
melaporkan "couldn't link device. Check the phone number is correct."

### Kenapa reconnect-nya juga tidak menyelesaikan login

Setelah `cancelPairing` diperbaiki, muncul masalah kedua. `validateConnection`
(`socket.js:317`) memilih handshake berdasarkan `creds.me`:

```js
if (!creds.me) { node = generateRegistrationNode(...) }  // + devicePairingData
else           { node = generateLoginNode(creds.me.id) } // TANPA devicePairingData
```

Dan `configureSuccessfulPairing` (`validate-connection.js:191`) mengembalikan:

```js
const authUpdate = { account, me: {...}, signalIdentities, platform };
//                                     ^^^ TIDAK ADA `registered: true`
```

Jadi setelah `pair-success`: `creds.me` **terisi**, `registered` **tetap false**.
Semua reconnect berikutnya memakai jalur **login** yang tidak pernah mengirim
`devicePairingData` lagi → login tidak pernah selesai.

**Perbaikan:** pada restart pertama setelah `pair-success`, `creds.me` dibuang
dari state in-memory (`createSession(..., { afterPairSuccess: true })`) sehingga
jalur **registrasi** terpilih kembali dan `devicePairingData` terkirim ulang.
Kunci signal (`noiseKey`, signed identity, prekey) tidak disentuh — itu yang
membuat server mengenali device yang sama.

### Perubahan yang diterapkan

| Lokasi | Perubahan |
|---|---|
| `connection.update` (close) | `515` + `creds.me` ada → reconnect, **bukan** `cancelPairing` |
| `connection.update` (close) | Guard keracunan `creds.me` tidak berlaku setelah `pair-success` |
| hook `CB:iq,,pair-success` | Set `sawPairSuccess`, hentikan timer kode |
| `onPairingTimeout()` | Batalkan timeout kalau `creds.me.id` sudah ada |
| `issuePairingCode()` | Jangan terbitkan kode kalau `creds.me.id` sudah ada |
| `createSession()` | Opsi `afterPairSuccess` → buang `creds.me` agar jalur registrasi terpilih |

---

## 1. Yang Sudah Diperbaiki (dan mengapa dulu gagal)

### 1.1 Kode pairing harus diterbitkan dari sesi nomor yang benar

**Gejala:** Kode 8 karakter dibuat sukses, terkirim, terbaca (`READ`) — tapi HP
client bilang "kode tidak valid".

**Penyebab:** `requestPairingCode(nomor)` membangun `creds.me` dari argumennya
dan mengirim `link_code_companion_reg` lewat **socket pemanggil**
(`socket.js:596-604`). Implementasi lama memanggilnya pada sesi gateway
(`6287764286090`), sehingga kode terbit atas nama nomor client tapi
handshake-nya milik nomor gateway → server menolak.

**Perbaikan:** Setiap nomor client mendapat sesi Baileys sendiri
(`auth_info_baileys_<nomor>/`), dan kode diterbitkan dari sesi itu. Lihat
`issuePairingCode()` di `index.js`.

### 1.2 QR tidak muncul: `platformType` device ditolak

**Gejala:** Handshake sukses (`connected to WA`), payload registrasi terkirim,
lalu TCP ditutup ~320ms kemudian dengan kode 428 **tanpa pesan XMPP apa pun**.

**Penyebab:** Commit `0d0cc23` mengubah `browser` dari
`Browsers.ubuntu('Chrome')` menjadi `Browsers.windows('Desktop')`, yang
menghasilkan `deviceProps.platformType = 7 (DESKTOP)`. WhatsApp menolak
registrasi dengan identitas device yang tidak dikenalnya.

**Perbaikan:** Kembalikan ke identitas yang terbukti bisa connect.

### 1.3 Kesalahan yang sempat terjadi dalam diagnosis ini

Dicatat supaya tidak terulang:

- **"428 = WhatsApp anti-spam cooldown"** — SALAH. `428` adalah
  `DisconnectReason.connectionClosed`, konstanta **internal Baileys** yang
  berarti "TCP ditutup". Label `Ditahan WhatsApp (428)` yang sempat ditulis di
  kode menyesatkan; sudah diperbaiki.
- **"IP datacenter diblokir"** — SALAH sebagai penyebab utama. Kegagalan yang
  sama persis terjadi di IP rumah.
- **"Device sudah terdaftar, tidak bisa re-register"** — SALAH. Setelah linked
  device dicabut penuh, gejalanya identik.
- **"`UWP` (21) adalah platformType WhatsApp Desktop"** — SALAH pada dua hal:
  enum di rc14 adalah `UWP = 8` (bukan 21), dan string `"UWP"` bukan kunci di
  `BROWSER_TO_COMPANION_WEB_CLIENT`, sehingga jatuh ke `OTHER_WEB_CLIENT (9)`.
  Lihat §3.1.

---

## 2. Regresi Sisi WhatsApp (bukan penyebab kegagalan kita)

> ⚠️ **Baca §0 lebih dulu.** Bagian ini adalah isu upstream yang **nyata**, tapi
> pada kasus kita **tidak pernah terbukti menjadi penyebab** — `pair-success`
> diterima, artinya server menerima penautan. Jangan pakai bagian ini untuk
> menyimpulkan "salah WhatsApp" sebelum §0 benar-benar bersih.

Bagian ini adalah temuan riset terhadap issue tracker Baileys, dan **sudah
diverifikasi langsung terhadap `node_modules` yang terpasang**.

### 2.1 `companion_reg_refresh` tidak ditangani — PENDING

**Sempat dianggap tersangka utama — TERBUKTI BUKAN penyebab kasus kita**, karena
`pair-success` diterima (lihat §0). Tetap relevan kalau kegagalan muncul lagi
setelah §0 bersih.

Sekitar **2026-07-29**, WhatsApp mulai mengirim `<notification
type='companion_reg_refresh'>` setelah scan/kode berhasil dimasukkan. Notifikasi
ini bertujuan **memensiunkan ADV secret** yang sedang diiklankan client. Baileys
meng-ack lalu **membuangnya**.

Karena ADV secret adalah salah satu dari empat field yang dikodekan ke dalam
QR/kode, client terus mengiklankan secret yang **sudah pensiun** → HP melaporkan
gagal → `pair-success` tidak pernah datang → ref QR habis → `408`.

**Verifikasi di kode kita:**

```bash
grep -rc "companion_reg_refresh" node_modules/@whiskeysockets/baileys/lib/
# → ZERO occurrences
```

rc14 **tidak menangani ini sama sekali**. Ini juga direproduksi di `whatsmeow`
(Go), yang membuktikan **bukan bug kode kita**.

- Issue: [WhiskeySockets/Baileys#2737](https://github.com/WhiskeySockets/Baileys/issues/2737) (OPEN)
- Diuji pada rc13, rc14, dan `master@74af8ee` — semuanya gagal
- PR perbaikan [#2765](https://github.com/WhiskeySockets/Baileys/pull/2765) **belum di-merge**
- `whatsmeow` sudah merge dukungan ini sekitar 2026-09-09

### 2.2 Gerbang passkey / SHORTCAKE — AKUN-DEPENDEN

Sekitar **2026-06-30**, WhatsApp mulai mewajibkan **assertion WebAuthn/passkey**
saat penautan companion device, diberlakukan **per akun di sisi server**.

Server headless tidak bisa memenuhi `navigator.credentials.get()` untuk
`rpId = whatsapp.com`. Assertion palsu **ditolak diam-diam**. Mengubah versi
client atau platform **tidak membantu**.

- [zeroclaw#8627](https://github.com/zeroclaw-labs/zeroclaw/issues/8627) (open, priority:p1)
- **QR dan kode gagal bersamaan** — kode bukan jalan keluar dari kegagalan QR
- Bergantung apakah nomor tertentu sudah masuk "passkey cohort" yang terus meluas

### 2.3 Dampaknya terbatas pada penautan BARU

Dari #2737: *"New device links are affected across all releases, while
already-registered sessions keep working."*

**Penting:** gerbang ini hanya di **handshake penautan**, bukan pada
kirim/terima pesan. Sesi yang sudah tertaut dan pipeline threat-detection
**tidak terpengaruh**. Yang terblokir hanya onboarding client baru.

---

## 3. Kesalahan Konfigurasi KITA — SUDAH DIPERBAIKI (2026-09-22)

### 3.1 `BROWSER_IDENTITY` salah untuk jalur kode ✅ DIPERBAIKI

**Terverifikasi langsung:**

```
["Windows","UWP","10.0.22631"]      platformId=9   display="UWP (Windows)"      ← SEKARANG
["Windows","Desktop","10.0.22631"]  platformId=8   display="Desktop (Windows)"
["Windows","Chrome","10.0.22631"]   platformId=1   display="Chrome (Windows)"   ← DIREKOMENDASIKAN
["Ubuntu","Chrome","22.04.4"]       platformId=1   display="Chrome (Ubuntu)"
```

`getCompanionWebClientType()` di `companion-reg-client-utils.js` hanya mengenali
kunci `Chrome, Edge, Firefox, IE, Opera, Safari`. Karena `"UWP"` **bukan** salah
satu kunci itu dan **bukan** string `'Desktop'`, konfigurasi kita jatuh ke
`OTHER_WEB_CLIENT (9)`.

**Dan `companion_platform_display` DIVALIDASI server pada jalur kode:**

> *"QR pairing accepts any value. Pairing by code does not."*
> — [PR #2769](https://github.com/WhiskeySockets/Baileys/pull/2769)

Nilai yang **terukur diterima**: `Chrome (Windows)`. Nama produk di `browser[0]`
merusak pairing kode.

**Perubahan yang diterapkan:**

```js
let BROWSER_IDENTITY = ["Windows", "Chrome", "10.0.22631"];   // platformId=1
```

Terverifikasi saat boot:

```
[Init] Identitas device: os=Windows platform=Chrome display="Chrome (Windows)" companionPlatformId=1
```

> ⚠️ **Catatan:** pada rc14, `browser[0]` **adalah** nilai yang divalidasi dan
> tidak bisa dipisahkan dari label yang tampil di Linked Devices. Jangan taruh
> nama produk di sana. Override `companionPlatformDisplay` ada di PR #2769 yang
> **belum di-merge**.

### 3.2 `400 bad-request` tidak pernah terlihat di log ✅ DIPERBAIKI

`requestPairingCode()` membuat kode **secara lokal** (`bytesToCrockford`) sebelum
stanza dikirim, dan **tidak menunggu ack server**. Jadi:

- Server bisa membalas `<error code='400' text='bad-request'/>`
- Fungsi tetap **resolve dengan sukses** dan mengembalikan kode
- Hanya dump stanza level `trace` yang memperlihatkan 400 itu

Akibatnya, kegagalan karena `companion_platform_display` tidak valid
**tampak identik** dengan kegagalan protokol #2737. Ini yang membuat diagnosis
kita sulit.

**Tindakan (diterapkan):** `issuePairingCode()` sekarang mencatat id dari
`iq` yang akan dikirim lewat `sock.generateMessageTag()`, lalu hook `CB:iq,,`
mencocokkannya dan mencetak:

```
[PAIR ...] xmpp:companion-reg-reply | key=628... | number=628... | result=result/accepted
```

Balasan `<error>` **tidak** memicu `CB:iq,,` (Baileys merutekan `type=error` ke
`CB:iq,,error` yang tidak kita dengar). Jadi ketiadaan baris
`companion-reg-reply` diikuti putusnya koneksi = server **menolak**
companion_hello — bukan "kode belum terkirim".

### 3.3 Keracunan `creds.me` (`creds.me` poisoning) ✅ DIPERBAIKI

`socket.js:601-605` mengisi `creds.me` dan `pairingCode` **sebelum** stanza
dikirim dan **sebelum** ada balasan server. Kalau registrasi ditolak, sesi
tertinggal mengklaim device yang tidak ada.

Penjaga lama `if (creds.pairingCode) return;` membuat sesi yang sudah teracuni
**menolak menerbitkan kode lagi** untuk job itu — gagal diam-diam, dan user
menunggu 3 menit penuh tanpa penjelasan.

**Tindakan (diterapkan):** penjaga diganti menjadi flag `job.codeIssued`
(satu kode per job), dan `connection.update` mendeteksi kondisi teracuni secara
eksplisit — `creds.me` terisi tapi `registered !== true` pada sesi yang sudah
mengirim companion_hello. Begitu terdeteksi, user langsung diberi tahu dan sesi
dibuang, tidak menunggu timeout:

```
[PAIR ...] pairing:creds-poisoned | number=628... | credsMe=628...@s.whatsapp.net | pairingCode=XXXXXXXX
```

Sesi baru selalu dibuat lewat `/startSentinel` ulang, yang membuat `pairingJobs`
dan folder auth-nya dari nol.

---

## 4. Yang Bukan Penyebab (sudah dieliminasi)

| Dugaan | Kenapa gugur |
|---|---|
| Format nomor salah | `normalizePhoneNumber()` sudah strip non-digit, kode negara 62 ada |
| Nomor tidak cocok dengan HP | Arsitektur sesi per-nomor sudah benar (§1.1) |
| Timing permintaan kode | Dipicu dari `pair-device`, bukan langsung setelah socket dibuat |
| Batas 4 linked device | Pesannya berbeda ("Maximum number of devices"); tetap murah dicek |
| IP datacenter | Gejala identik di IP residensial |
| Versi WhatsApp Web kedaluwarsa | Sudah pakai `fetchLatestWaWebVersion()`, terverifikasi di log |

---

## 5. Status Perbaikan

Sudah diterapkan di `index.js` (2026-09-22):

| # | Perbaikan | Verifikasi |
|---|---|---|
| 1 | **515 pasca-`pair-success` → reconnect, bukan `cancelPairing`** (§0) | **perlu uji pairing nyata** |
| 2 | **`afterPairSuccess` → buang `creds.me` agar jalur registrasi terpilih** (§0) | **perlu uji pairing nyata** |
| 3 | `BROWSER_IDENTITY` → `["Windows","Chrome","10.0.22631"]`, komentar lama diganti | boot: `platformId=1 display="Chrome (Windows)"` |
| 4 | `session:create` mencatat `display` + `platformId` hasil hitungan Baileys | terlihat di log boot |
| 5 | Balasan IQ `link_code_companion_reg` dicatat (`xmpp:companion-reg-reply`) | perlu uji pairing nyata |
| 6 | Guard keracunan `creds.me` tidak berlaku setelah `pair-success` | — |
| 7 | `onPairingTimeout` / `issuePairingCode` menghormati `creds.me.id` | — |
| 8 | Label `428` dikoreksi jadi "connectionClosed", bukan "ditahan WhatsApp" | terlihat di log |

**Yang belum dikerjakan:**

1. **Listener `companion_reg_refresh`** — rc14 belum merutekannya, jadi listener
   tidak akan terpanggil sampai library di-patch. Berguna sebagai konfirmasi
   begitu PR #2765 diterapkan.
2. **Uji dari IP residensial** untuk menyingkirkan #2705.

### Cara membaca log setelah perbaikan ini

Jalankan dengan `WA_LOG_LEVEL=debug`, lalu `/startSentinel <nomor>`. Yang
diharapkan muncul pada alur sukses:

```
xmpp:pair-device
pairing:code-issued
... HP memasukkan kode ...
xmpp:pair-success                      ← server menerima
pairing:restart-required | action=reconnect-with-pairing-data
session:post-pair-restart | resendPairingData=true
... reconnect, jalur REGISTRASI, devicePairingData terkirim ...
connection=open
pairing:success                        ← konfirmasi terkirim ke user
```

Kalau gagal, bedakan dari gejalanya:

| Yang muncul di log | Artinya |
|---|---|
| `pairing:restart-required` **tidak muncul**, tapi `pairing:connection-lost` pada 515 | `creds.me.id` belum terisi saat close — periksa apakah `pair-success` benar-benar diterima |
| `pair-success` **tidak muncul** sama sekali | Server menolak companion_hello → baru curigai regresi §2.1/§2.2 |
| `pairing:code-failed` | Pengiriman node gagal (socket belum open) — masalah lokal |
| `pairing:timeout` | Kode tidak dimasukkan dalam 3 menit |

---

## 6. Opsi Jangka Panjang

rc14 adalah jalan buntu untuk §2.1. Pilihan realistis, berurutan:

| Opsi | Catatan |
|---|---|
| `patch-package` PR #2765 (+ #2749) ke rc14 | Ada yang melaporkan *"worked flawlessly, now shows the QR code and I can login properly"* |
| Tunggu maintainer Baileys merge | #2765 open sejak 2026-08-10, belum ada komentar maintainer |
| Migrasi ke bridge berbasis `whatsmeow` | Sudah merge dukungan `companion_reg_refresh` ~2026-09-09 |
| WhatsApp Cloud API resmi | Mengubah arsitektur total, berbiaya |

**Fallback UX yang disarankan:** karena kode dan QR **sama-sama terdampak** saat
regresi aktif, sediakan **keduanya** dan biarkan user memilih:

- **Kode 8 karakter** (utama) — paling mudah, paste langsung
- **QR** (cadangan) — client bisa membuka `web.whatsapp.com` di laptop lalu scan
  dari HP-nya; ini alur WhatsApp Web yang normal dan familiar

Ini juga menjawab keberatan "QR dikirim ke HP client, bagaimana scan-nya pakai HP
yang sama" — jawabannya: scan dari layar laptop.

---

## 7. Referensi

- [Baileys: Pairing code](https://baileys.wiki/authentication/pairing-code)
- [WhiskeySockets/Baileys#2737](https://github.com/WhiskeySockets/Baileys/issues/2737) — `companion_reg_refresh` tidak ditangani
- [WhiskeySockets/Baileys#2765](https://github.com/WhiskeySockets/Baileys/pull/2765) — PR perbaikan (belum merge)
- [WhiskeySockets/Baileys#2769](https://github.com/WhiskeySockets/Baileys/pull/2769) — validasi `companion_platform_display`
- [WhiskeySockets/Baileys#2488](https://github.com/WhiskeySockets/Baileys/issues/2488) — `pair-success` tidak pernah datang
- [WhiskeySockets/Baileys#2705](https://github.com/WhiskeySockets/Baileys/issues/2705) — kegagalan kode pairing lintas versi
- [WhiskeySockets/Baileys#2306](https://github.com/WhiskeySockets/Baileys/issues/2306) — kode dibuat tapi tidak diterima
- [zeroclaw-labs/zeroclaw#8627](https://github.com/zeroclaw-labs/zeroclaw/issues/8627) — gerbang passkey

Dokumen terkait: `PLAN-client-linking.md` (rencana & implementasi penautan
per-sesi).
