# Laporan Investigasi: Deteksi Ancaman WhatsApp Tidak Berjalan

**Tanggal:** 2026-09-26
**Cakupan:** `wa_gateway/index.js` (Baileys), `main.py` (Sentinel Core), alur ke Hermes
**Status kode:** belum ada perubahan, laporan ini hanya berisi temuan

---

## Ringkasan

Masalahnya ada di **gateway Baileys (`wa_gateway/index.js`)**, bukan di Hermes. Pesan dari orang asing dan dari grup dibuang sebelum dikirim ke `/webhook/ingest`. Hermes tidak pernah menerimanya, jadi memang tidak ada investigasi yang dibuat.

| # | Gejala | Akar masalah | Lokasi |
|---|--------|--------------|--------|
| 1 | Link dari nomor lain tidak diinvestigasi | Gerbang 0 memeriksa **pengirim**, padahal yang harus diperiksa **penerima** | `index.js:1666-1973` |
| 2 | Link di grup tidak diinvestigasi | `reportTarget` hanya terisi kalau pengirim di grup adalah client tertaut | `index.js:2095-2119` |
| 3 | Pemantauan mati setelah restart | Sesi client tidak dihidupkan lagi saat startup | `index.js:2467` |

Perbaikan untuk no. 1 dan 2 sebenarnya sudah pernah dibuat di commit `d06acd3`, tapi seluruh isinya dibatalkan oleh commit `9e46af8`.

---

## Cara kerja sistem sekarang

- **Sesi `gateway`** (`sessionKey = "gateway"`): nomor bot. Tugasnya menerima perintah `/startSentinel` / `/stopSentinel` dan mengirim alert lewat `/api/send-message`.
- **Sesi client** (`sessionKey = <nomor client>`): akun WA client ditautkan sebagai perangkat tambahan. **Hanya sesi inilah yang bisa melihat pesan yang masuk ke client**, baik dari orang asing maupun dari grup.

Kedua jenis sesi memakai handler `messages.upsert` yang sama, dan di situlah masalahnya.

---

## Akar masalah 1: link dari orang asing ditolak di Gerbang 0

### Skenario
Nomor B (belum tertaut) mengirim link phishing ke nomor A (client tertaut). Pesan diterima **sesi client A**, dengan `isGateway = false`, `fromMe = false`, dan `remoteJid = B`.

### Jalannya pemeriksaan (`index.js:1666-1973`)

| Variabel | Nilai | Sebab |
|---|---|---|
| `chatDenganBot` | `false` | B bukan nomor sesi |
| `jidLawan` | B | `msg.key.participant \|\| sender_id` |
| `cocokNomorClient` | **`false`** | yang dicocokkan ke `activeUsers` adalah **B (pengirim)**, bukan A |
| `dariGrup` / `prosesGrup` | `false` | bukan grup |
| `keluarKeOrangLain` | `false` | bukan `fromMe` |
| `suruhPairing` | `false` | hanya berlaku di gateway |
| `bukanChatDenganBot` | **`true`** | `!false && !false && (false \|\| !false)` → **`return`** |

Log yang dihasilkan:
```
[MSG] DITOLAK | sebab=lawan bicara bukan nomor client tertaut | peran=client
```

### Kenapa ini salah
Logika ini ditulis untuk sesi gateway: "hanya layani chat dari client tertaut". Tapi logika yang sama juga dipakai di sesi client. Di sesi client, penerimanya sudah pasti client itu sendiri (`sessionKey`), jadi pengirim tidak perlu ada di daftar client.

Komentar di kode (`index.js:1737-1740`) sebenarnya menyatakan niat yang benar: *"nomor asing mana pun yang mengirim ke client tertaut TETAP diproses… karena yang dinilai adalah nomor YANG MENERIMA"*. Tapi kode di bawahnya menilai `jidLawan`, yaitu pengirim.

### Ini persis menjelaskan gejala yang dilaporkan
- **Pengirim sesama nomor yang dipasangkan:** pengirim ada di `activeUsers`, jadi `cocokNomorClient = true`, pesan **lolos**, dan investigasi muncul.
- **Pengirim orang asing:** `cocokNomorClient = false`, jadi pesan **ditolak** tanpa error.

---

## Akar masalah 2: link di grup lolos gerbang, tapi tidak pernah dikirim ke Core

Pesan grup lolos Gerbang 0 lewat `prosesGrup = dariGrup && activeUsers.length > 0`. Masalahnya ada di penentuan tujuan alert (`index.js:2095-2119`):

```js
if (dariGrup) {
  // reportTarget hanya terisi kalau PARTICIPANT (pengirim di grup)
  // adalah client tertaut
  reportTarget = activeUsers.find(u => nomorPengirim === angkaU || pAngka === angkaU || ...) || null;
  if (!reportTarget) console.log("... dianalisis TIDAK dilakukan ...");
}
```

Kalau pengirimnya anggota grup biasa (kasus yang justru paling penting), hasilnya:
```
ℹ️ Link/file di grup '...' dari pengirim yang bukan client tertaut — dianalisis TIDAK dilakukan
```

Kode ini dibuat supaya tidak "menebak" pemilik pesan grup. Padahal pesan grup yang diterima **sesi client** sudah pasti milik `sessionKey`, sehingga memang tidak ada yang perlu ditebak.

> **Catatan tentang commit `d06acd3`:** di sana dipakai `reportTarget = sender_id` (JID grup), dan pemblokiran kirim ke `@g.us` di `/api/send-message` ikut dihapus. Artinya alert akan dikirim **ke dalam grup**, sehingga orang lain tahu nomor client sedang dipantau. Pilihan yang benar adalah `reportTarget = sessionKey`, supaya alert masuk ke DM client.

---

## Akar masalah 3: sesi client tidak dihidupkan lagi setelah restart

`startServer()` (`index.js:2465-2467`) hanya menjalankan:

```js
// Hanya bot utama yang berjalan. Client tidak lagi dijalankan sebagai sesi
// Baileys terpisah — mereka menautkan nomornya ke bot utama.
createSession(GATEWAY_KEY, true);
```

Tidak ada kode yang menghidupkan kembali sesi untuk nomor-nomor di `wa_active_users.json`. Satu-satunya tempat lain yang memanggil `createSession` untuk client adalah `/startSentinel` dan logika reconnect.

**Akibatnya:** setiap kali `wa_gateway` di-restart (pm2, deploy, crash), pemantauan client mati total. Folder `auth_info_baileys_<nomor>` masih ada, dan dari sisi HP perangkatnya masih terlihat tertaut. Komentar di kode itu juga sudah tidak sesuai dengan arsitektur yang sebenarnya.

**Cara mengecek:** setelah restart, baris `[<nomor client>] 🚀 Terhubung ke WhatsApp!` tidak akan muncul di log.

---

## Riwayat git: perbaikan yang terbatalkan

| Commit | Waktu | Isi |
|---|---|---|
| `d06acd3` | 13:49:59 | "allow stranger incoming messages, enable group alerts, unblock fastapi event loop, shorten hermes prompt" |
| `9e46af8` | 13:50:55 | "update process functions to be asynchronous…", tapi isinya **kebalikan persis** dari `d06acd3` |

Buktinya:
```
$ git diff d06acd3~1 HEAD --stat
(kosong: HEAD identik dengan kode sebelum perbaikan)
```

Perubahan di `main.py` dan `scripts/ai_hermes.py` dari `d06acd3` juga ikut terbatalkan.

---

## Masalah sekunder

1. **Pemindaian file selalu gagal.** File unduhan disimpan di root project (`path.join(__dirname, "..", fileName)`, `index.js:2040`), sedangkan `validate_file_path()` di `main.py:116-137` mewajibkan file ada di `QUARANTINE_DIR` (`./quarantine`). Hasilnya HTTP 400 untuk setiap file, sehingga file berbahaya tidak pernah dianalisis.
2. **Sebagian teks tidak terbaca.** Teks hanya diambil dari `conversation` dan `extendedTextMessage.text` (`index.js:1410`). Yang terlewat:
   - `ephemeralMessage` (pesan sementara, sering dipakai di grup)
   - `viewOnceMessage` / `viewOnceMessageV2`
   - caption `imageMessage` / `videoMessage`
   - `documentWithCaptionMessage` (captionnya)

   Pada kasus-kasus ini `text` kosong, sehingga link tidak terdeteksi.
3. **Sebagian pesan terlewat.** Hanya `m.messages[0]` yang diproses (`index.js:1400`). Kalau Baileys mengirim beberapa pesan sekaligus (misalnya pesan yang tertunda saat baru tersambung lagi), sisanya hilang. `m.type` (`notify` / `append`) juga tidak diperiksa.
4. **Event loop FastAPI tertahan.** `process_threat_pipeline` adalah `async def`, tapi memanggil `requests` yang sinkron (`vt_client.py`, `safebrowsing_client.py`, `send_alert_to_user`). Ini memperlambat semua request lain, tapi bukan penyebab alert tidak muncul.

---

## Kesimpulan tentang Hermes

Hermes **tidak rusak**. Untuk pesan dari orang asing maupun grup, log `[Pipeline Start]` di `main.py` tidak pernah muncul, karena pesan sudah dibuang di gateway. Ketika ada pesan yang sampai ke pipeline (kasus sesama nomor yang dipasangkan), investigasinya keluar dengan normal.

---

## Cara memverifikasi di log

| Yang dicari di log | Artinya |
|---|---|
| `[MSG] DITOLAK \| sebab=lawan bicara bukan nomor client tertaut \| peran=client` | Akar masalah 1 |
| `dari pengirim yang bukan client tertaut — dianalisis TIDAK dilakukan` | Akar masalah 2 |
| Tidak ada `[<nomor>] 🚀 Terhubung` setelah restart | Akar masalah 3 |
| `Error post ke Sentinel Core: Request failed with status code 400` saat ada file | Masalah sekunder 1 |
| Tidak ada `[Pipeline Start]` di log `main.py` | Pesan tidak pernah sampai ke Core/Hermes |

---

## Usulan perbaikan (urut prioritas)

1. **Gerbang 0 untuk sesi client.** Kalau `!isGateway`, pesan masuk (`!isFromMe`) dan pesan grup langsung diloloskan untuk dipindai. Tetapkan `reportTarget = sessionKey`, dan alert tetap dikirim lewat DM dari bot. Konsultasi teks biasa dengan orang lain di sesi client tetap **tidak** diteruskan ke `/webhook/chat`.
2. **Hidupkan lagi sesi client saat startup.** Untuk setiap nomor di `activeUsers` yang punya `auth_info_baileys_<nomor>/creds.json`, panggil `createSession(nomor, false)`.
3. **Simpan unduhan file ke `quarantine/`** (sesuai `SENTINEL_QUARANTINE_DIR`), dengan nama file yang sudah dibersihkan.
4. **Buka pembungkus pesan** (`ephemeralMessage`, `viewOnceMessage*`, caption media) sebelum mengambil teks dan URL.
5. **Proses semua isi `m.messages`**, bukan hanya yang pertama.
6. **Pertahankan pemblokiran kirim ke grup** di `/api/send-message`. Jangan ikuti pendekatan `d06acd3` yang mengirim alert ke grup.
7. (Opsional) Ubah pemanggilan HTTP sinkron di pipeline menjadi `asyncio.to_thread` atau `httpx.AsyncClient`.
