# Laporan Investigasi: Deteksi Ancaman WhatsApp Tidak Berjalan

**Tanggal:** 2026-09-26
**Cakupan:** `wa_gateway/index.js` (Baileys), `main.py` (Sentinel Core), alur ke Hermes
**Status kode:** ✅ **sudah diperbaiki** di branch `dev/rama` (8 commit, sudah di-push). Detailnya ada di bagian [Pembaruan: perbaikan yang sudah dikerjakan](#pembaruan-perbaikan-yang-sudah-dikerjakan) di akhir laporan. Nomor baris di bagian temuan merujuk ke kode lama (`9e46af8`).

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

---

## Pembaruan: perbaikan yang sudah dikerjakan

**Branch:** `dev/rama` (sudah di-push ke `origin`; belum digabung ke `main`, jadi belum ter-deploy)
**Pelaksana:** Claude (gateway, review, integrasi) dan Codex (Core Python, uji). Pembagiannya ada di `docs/PEMBAGIAN_TUGAS_DEV_RAMA.md`.
**Temuan pelengkap:** `docs/INVESTIGASI_MONITORING_WHATSAPP.md` (laporan Codex; poin 6–9 ikut diperbaiki).

### Daftar commit

| Commit | Isi | Pelaksana |
|---|---|---|
| `939b907` | Laporan ini | Claude |
| `153e1a4` | Pembagian tugas dan kontrak antarmuka gateway ↔ Core | Claude |
| `f608f1f` | Gateway: pemantauan semua pesan masuk, grup, pemulihan sesi, dedup, lampiran, celah `/stopSentinel` | Claude |
| `1826cef` | Core: kontrak status Hermes, pipeline di threadpool, karantina dari root proyek | Codex, direview Claude |
| `9cc8ec6` | Gateway: deteksi link tanpa `http`/`www`, normalisasi skema | Claude |
| `72bdc85` | Core: log stack frame saat error, tanpa pesan error | Codex, direview Claude |
| `1cc081b` | Uji penerimaan gateway end-to-end dan CI | Dimulai Codex, diselesaikan Claude |
| `297087c` | Laporan investigasi Codex | Codex |

### Status setiap temuan

| Temuan | Status | Commit |
|---|---|---|
| Akar masalah 1: link dari orang asing ditolak Gerbang 0 | ✅ Diperbaiki | `f608f1f` |
| Akar masalah 2: link di grup tidak dikirim ke Core | ✅ Diperbaiki | `f608f1f` |
| Akar masalah 3: sesi client mati setelah restart | ✅ Diperbaiki | `f608f1f` |
| Sekunder 1: file disimpan di luar karantina (HTTP 400) | ✅ Diperbaiki | `f608f1f`, `1826cef` |
| Sekunder 2: pesan sementara, sekali-lihat, dan caption tidak terbaca | ✅ Diperbaiki | `f608f1f` |
| Sekunder 3: hanya `m.messages[0]` yang diproses | ✅ Diperbaiki | `f608f1f` |
| Sekunder 4: event loop FastAPI tertahan | ✅ Diperbaiki | `1826cef` |
| Codex #6: obrolan grup menahan pemindaian 30 detik | ✅ Diperbaiki | `f608f1f` |
| Codex #7: vonis MALICIOUS dari Hermes dibuang | ✅ Diperbaiki | `1826cef` |
| **Baru:** siapa pun bisa `/stopSentinel` nomor orang lain atau me-logout bot | ✅ Diperbaiki | `f608f1f` |
| **Baru:** `/stopSentinel` tidak benar-benar menutup socket client | ✅ Diperbaiki | `f608f1f` |
| **Baru:** link tanpa `http`/`www` tidak terdeteksi | ✅ Diperbaiki | `9cc8ec6` |
| **Baru:** link `www.` terdeteksi tapi gagal dianalisis Core | ✅ Diperbaiki | `9cc8ec6` |
| **Baru:** pesan yang masuk saat sesi offline (`append`) tidak diproses | ✅ Diperbaiki | `f608f1f` |

### Detail perubahan gateway (`wa_gateway/index.js`)

**1. Jalur gateway dan client dipisah** (`f608f1f`)

Dulu kedua jenis sesi memakai Gerbang 0 yang sama, yang menanyakan "apakah pengirim client tertaut?". Sekarang ada dua fungsi terpisah:

- `tanganiPesanClient`: pemantauan pasif di akun client. Pemilik perlindungan **selalu** `sessionKey`, dan pengirim boleh siapa saja. Aturannya:
  - Pesan yang dikirim client sendiri (`fromMe`) dilewati, karena bukan ancaman bagi dirinya.
  - Pesan dari nomor bot utama, baik dalam bentuk nomor maupun LID, dilewati (`dariBotUtama`). Tanpa ini alert akan dipindai ulang dan terjadi loop.
  - Teks tanpa link atau file tidak dikirim ke mana pun, termasuk tidak ke LLM konsultasi.
  - `status@broadcast` dan `@newsletter` dilewati.
  - Nomor yang sudah dihentikan (tidak ada di `activeUsers`) tidak diproses, walaupun socket-nya masih mengirim event.
- `tanganiPesanGateway`: perintah, konsultasi, dan link yang dikirim client ke bot untuk dicek. Tujuan laporan ditentukan dari identitas yang dikenali persis (terjemahan LID, lalu nomor), tidak lagi dari urutan `activeUsers`. Grup tidak dilayani di jalur ini.

**2. Laporan grup** (`f608f1f`)

Laporan untuk pesan grup dikirim ke `sessionKey` lewat DM, tidak pernah ke grup. Pemblokiran kirim ke `@g.us` di `/api/send-message` tetap dipertahankan. Kalau ada dua client di grup yang sama, keduanya menerima alert masing-masing.

**3. Pemulihan sesi dan status** (`f608f1f`)

- `pulihkanSesiClient()` saat startup menghidupkan lagi setiap nomor di `activeUsers` yang punya `creds.json`. Setiap sesi dijeda 3 detik supaya tidak memancing 428/429 dari WhatsApp. Nomor tanpa kredensial dicatat di log dan ditandai `tanpa-kredensial`.
- `GET /api/sessions` (dilindungi API key) menampilkan status koneksi setiap akun.
- Kalau client mencabut perangkat dari HP-nya (401), ia dikeluarkan dari `activeUsers` dan diberi tahu lewat DM.

**4. `/stopSentinel`: celah keamanan dan penghentian yang sebenarnya** (`f608f1f`)

- **Otorisasi.** Pemilik nomor bot (pesan `fromMe`) boleh menghentikan nomor mana pun, termasuk "stop semua". Client hanya boleh menghentikan **nomornya sendiri**, dikenali lewat nomor atau LID. Permintaan lain ditolak dan dicatat sebagai `STOP-DITOLAK`. Sebelumnya siapa pun yang chat ke bot bisa mematikan perlindungan orang lain atau me-logout bot utama.
- **`hentikanSesiClient()`**: melepas semua listener, menjalankan `logout()` untuk mencabut perangkat dari akun client, lalu menghapus folder kredensial. Sebelumnya socket tetap hidup dan akun client tetap dibaca. "Stop semua" juga menghentikan sesi client yang sudah tertaut.

**5. Dedup** (`f608f1f`)

- Kunci dedup sekarang `sessionKey:msg_id`, bukan `msg_id` saja, supaya setiap client di grup yang sama tetap diproses.
- `ingatanGrup` (jeda 30 detik per grup) dihapus.
- Kalau POST ke Core gagal, tanda dedup dilepas lagi (supaya bisa dicoba ulang) dan berkas yang sudah diunduh dihapus.

**6. Cakupan pesan dan lampiran** (`f608f1f`)

- Semua isi `m.messages` diproses. Satu pesan yang gagal tidak menghentikan pesan lain.
- Jenis event yang diproses: `notify`, dan `append` yang berumur ≤ 24 jam. Baileys rc14 mengirim pesan yang tertunda saat offline sebagai `append` (`node.attrs.offline ? 'append' : 'notify'`), dan itu justru pesan yang masuk selama restart.
- `bukaIsiPesan()` membuka pembungkus `ephemeralMessage`, `viewOnceMessage`/`V2`/`V2Extension`, dan `documentWithCaptionMessage`. `ambilTeksPesan()` membaca teks serta caption gambar, video, dan dokumen.
- `unduhKeKarantina()` menyimpan berkas ke `SENTINEL_QUARANTINE_DIR` (path relatif dihitung dari root proyek), dengan nama aman `<timestamp>_<acak>_<nama-bersih>` dan batas 32 MB. Batas ini dicek dari `fileLength` dan juga dari jumlah byte yang benar-benar diterima.
- `msg_id` dikirim ke Core sebagai ID korelasi.

**7. Deteksi link** (`9cc8ec6`)

- Link tanpa skema sekarang terdeteksi, misalnya `bit.ly/…`, `s.id/…`, `wa.me/…`, `domain.xyz/login`, dan `IP/path`.
- Semua link tanpa skema dinormalisasi menjadi `http://…`, karena `urlparse` di Core menghasilkan domain kosong untuk link tanpa skema.
- Domain tanpa path hanya diterima kalau TLD-nya nyata. Dengan begitu `laporan.pdf`, `Pak.Budi`, `node.js`, email, angka, dan nomor versi tidak ikut terbaca.
- Domain homograf (huruf Kirilik) dan punycode tetap tertangkap. Karakter tak terlihat (zero-width) dibuang sebelum pencocokan.
- Maksimal 10 URL per pesan. Regex tahan ReDoS: input jahat 100 ribu karakter selesai di bawah 10 ms.

### Detail perubahan Core (`main.py`)

- **Kontrak status** (`1826cef`): `MALICIOUS` dari Hermes dipetakan ke `HIGH`. Status yang tidak dikenal menjadi `SUSPICIOUS` (fail-closed). `None` mempertahankan hasil scanner. `CRITICAL` hanya bisa berasal dari scanner.
- **Threadpool** (`1826cef`): `process_threat_pipeline` dan `process_chat_reply` diubah menjadi fungsi sinkron, sehingga Starlette menjalankannya di threadpool dan event loop tidak tertahan.
- **Karantina** (`1826cef`): folder dihitung dari direktori `main.py`, dibuat saat startup, divalidasi ulang di worker, dan berkas dihapus di `finally`. Validasi path tidak dilonggarkan.
- **Log** (`1826cef`, `72bdc85`): semua log memuat `msg_id`, dan isi chat tidak lagi dicatat. Saat error, stack frame dicatat tanpa pesan exception, karena pesan itu bisa memuat URL atau isi chat pribadi.

### Pengujian

| Uji | Hasil |
|---|---|
| `scripts/test_gateway_routing.js`: seluruh `index.js` dijalankan dengan WhatsApp tiruan, payload diteruskan ke Core Python sungguhan | **46/46 lulus** |
| Uji yang sama terhadap kode lama `9e46af8` (kontrol negatif) | 38/46 gagal. Delapan yang lulus adalah perilaku lama yang memang harus dipertahankan |
| Uji yang sama terhadap `f608f1f` (sebelum perbaikan deteksi link) | 3 uji deteksi link gagal, sesuai harapan |
| `scripts/test_status_contract.py` | 60 lulus, 1 dilewati (izin symlink di Windows) |
| Uji mutasi: bug status dikembalikan di salinan terpisah | 9 uji status gagal, jadi ujinya benar-benar menjaga perbaikan |
| Semua langkah job `test` di CI, dijalankan lokal di Python 3.10 dan 3.13 | semua lulus |
| Seluruh `pytest scripts` | 114 lulus, 12 gagal. Ke-12 itu **identik** dengan baseline sebelum perubahan: uji `test_hermes_agent` dan `test_alert_delivery` yang butuh API key asli |

Kesalahan di uji yang ditemukan saat review, lalu diperbaiki:

- Tiruan `run_hermes_agent` di jembatan uji tidak menerima argumen `fallback_scan_json=`. Akibatnya setiap pipeline crash, dan uji dokumen SAFE **lulus palsu**, karena crash juga menghasilkan 0 alert. Sekarang crash pipeline dilaporkan dan membuat uji gagal.
- File jembatan semula bernama `test_gateway_core_bridge.py`, sehingga pytest mencoba memuatnya dan gagal, lalu **menghentikan seluruh koleksi** `pytest scripts`. Namanya diganti menjadi `gateway_core_bridge.py`.

**CI** (`.github/workflows/ci.yml`, job `test`, tanpa API key) sekarang juga menjalankan `pytest scripts/test_status_contract.py` dan `node scripts/test_gateway_routing.js`, tanpa perlu `npm install`. `deploy.yml` hanya berjalan dari `main`, jadi push ke `dev/rama` tidak men-deploy apa pun.

### Belum terverifikasi

Semua uji di atas memakai WhatsApp tiruan. Setelah `dev/rama` digabung dan di-deploy, yang perlu dicek:

1. Kirim `bit.ly/xxx` dan `https://…` dari nomor yang **belum** tertaut ke nomor client. Alert harus masuk ke DM client.
2. Kirim link di grup yang berisi client. Alert harus masuk ke DM, dan tidak ada apa pun yang terkirim ke grup.
3. Restart `sentinel-wa-bot`, lalu cek `GET /api/sessions`: semua client harus `open`. Client yang berstatus `tanpa-kredensial` perlu menjalankan `/startSentinel` ulang.
4. Coba `/stopSentinel <nomor orang lain>` dari nomor lain. Permintaan harus ditolak.

### Pekerjaan berikutnya

| Prioritas | Pekerjaan | Alasan |
|---|---|---|
| 1 | Cache hasil analisis per URL atau hash file | Satu link di grup berisi N client sekarang dianalisis N kali, sehingga kuota VirusTotal (4/menit, 500/hari) dan biaya LLM ikut berlipat |
| 2 | Balas "aman" kalau client bertanya langsung ke bot | Aturan "SAFE = senyap" tepat untuk pemantauan pasif, tapi saat user bertanya, bot yang diam terlihat rusak |
| 3 | Cek hash untuk `.html`, `.js`, `.bat`, `.scr`, `.msi`, `.jar` | Sekarang hanya `.apk .exe .zip .rar .7z` yang dicek hash-nya ke VirusTotal |
| 4 | Antrean persisten untuk pekerjaan analisis | Pekerjaan yang sedang diproses hilang saat restart |
| 5 | Uji beban | Belum ada angka kapasitas. Perkiraan saat ini: beberapa sampai belasan user aktif dengan kuota VirusTotal gratis |
