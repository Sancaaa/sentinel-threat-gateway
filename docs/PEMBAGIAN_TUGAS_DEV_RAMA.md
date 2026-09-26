# Pembagian Tugas: Perbaikan Pemantauan WhatsApp (branch `dev/rama`)

**Orchestrator / reviewer:** Claude (arsitektur + keamanan)
**Pelaksana:** Codex
**Dasar:** `laporan_claude.md` (poin 1–3) dan `docs/INVESTIGASI_MONITORING_WHATSAPP.md` (poin 6–9, plus tabel poin 10)

---

## 1. Prinsip pembagian

Pembagian dibuat **per berkas**, bukan per poin. Tujuannya supaya dua orang tidak pernah mengedit berkas yang sama.

| Pemilik | Wilayah | Berkas |
|---|---|---|
| **Claude** | Gateway Node.js: batas kepercayaan, identitas, routing, sesi | `wa_gateway/index.js` |
| **Codex** | Core Python + Hermes: kontrak status, eksekusi pipeline, karantina sisi Core, pengujian | `main.py`, `scripts/ai_hermes.py`, `scripts/test_*.py`, `scripts/test_*.js` (baru), `.github/workflows/ci.yml`, `.env.example` |

Alasan pembagiannya:

- **Gateway saya pegang sendiri.** Di sinilah keputusan keamanan paling berisiko dibuat: pesan siapa yang diproses, ke mana laporan dikirim, pencegahan loop alert, dan larangan mengirim ke grup. Kesalahan kecil di sini bisa membocorkan chat pribadi ke LLM, mengirim alert ke grup, atau membuat bot membalas dirinya sendiri tanpa henti. Keputusan seperti ini harus dipegang arsitek.
- **Codex memegang Core, Hermes, dan pengujian.** Perbaikannya lebih mekanis dan mudah diuji: kontrak status, event loop, dan validasi path.
- **Codex juga menulis uji penerimaan gateway.** Dengan begitu kode saya diuji oleh pihak yang tidak menulisnya. Harness VM yang ia buat di `scripts/investigate_gateway.js` dipakai ulang untuk itu.

---

## 2. Kontrak antarmuka (disepakati SEBELUM mulai)

Semua tugas bergantung pada kontrak ini. Kalau ada yang perlu diubah, tanyakan ke orchestrator dulu.

### 2.1 Payload `POST /webhook/ingest` (gateway → Core)

```json
{
  "sender_id": "6281234567890",
  "platform": "whatsapp",
  "urls": ["https://..."],
  "file_path": "<absolut, DI DALAM folder karantina> | null",
  "original_sender": "Nama Pengirim di Grup 'X'",
  "original_message": "teks/caption",
  "msg_id": "<id pesan WhatsApp>"
}
```

- `sender_id` **selalu** nomor pemilik sesi yang dilindungi (digit saja). Tidak boleh JID grup, `"gateway"`, atau LID.
- `msg_id` sekarang **selalu dikirim**. Core memakainya sebagai ID korelasi di log.

### 2.2 Folder karantina

- Variabel env: `SENTINEL_QUARANTINE_DIR`, default `./quarantine`.
- Path relatif **selalu dibaca relatif ke root project**, baik di Node maupun di Python. Jangan relatif ke cwd.
- Gateway menulis berkas dengan nama internal `<timestamp>_<nama-aman>`. Nama asli hanya dipakai sebagai metadata.
- Validasi di Core **tidak boleh dilonggarkan**.

### 2.3 Status risiko (Core ↔ Hermes)

| Keluaran Hermes | Status yang dipakai Core |
|---|---|
| `SAFE` | `SAFE` |
| `SUSPICIOUS` | `SUSPICIOUS` |
| `MALICIOUS` | `HIGH` (naik ke `CRITICAL` hanya kalau scanner deterministik memang CRITICAL) |
| status lain yang tidak dikenal | `SUSPICIOUS` + log peringatan (**fail-closed**: jangan diam-diam dianggap SAFE) |
| `None` (tidak terbaca) | status deterministik dari scanner, tidak diubah |

`_worse()` tidak boleh lagi memberi indeks 0 (setara SAFE) ke status yang tidak dikenal.

---

## 3. Tugas Claude (`wa_gateway/index.js`)

| ID | Tugas | Sumber |
|---|---|---|
| **CL-1** | **Model identitas dan Gerbang 0.** Di sesi client, pemilik yang dilindungi adalah `sessionKey`. Pesan masuk dari siapa pun (`!fromMe`) diloloskan untuk **dipindai**. Pesan dari nomor bot utama dikecualikan supaya tidak terjadi loop alert. Teks biasa dari pihak ketiga **tidak** diteruskan ke `/webhook/chat`. Jalur gateway (konsultasi, `/startSentinel`, suruh-pairing) tidak berubah. | Claude #1, Codex #3, #10 |
| **CL-2** | **Target laporan grup = `sessionKey`.** Laporan dikirim lewat DM, tidak pernah ke grup. Pemblokiran kirim ke `@g.us` di `/api/send-message` dipertahankan. Target DM tidak lagi bergantung pada urutan `activeUsers`. | Claude #2, Codex #4, #10 |
| **CL-3** | **Pemulihan sesi saat startup.** Hidupkan lagi sesi untuk setiap nomor di `activeUsers` yang punya `creds.json`. `/stopSentinel <nomor>` harus benar-benar menutup socket dan listener-nya, karena sekarang socket tetap hidup dan tetap memantau. Handler menolak memproses kalau `sessionKey` sudah tidak ada di `activeUsers`. Sediakan `GET /api/sessions` (dilindungi API key) yang menampilkan status koneksi per akun. | Claude #3, Codex #5 |
| **CL-4** | **Dedup dan cooldown.** Kunci dedup = `sessionKey + msg_id`, bukan global lintas sesi. `ingatanGrup` tidak lagi diisi oleh obrolan teks biasa, dan cooldown grup tidak boleh menahan pemindaian link yang berbeda. ID pesan ditandai selesai **setelah** POST ke Core berhasil; kalau POST gagal, tandanya dilepas supaya bisa dicoba lagi. | Codex #6, #10 |
| **CL-5** | **Cakupan pesan dan lampiran.** Proses semua isi `m.messages`, hanya untuk `type === "notify"`. Buka pembungkus pesan (`ephemeral`, `viewOnce*`, `documentWithCaption`) dan baca caption gambar, video, dan dokumen. Unduh lampiran ke folder karantina sesuai kontrak 2.2. Kirim `msg_id`. | Claude sekunder, Codex #9, #10 |

---

## 4. Tugas Codex

| ID | Tugas | Berkas | Sumber |
|---|---|---|---|
| **CX-1** | **Satukan kontrak status** sesuai 2.3. Tambahkan pemetaan status Hermes ke Core di satu tempat, lalu perbaiki `_worse()` dan gerbang `ALERTING_STATUSES`. Prompt Hermes **tidak perlu** diubah. | `main.py` (dan `ai_hermes.py` hanya kalau memang perlu) | Codex #7 |
| **CX-2** | **Lepaskan event loop.** `process_threat_pipeline` dan `process_chat_reply` diubah menjadi `def` biasa, supaya Starlette menjalankannya di threadpool. Pastikan tidak ada `await` yang tertinggal di dalamnya. | `main.py` | Codex #8 |
| **CX-3** | **Karantina sisi Core.** Baca `QUARANTINE_DIR` relatif ke direktori `main.py`, bukan cwd. Buat foldernya saat startup, dan hapus berkas setelah pipeline selesai (di `finally`). Validasi path tetap ketat. Log memuat `msg_id`. Perbarui `.env.example`. | `main.py`, `.env.example` | Codex #9 |
| **CX-4** | **Uji Python.** Buat `scripts/test_status_contract.py` untuk kasus: Hermes MALICIOUS dengan scanner SAFE harus menghasilkan tepat 1 alert; status tidak dikenal menghasilkan SUSPICIOUS; SAFE tetap senyap; `_worse` benar untuk semua pasangan. Tambahkan uji bahwa path di luar karantina ditolak dan path di dalamnya diterima. | `scripts/test_*.py` | Codex #7, #9, #12 |
| **CX-5** | **Uji penerimaan gateway.** Ubah harness `investigate_gateway.js` menjadi `scripts/test_gateway_routing.js` yang mengharapkan perilaku **benar** (lihat §6). **Dikerjakan setelah CL-1 s.d. CL-5 masuk**, karena bentuk handler akan berubah. Masukkan ke CI. | `scripts/test_gateway_routing.js`, `ci.yml` | Codex #12 |

**Dilarang untuk Codex:**

- Mengedit `wa_gateway/index.js`. Kalau menemukan bug di sana, laporkan ke Claude.
- `git commit` atau `git push`. Semua perubahan ditinggalkan di working tree untuk direview.
- Melonggarkan `validate_file_path`, menambahkan kredensial ke kode, atau memanggil LLM/WA/URL sungguhan dalam uji.

`scripts/investigate_core.py` dan `scripts/investigate_gateway.js` mendokumentasikan perilaku yang **rusak**. Keduanya tidak di-commit sebagai uji. Setelah CX-4 dan CX-5 selesai, keduanya dihapus atau dipindahkan ke `docs/`.

---

## 5. Urutan kerja

```
Fase 1 (paralel)   Claude: CL-1 → CL-2 → CL-3 → CL-4 → CL-5
                   Codex : CX-1 → CX-2 → CX-3 → CX-4
Fase 2             Claude review hasil Codex (CX-1..4) → commit per tugas
Fase 3             Codex : CX-5 (uji gateway, terhadap kode CL yang sudah masuk)
Fase 4             Claude review CX-5 + review silang CL → jalankan semua uji → commit → push dev/rama
```

---

## 6. Kriteria selesai (uji penerimaan)

Semua baris wajib lulus sebelum push:

| # | Skenario | Hasil yang diharapkan |
|---|---|---|
| 1 | X (belum pairing) mengirim link ke A | 1 ingest, `sender_id = A` |
| 2 | Anggota grup mana pun (nomor atau `@lid`) mengirim link di grup yang berisi A | 1 ingest untuk A, dikirim lewat DM |
| 3 | A dan B satu grup, satu link dikirim | A dan B **masing-masing** mendapat 1 ingest |
| 4 | Obrolan "hello" di grup, lalu link | link tetap 1 ingest |
| 5 | Alert bot utama masuk ke sesi A | 0 ingest (tidak ada loop) |
| 6 | X mengirim teks biasa ke A | 0 `/webhook/chat`, 0 ingest |
| 7 | Client membalas bot utama | `/webhook/chat` tetap jalan (konsultasi tidak rusak) |
| 8 | Link di dalam `ephemeralMessage` atau caption gambar | 1 ingest |
| 9 | Dua pesan link dalam satu event | 2 ingest |
| 10 | Restart dengan 2 client tersimpan | 3 sesi (gateway + 2 client) |
| 11 | `/stopSentinel A` | socket A ditutup, pesan berikutnya ke A 0 ingest |
| 12 | Dokumen masuk | berkas ada di `quarantine/`, Core menerimanya (bukan 400) |
| 13 | Hermes MALICIOUS, scanner SAFE | 1 alert |
| 14 | Hasil apa pun | **tidak pernah** ada pengiriman ke `@g.us` |

---

## 7. Checklist review Claude (sebelum commit dan push)

- [ ] Diff hanya menyentuh berkas milik pelaksananya.
- [ ] Semua uji lulus: `pytest scripts/`, `node scripts/test_gateway_routing.js`, `node --check wa_gateway/index.js`.
- [ ] Tidak ada jalur kirim ke grup, tidak ada loop alert, dan teks pihak ketiga tidak masuk ke LLM konsultasi.
- [ ] Tidak ada rahasia, `.env`, atau folder `auth_info_*` yang ikut ter-stage.
- [ ] Validasi karantina tetap ketat; tidak ada path traversal lewat nama berkas.
- [ ] Log tidak memuat isi percakapan pribadi (hanya ID, jenis, dan keputusan).
- [ ] Satu commit per tugas (CL-n / CX-n), dengan pesan yang menjelaskan alasannya.
