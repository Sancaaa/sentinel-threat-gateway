# SENTINEL Threat Gateway

Gateway penyaring ancaman keamanan (malware, phishing, dan pemalsuan ekstensi file) untuk platform pesan instan WhatsApp dan Telegram dengan verifikasi multi-tahap dan orkestrasi peringatan berbasis LLM.

---

## Arsitektur Sistem

```text
[ Pengguna WhatsApp / Telegram ]
               │
               ▼
[ Fase 0: Gateway Edge Filtering ]
  ├── Teks Biasa ───────────► Abaikan (Privasi Terjaga)
  └── File / Link Terdeteksi ► Teruskan ke Pipeline Analisis
               │
               ▼
[ Fase 1: Cache & Triage ] (Hash SHA-256 & Pengecekan Magic Bytes)
               │
               ▼
[ Fase 2: Ekstraksi Dokumen ] (Bongkar Hyperlink dari PDF/Word)
        ┌──────┴──────┐
(File APK/EXE/ZIP)   (Link URL)
        ▼             ▼
[ Fase 4: Heavy Duty ] [ Fase 3: URL Scan ]
(VirusTotal v3 API)   (DOM Heuristics & Google Safe Browsing)
        └──────┬──────┘
               ▼
[ Fase 5: Hermes LLM Agent ] (Penyusunan Peringatan Bahasa Manusia)
               │
               ▼
[ Kirim Peringatan ke Pengguna ]
```

---

## 1. Prasyarat Sistem

* Python 3.10 atau versi yang lebih baru
* Postman (opsional, untuk pengujian endpoint mock server)
* Git

---

## 2. Instalasi

Clone repository dan pasang dependensi yang diperlukan:

```bash
git clone https://github.com/Sancaaa/sentinel-threat-gateway.git
cd sentinel-threat-gateway
pip install -r requirements.txt
```

---

## 3. Konfigurasi Environment Variable

Salin file template `.env.example` menjadi `.env`:

```bash
# Linux / macOS / Git Bash
cp .env.example .env

# Windows PowerShell
copy .env.example .env
```

Isi variabel berikut di dalam file `.env`:

```ini
VIRUSTOTAL_API_KEY=masukkan_api_key_virustotal_disini
GOOGLE_SAFEBROWSING_API_KEY=masukkan_api_key_safebrowsing_disini
DEEPSEEK_API_KEY=masukkan_api_key_deepseek_disini
SENTINEL_WEBHOOK_API_KEY=masukkan_key_acak_yang_kuat
SENTINEL_QUARANTINE_DIR=./quarantine
```

Catatan: Untuk pengujian lokal menggunakan Mock Server, API Key di atas tidak wajib diisi.

---

## 4. Menjalankan Mock Server

Mock server digunakan untuk pengujian respons instan (0 ms latency) tanpa memakan kuota API publik. Sangat berguna untuk kebutuhan perekaman video demo atau pengujian alur bot.

Jalankan perintah:

```bash
python mock_server/mock_server.py
```

Server akan aktif di `http://localhost:8080`.

### Endpoint yang Tersedia:
* `GET /health` : Cek status server.
* `GET /api/scenarios` : Daftar seluruh skenario pengujian.
* `GET /api/scenario/{scenario_key}` : Ambil payload teknis dan pesan alert spesifik.
* `POST /api/scan` : Simulasi scanning file berdasarkan nama file atau tipe skenario.

### 4 Skenario Pengujian:
1. `scenario_1_apk_trojan`: Deteksi file APK Trojan bermodus undangan pernikahan/surat tilang.
2. `scenario_2_pdf_phishing`: Deteksi file PDF berisi tautan phishing dengan form input password.
3. `scenario_3_fake_extension`: Deteksi file berekstensi palsu (file `.pdf` yang sebenarnya adalah binary APK).
4. `scenario_4_clean_file`: Verifikasi dokumen sah yang bersih dari ancaman.

---

## 5. Pengujian dengan Postman

1. Buka aplikasi Postman.
2. Klik tombol **Import**.
3. Pilih file `mock_server/SENTINEL_Postman_Collection.json`.
4. Jalankan request yang tersedia untuk memicu respons tiap skenario secara instan.

---

## 6. Menjalankan Unit Test Micro-Scripts

Untuk menguji modul ekstraksi URL, perhitungan hash, dan heuristik DOM lokal:

```bash
python scripts/test_micro_scripts.py
```

---

## 7. WhatsApp Gateway (`wa_gateway/`)

Gateway WhatsApp memakai satu nomor sebagai **Bot Utama**. Nomor client lain
menautkan HP-nya ke bot utama ini supaya chat mereka ikut dipantau.

### Cara kerja penautan

WhatsApp hanya mengizinkan **HP utama** (device primary) untuk menautkan device
baru. Device yang ditautkan lewat QR **tidak bisa** menautkan device lain, dan
metode *Tautkan dengan Nomor Telepon* juga dibatasi satu linked device per nomor
sumber. Karena itu sistem ini **membalik arahnya**: HP client yang memindai QR,
bukan sebaliknya.

1. Client kirim `/startSentinel` ke nomor Bot Utama.
2. Bot membalas dengan **gambar QR** (berlaku 3 menit).
3. Client buka *WhatsApp → Setelan → Perangkat Tertaut → Tautkan Perangkat*,
   lalu pindai QR tersebut.
4. Sesi aktif; nomor client tercatat di `wa_gateway/wa_active_users.json`.

| Perintah | Efek |
|---|---|
| `/startSentinel` | Kirim QR tautan ke pengirim |
| `/stopSentinel <nomor>` | Hapus satu nomor dari daftar pantau |
| `/stopSentinel` | Cabut semua device tertaut (`logout()`) |

### Menautkan Bot Utama (login pertama)

Bot utama **belum bisa mengirim pesan apa pun** sebelum ia sendiri tertaut, jadi
QR login-nya tidak mungkin dikirim lewat chat. QR dicetak sebagai teks di terminal:

```bash
pm2 logs sentinel-wa-bot
# atau jalankan langsung: node index.js
```

Cari blok `🔑 BOT UTAMA BELUM TERTAUT`, lalu pindai QR-nya dari HP **nomor bot
utama** (*Setelan → Perangkat Tertaut → Tautkan Perangkat*). QR berganti otomatis,
jadi biarkan terminal tetap terbuka sampai muncul `🚀 Terhubung ke WhatsApp!`.

Setelah bot utama tertaut, barulah fitur `/startSentinel` untuk client bisa jalan.

> Kalau log berhenti di `Status Code: 428`, WhatsApp sedang menahan koneksi
> (cooldown anti-spam untuk device/IP baru). Tunggu beberapa menit dan **jangan**
> restart berulang — itu justru memperpanjang penalti.

### Menjalankan

```bash
cd wa_gateway
npm install
node index.js          # dev
pm2 start ../ecosystem.config.js --only sentinel-wa-bot   # produksi
```

> ⚠️ Jalankan **satu instance saja**. Dua proses yang memegang folder
> `auth_info_baileys` yang sama akan saling menendang koneksi (status 440) dan
> bisa merusak `creds.json`.

### Endpoint internal

`POST /api/send-message` (butuh header `X-API-Key`) — dipakai Sentinel Core untuk
mengirim alert ke nomor client. Body: `{ "number": "62812...", "message": "..." }`.

---

## 8. Struktur Direktori

```text
sentinel-threat-gateway/
├── docs/
│   ├── VIRUSTOTAL_SAFEBROWSING_API_DOSSIER.md  # Spesifikasi teknis API VirusTotal v3 & Safe Browsing
│   └── HERMES_PROMPT_ENGINEERING.md            # System Prompt dan format JSON untuk LLM Hermes
├── scripts/
│   ├── vt_client.py                           # Klien API VirusTotal v3 (Hash lookup & upload)
│   ├── safebrowsing_client.py                 # Klien Google Safe Browsing v4
│   ├── dom_phishing_detector.py               # Analisis heuristik DOM HTML (Deteksi form password)
│   ├── pdf_link_extractor.py                  # Ekstraktor hyperlink dari file PDF
│   └── test_micro_scripts.py                  # Skrip pengujian otomatis modul lokal
├── mock_server/
│   ├── dummy_payloads.json                    # Dataset 4 skenario ancaman untuk simulasi
│   ├── mock_server.py                         # HTTP Mock Server lokal
│   └── SENTINEL_Postman_Collection.json       # Koleksi pengujian siap impor di Postman
├── wa_gateway/
│   ├── index.js                               # Bot Utama WhatsApp (Baileys): QR linking & monitoring
│   ├── package.json                           # Dependensi Node.js gateway
│   └── wa_active_users.json                   # Daftar nomor client tertaut (runtime)
├── .env.example                               # Template konfigurasi environment variable
├── .gitignore                                 # Konfigurasi pengabaian file Git
├── ecosystem.config.js                        # Konfigurasi proses PM2 (FastAPI + WA bot)
├── LICENSE                                    # Lisensi MIT
├── README.md                                  # Dokumentasi utama proyek
└── requirements.txt                           # Daftar dependensi Python
```

---

## 9. Lisensi

Proyek ini dilisensikan di bawah lisensi MIT. Lihat file [LICENSE](LICENSE) untuk informasi lebih lanjut.
