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

## 7. Struktur Direktori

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
├── .env.example                               # Template konfigurasi environment variable
├── .gitignore                                 # Konfigurasi pengabaian file Git
├── LICENSE                                    # Lisensi MIT
├── README.md                                  # Dokumentasi utama proyek
└── requirements.txt                           # Daftar dependensi Python
```

---

## 8. Lisensi

Proyek ini dilisensikan di bawah lisensi MIT. Lihat file [LICENSE](LICENSE) untuk informasi lebih lanjut.
