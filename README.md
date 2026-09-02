# SENTINEL Threat Gateway

Panduan instalasi dan cara menjalankan modul analisis ancaman serta mock server untuk pengujian lokal.

---

## 1. Prasyarat Sistem

* Python 3.10 atau versi yang lebih baru
* Postman (opsional, untuk pengujian endpoint mock server)
* Git

---

## 2. Instalasi Dependensi

Buka terminal di direktori proyek dan jalankan perintah berikut:

```bash
pip install -r requirements.txt
```

Paket yang terpasang meliputi:
* `requests`: Klien HTTP untuk memanggil API eksternal.
* `beautifulsoup4`: Parser HTML untuk analisis heuristik phishing pada DOM web.
* `pypdf`: Parser dokumen PDF untuk ekstraksi tautan tersembunyi.
* `google-genai`: SDK resmi untuk orkestrasi peringatan Hermes AI.

---

## 3. Konfigurasi Environment Variable

Buat file `.env` atau atur environment variable di terminal sebelum menjalankan skrip integrasi publik:

```bash
# Windows PowerShell
$env:VIRUSTOTAL_API_KEY="masukkan_api_key_virustotal_disini"
$env:GOOGLE_SAFEBROWSING_API_KEY="masukkan_api_key_safebrowsing_disini"
$env:GEMINI_API_KEY="masukkan_api_key_gemini_disini"

# Linux / macOS / Git Bash
export VIRUSTOTAL_API_KEY="masukkan_api_key_virustotal_disini"
export GOOGLE_SAFEBROWSING_API_KEY="masukkan_api_key_safebrowsing_disini"
export GEMINI_API_KEY="masukkan_api_key_gemini_disini"
```

Catatan: Untuk menjalankan Mock Server dan pengujian lokal dasar, API Key di atas bersifat opsional.

---

## 4. Cara Menjalankan Mock Server

Mock server digunakan untuk pengujian respons instan tanpa bergantung pada kuota atau keterlambatan antrean API publik.

Jalankan server dengan perintah:

```bash
python mock_server/mock_server.py
```

Server akan aktif di `http://localhost:8080`.

### Endpoint yang Tersedia:
* `GET /health` : Memeriksa status kesehatan server.
* `GET /api/scenarios` : Menampilkan seluruh daftar skenario dummy yang tersedia.
* `GET /api/scenario/{scenario_key}` : Mengambil detail payload dan respons alert spesifik.
* `POST /api/scan` : Mengirim request simulasi file scan.

### Pilihan Skenario Pengujian:
1. `scenario_1_apk_trojan`: Deteksi file APK Trojan bermodus undangan pernikahan/surat tilang.
2. `scenario_2_pdf_phishing`: Deteksi dokumen PDF berisi form login dan password phishing.
3. `scenario_3_fake_extension`: Deteksi penyamaran ekstensi file (file PDF palsu yang berisi biner APK).
4. `scenario_4_clean_file`: Verifikasi dokumen PDF legal tanpa ancaman keamanan.

---

## 5. Pengujian dengan Postman

1. Buka aplikasi Postman.
2. Klik tombol **Import** di pojok kiri atas.
3. Pilih file `mock_server/SENTINEL_Postman_Collection.json`.
4. Jalankan request yang tersedia di dalam koleksi untuk menguji masing-masing skenario.

---

## 6. Cara Menjalankan Unit Test Micro-Scripts

Untuk memverifikasi fungsi ekstraktor tautan, perhitungan hash SHA-256, dan parser DOM heuristik:

```bash
python scripts/test_micro_scripts.py
```

Output yang diharapkan:

```text
[TEST 1] Testing SHA-256 calculation...
[OK] Hash generated: ...

[TEST 2] Testing DOM Heuristics on Mock URL...
[OK] Heuristic result: SUSPICIOUS
     Indicators: ['Domain menggunakan TLD berisiko tinggi: .xyz', ...]

[SUCCESS] All micro-script unit tests passed!
```

---

## 7. Struktur Direktori Proyek

* `docs/`
  * `VIRUSTOTAL_SAFEBROWSING_API_DOSSIER.md`: Dokumentasi spesifikasi API VirusTotal v3 dan Google Safe Browsing v4.
  * `HERMES_PROMPT_ENGINEERING.md`: Spesifikasi System Prompt dan format JSON untuk modul Hermes AI.
* `scripts/`
  * `vt_client.py`: Modul pengecekan hash dan upload file ke VirusTotal API v3.
  * `safebrowsing_client.py`: Modul pemindaian URL menggunakan Google Safe Browsing API v4.
  * `dom_phishing_detector.py`: Modul analisis DOM HTML untuk deteksi formulir pencurian password.
  * `pdf_link_extractor.py`: Modul ekstraksi hyperlink dari file PDF.
  * `test_micro_scripts.py`: Skrip pengujian otomatis untuk modul lokal.
* `mock_server/`
  * `mock_server.py`: Server HTTP lokal untuk simulasi alur scanning.
  * `dummy_payloads.json`: Data pengujian 4 skenario ancaman.
  * `SENTINEL_Postman_Collection.json`: Koleksi request pengujian untuk Postman.
* `requirements.txt`: Daftar dependensi Python.
