# Rencana: Pemindai Isi File SENTINEL

**Tanggal:** 2026-09-26
**Branch kerja:** `dev/rama`
**Penyusun:** Claude (arsitektur + keamanan)
**Status:** ✅ **Fase 0–6 selesai dikerjakan** di `dev/rama` (lihat [§11 Hasil](#11-hasil-pengerjaan)). Kode ClamAV sudah jadi dan sudah diuji terhadap ClamAV sungguhan. Yang tersisa di sisi server: memasang `clamav-daemon` dan mengisi `.env` (lihat §8).

---

## 1. Latar belakang: keresahan yang ingin dijawab

Dari hasil pengujian pemilik proyek:

> "PDF itu memakan waktu kurang lebih 3 menit … apakah blocking kalau ada banyak request?"
> "Baru test APK juga lama, entah karena memang tidak ada virus atau bagaimana."
> "Ekspektasiku: dia **baca isinya**. Kalau ada hal yang membahayakan, langsung dideteksi berbahaya, **bukan hanya link**. Semua file, termasuk HTML dan ZIP."
> "Bisa saja APK-nya memang aplikasi sungguhan. Tidak bisakah masuk ke APK dan melihat isinya sebelum user klik?"

Pengujian link dari grup dan dari nomor mana pun sudah berjalan (lihat `laporan_claude.md`). Rencana ini khusus untuk **file**.

---

## 2. Kondisi sekarang (hasil investigasi)

### 2.1 Yang sebenarnya diperiksa untuk setiap jenis file

| File | Yang sudah diperiksa | Yang belum diperiksa |
|---|---|---|
| PDF | Link di dalamnya saja | JavaScript, aksi otomatis (`/OpenAction`, `/Launch`), file tersisip, form, QR |
| Word/Excel/PPT | Makro, link tersembunyi | Template jarak jauh, DDE, objek OLE |
| ZIP/RAR/7z | Nama file di dalamnya, zip bomb, arsip berpassword, hash arsip | Isi file di dalamnya (APK di dalam ZIP tidak dibuka) |
| APK/EXE | Hash ke VirusTotal (hanya malware yang sudah terkenal) | Isi aplikasi |
| HTML, JS, BAT, SCR, MSI, JAR | Tidak ada | Semuanya |
| Gambar/video | Caption | QR code di dalam gambar |

Kesimpulannya: yang berjalan sekarang adalah **pemindai link dan hash**, belum **pemindai isi file**.

### 2.2 Bug yang ditemukan saat investigasi

| # | Bug | Dampak | Bukti |
|---|---|---|---|
| B1 | Tanda terima upload VirusTotal (`{"type":"analysis","id":…}`) dibaca sebagai **"bersih di semua mesin"** | APK berbahaya yang **masih baru** (belum dikenal VirusTotal), yaitu modus paling umum, justru yang paling mungkin lolos | `vt_client.upload_and_scan_file_vt` mengembalikan `checked: True` tanpa `positives`, lalu `main.py:698` membacanya sebagai 0. Direproduksi dengan fungsi asli |
| B2 | Jenis file ditentukan dari **ekstensi**, dan cabang VirusTotal peka huruf besar/kecil | `Undangan.APK` tidak dicek. APK yang dinamai `.pdf` atau tanpa ekstensi masuk ke jalur yang salah | `main.py:590` tanpa `.lower()`. Semua cabang memakai `endswith` |
| B3 | Lampiran di atas 32 MB tidak diunduh **dan tidak dilaporkan** | Pesan hilang tanpa alert | `unduhKeKarantina` mengembalikan `null` |
| B4 | Client LLM memakai `max_retries` default (2) | Saat API Panitia lambat, satu panggilan bisa tertahan ± 45 detik sebelum pindah ke DeepSeek | `ai_hermes.py`, `openai` 3.19.2 `DEFAULT_MAX_RETRIES = 2` |
| B5 | Penanda versi `_KODE_VERSI` tidak berubah sejak `main` | Dari log tidak bisa dipastikan versi mana yang berjalan di server | `main` dan `dev/rama` sama-sama `agent-2026-09-23` |
| B6 | Upload ke VirusTotal membagikan file ke komunitas VT | Arsip berisi dokumen **pribadi** user bisa terbaca pengguna VirusTotal berbayar | Upload berlaku untuk `.zip/.rar/.7z`, bukan hanya program |

### 2.3 Kecepatan (diukur dengan server uvicorn sungguhan; panggilan jaringan ditiru dengan latensi wajar)

| Kasus | Waktu |
|---|---|
| PDF 5 / 20 / 40 link | ± 53 dtk / ± 2 mnt / ± 3,8 mnt |
| 3 PDF bersamaan, kode lama (`main`) | ± 6,4 mnt: **diproses satu per satu**, dan server membeku |
| 3 PDF bersamaan, `dev/rama` | ± 2,1 mnt: paralel |
| APK yang belum dikenal VirusTotal | ± 1–1,5 mnt, **tanpa vonis** (lihat B1) |

Rumus PDF: ± 25 dtk (Hermes) + ± 4,4 dtk × jumlah link. Penyebabnya: link dicek satu per satu dan jumlahnya tidak dibatasi. Hermes bukan penyebab utama.

---

## 3. Sasaran

1. **Membaca isi file**, bukan hanya link, untuk semua jenis file yang lazim dikirim lewat WhatsApp.
2. **Cepat.** Alert untuk file dengan tanda bahaya jelas keluar **di bawah 30 detik**. Batas keras satu analisis adalah **90 detik**; kalau terlewati, hasil yang sudah ada tetap dikirim.
3. **Jujur.** "Tidak bisa diperiksa" tidak pernah dilaporkan sebagai "aman". Tidak ada lagi vonis bersih palsu.
4. **Bertingkat.** Vonis berdasarkan bukti: CRITICAL / HIGH / SUSPICIOUS / pengingat ringan / senyap. Tidak semua file dianggap berbahaya.
5. **Menjaga privasi.** Dokumen pribadi user tidak pernah diunggah ke layanan pihak ketiga.
6. **Terukur.** Setiap tahap mencatat durasinya, dan setiap fitur punya uji offline di CI.

Batas yang harus disampaikan jujur ke pengguna: **tidak ada pemindai yang mendeteksi 100%.** Malware yang dienkripsi, diacak, atau baru mengunduh kode jahatnya setelah terinstal bisa lolos dari analisis statis. Untuk menangkapnya dibutuhkan *sandbox* (menjalankan file di emulator), yang di luar cakupan rencana ini.

---

## 4. Arsitektur baru: pemindaian berlapis

```
File masuk (dari gateway, sudah di karantina)
  │
  ├─ Tahap 0  Kenali jenis file dari ISI (magic bytes), bukan dari nama      [lokal, < 1 dtk]
  │           → "Undangan.pdf" yang ternyata APK langsung jadi sinyal penyamaran
  │
  ├─ Tahap 1  Sidik jari & cache: SHA-256 → sudah pernah dianalisis?         [lokal, < 1 dtk]
  │
  ├─ Tahap 2  Mesin antivirus lokal: ClamAV (semua jenis file)               [lokal, 1–3 dtk]
  │
  ├─ Tahap 3  Pembongkar khusus per jenis (lihat §5)                         [lokal, 1–5 dtk]
  │           APK · PDF · HTML · Arsip (rekursif) · Office · Gambar (QR) · Skrip
  │
  ├─ Tahap 4  Reputasi: hash ke VirusTotal + MalwareBazaar                   [jaringan, 1–3 dtk]
  │           (upload ke VT HANYA untuk program, tidak pernah untuk dokumen)
  │
  ├─ Tahap 5  Link yang ditemukan di isi file: dicek PARALEL, dibatasi        [jaringan, 5–15 dtk]
  │
  ├─ ⚡ ALERT AWAL: kalau Tahap 0–4 sudah menemukan bukti CRITICAL, alert dikirim SEKARANG
  │
  └─ Tahap 6  Hermes merangkum temuan dan menjelaskannya dalam bahasa awam    [LLM, ≤ 60 dtk]
              (batas waktu keras; kalau lewat, alert memakai ringkasan deterministik)
```

Implementasinya berupa satu modul orkestrator baru, `scripts/file_scanner.py`. Setiap pembongkar mengembalikan bentuk data yang sama:

```python
{"ok": bool,              # False = TIDAK BISA diperiksa (bukan "aman")
 "jenis": "apk",
 "temuan": [{"kode": "APK_BACA_SMS", "tingkat": "HIGH",
             "penjelasan": "Aplikasi minta izin membaca SMS (OTP)"}],
 "url": [...],            # link yang ditemukan di isi file, untuk Tahap 5
 "anak": [...],           # file di dalam arsip, dipindai ulang secara rekursif
 "durasi_ms": 812}
```

Vonis akhir diambil dari **temuan terparah**. Hermes tidak bisa menurunkannya (aturan yang sama dengan kontrak status yang sudah berjalan).

---

## 5. Rincian per jenis file

### 5.1 APK: dibuka tanpa dijalankan (androguard)

| Yang dibaca | Temuan | Tingkat |
|---|---|---|
| Izin `RECEIVE_SMS` / `READ_SMS` + `INTERNET` | Bisa mencuri OTP | HIGH |
| String `api.telegram.org/bot` atau token bot di kode | Data dikirim ke bot Telegram (pola "undangan.apk") | CRITICAL |
| Gabungan pencuri SMS + pengirim ke Telegram | Pola pencuri OTP yang dikenal | CRITICAL |
| `BIND_ACCESSIBILITY_SERVICE` | Bisa membaca dan mengendalikan layar | HIGH |
| `BIND_DEVICE_ADMIN`, `REQUEST_INSTALL_PACKAGES`, `SYSTEM_ALERT_WINDOW` | Mengunci HP, memasang aplikasi lain, overlay login palsu | HIGH |
| Ikon disembunyikan (tanpa launcher activity) | Bersembunyi setelah terinstal | HIGH |
| Sertifikat debug atau buatan sendiri + nama meniru instansi (bank, kurir, "Undangan", "Tilang") | Penyamaran | SUSPICIOUS → HIGH bila digabung temuan lain |
| APK di dalam ZIP/RAR | Penyamaran lewat arsip | ikut tingkat APK-nya |
| APK rusak atau tidak bisa dibongkar | Tidak bisa diperiksa | SUSPICIOUS ("tidak bisa diperiksa, jangan instal") |

**Kebijakan APK tanpa tanda bahaya** (keputusan pemilik proyek, 2026-09-26): tetap dikirim **pengingat ringan**, misalnya: "Anda menerima aplikasi (APK) dari chat. Tidak ditemukan tanda bahaya, tapi hanya instal kalau Anda yakin sumbernya. Aplikasi resmi ada di Play Store." Pengingat ini tidak memakai kata "berbahaya", dan tidak memanggil Hermes (cepat, tanpa biaya LLM).

### 5.2 PDF

| Yang dibaca | Tingkat |
|---|---|
| JavaScript (`/JS`, `/JavaScript`) | HIGH |
| Aksi otomatis saat dibuka (`/OpenAction`, `/AA`) yang menjalankan JS atau membuka link | HIGH |
| `/Launch` (menjalankan program) | CRITICAL |
| File tersisip (`/EmbeddedFile`), lalu dipindai ulang secara rekursif | ikut hasil file tersisip |
| Form yang mengirim data ke domain luar | SUSPICIOUS |
| Link (sudah ada), sekarang dibatasi dan dicek paralel | ikut hasil link |
| PDF terenkripsi atau rusak | SUSPICIOUS ("tidak bisa diperiksa") |

### 5.3 HTML / HTM / SVG (lampiran halaman login palsu)

Pendeteksi phishing yang sudah ada (`dom_phishing_detector`) dipakai ulang untuk **file lokal**, tidak perlu mengambil halaman dari internet:

| Yang dibaca | Tingkat |
|---|---|
| Form berisi field password yang dikirim ke domain lain | HIGH |
| Peniruan merek bank/e-wallet/instansi (judul, logo, teks) + form login | CRITICAL |
| JavaScript teracak (`eval`, `atob`, `unescape`, `document.write` dengan string panjang) | HIGH |
| Redirect otomatis (`meta refresh`, `location=`) ke domain luar | SUSPICIOUS |
| SVG yang berisi `<script>` | HIGH |

### 5.4 Arsip ZIP/RAR/7z/TAR: rekursif

- **Isi** di dalam arsip dibongkar dan setiap file dipindai dengan pembongkar yang sesuai (APK → §5.1, HTML → §5.3, dan seterusnya).
- Batasnya tetap berlaku: kedalaman arsip bersarang maksimal 2, maksimal 50 file, ukuran total ekstrak maksimal 100 MB, dan pengaman zip bomb yang sudah ada.
- Arsip berpassword dengan password disebut di pesan → dicoba dibuka dengan password itu. Kalau tidak bisa dibuka → SUSPICIOUS ("arsip terkunci, pola umum untuk menghindari antivirus").
- Temuan yang sudah ada (program menyamar di antara dokumen) tetap dipertahankan.

### 5.5 Office

Yang sudah ada tetap dipakai (makro, link tersembunyi). Tambahannya:

- template jarak jauh (`attachedTemplate` dengan `TargetMode="External"`): HIGH;
- DDE / `DDEAUTO`: HIGH;
- objek OLE tersisip (dipindai ulang secara rekursif).

### 5.6 Program dan skrip (EXE, MSI, JAR, BAT, CMD, PS1, VBS, JS, SCR)

- ClamAV + hash VirusTotal + MalwareBazaar.
- Pola perintah berbahaya di skrip: PowerShell unduh-lalu-jalankan, `-EncodedCommand`, `certutil -decode`, `mshta`, `regsvr32 /i:http`: HIGH.
- Kebijakan: program Windows dan skrip yang dikirim lewat chat **minimal** SUSPICIOUS. Pengguna awam tidak punya alasan menjalankan `.scr` atau `.bat` dari chat.

### 5.7 Gambar

- Baca QR code (`opencv-python-headless`, tanpa library sistem), lalu link-nya dicek seperti link biasa. Modus: "scan QR untuk klaim hadiah".
- File yang mengaku gambar tapi isinya program (Tahap 0): CRITICAL.

### 5.8 Semua jenis file (Tahap 2)

**ClamAV** memindai semua file dengan database signature yang diperbarui otomatis (`freshclam`). Kalau ada hasil positif → CRITICAL, dengan nama malware-nya.

---

## 6. Kecepatan

| # | Perubahan | Dampak |
|---|---|---|
| K1 | Link dicek **paralel** (8 sekaligus) | PDF 40 link: ± 3,8 mnt → di bawah 1 mnt |
| K2 | Link dari isi file dideduplikasi per domain dan **dibatasi 15**. Sisanya dicatat untuk Hermes | Waktu terbatas walau PDF berisi ratusan link |
| K3 | **Batas waktu total** 90 dtk per analisis; Hermes maksimal 60 dtk | Tidak ada lagi analisis yang berjalan bermenit-menit |
| K4 | **Alert awal** saat bukti CRITICAL sudah ada, tanpa menunggu Hermes | Alert APK pencuri OTP dalam hitungan detik |
| K5 | `max_retries` LLM = 1, timeout lebih ketat, pindah ke DeepSeek lebih cepat | Hilangnya jeda ± 45 dtk saat API Panitia bermasalah |
| K6 | Cache hasil per SHA-256 / URL / domain (TTL 24 jam) | File yang sama di grup berisi banyak client hanya dianalisis sekali |
| K7 | Batas jumlah analisis bersamaan (misalnya 4) + antrean | Tidak terkena batas kuota VirusTotal dan LLM saat ramai |
| K8 | Log durasi per tahap + `_KODE_VERSI` dinaikkan | Tahap yang lambat terlihat di log server, dan versi yang berjalan bisa dipastikan |

---

## 7. Fase pengerjaan

Setiap fase ditutup dengan: uji offline yang **mengharapkan perilaku benar**, kontrol negatif (uji dijalankan ke kode lama dan harus gagal), seluruh suite hijau, lalu commit dan push ke `dev/rama`.

**Sampel uji:** hanya file buatan sendiri yang meniru **pola** berbahaya (APK sintetis dengan izin SMS dan string bot Telegram palsu, HTML login palsu ke domain `.invalid`, PDF dengan `/JavaScript` yang tidak berbuat apa-apa). Untuk menguji deteksi antivirus dipakai **EICAR**, file uji standar industri yang tidak berbahaya. **Malware sungguhan tidak pernah masuk ke repo.**

| Fase | Isi | Butuh admin server? | Ukuran |
|---|---|---|---|
| **0: perbaikan kritis** | B1 (vonis bersih palsu → "belum ada vonis" + cek ulang hasil VT di latar belakang + alert susulan), B2 (jenis file dari isi + tidak peka huruf besar/kecil), B3 (alert untuk file > 32 MB), B4/K5, B5/K8, B6 (upload VT hanya untuk program) | Tidak | Kecil |
| **1: fondasi & kecepatan** | Orkestrator `file_scanner.py` + bentuk temuan seragam, K1–K4, K6 | Tidak | Sedang |
| **2: APK** | Pembongkar APK (androguard) + kebijakan pengingat ringan + APK di dalam arsip | Tidak (library Python) | Sedang |
| **3: HTML, PDF dalam, arsip rekursif, Office, skrip** | §5.2–5.6 | Tidak | Sedang–besar |
| **4: ClamAV + MalwareBazaar** | Tahap 2 dan reputasi tambahan | **Ya** (lihat §8) | Kecil (kode), tergantung server |
| **5: QR di gambar** | §5.7 | Tidak | Kecil |
| **6: skala** | K7, antrean persisten, uji beban | Mungkin (Redis?) | Sedang |

Fase 0–3 dan 5 bisa dikerjakan tanpa menunggu admin server. Dependensi Python baru (`androguard`, `opencv-python-headless`) cukup dipasang lewat `pip install -r requirements.txt` saat deploy.

---

## 8. Pertanyaan untuk admin server (untuk Fase 4)

ClamAV adalah antivirus open-source (GPL) yang berjalan sebagai layanan di server, lalu dipanggil SENTINEL lewat socket lokal. Perkiraan kebutuhannya:

- **RAM:** ± 1–1,5 GB untuk database signature. Saat database diperbarui, pemakaian bisa naik sesaat hingga ± 2× kecuali reload bertahap dimatikan (`ConcurrentDatabaseReload no`, sebagai gantinya pemindaian terjeda sebentar saat reload).
- **Disk:** ± 500 MB untuk database.
- **Jaringan:** `freshclam` mengunduh pembaruan dari `database.clamav.net` beberapa kali sehari.

Tolong tanyakan:

1. **Spesifikasi server:** total RAM, RAM yang biasanya terpakai, ada swap atau tidak, jumlah vCPU, dan sisa disk.
2. **OS dan versinya** (Ubuntu/Debian berapa?), dan versi Python yang dipakai venv produksi.
3. Boleh memasang paket sistem? `sudo apt install clamav clamav-daemon` lalu `sudo systemctl enable --now clamav-daemon clamav-freshclam`.
4. Server boleh mengakses `database.clamav.net` (pembaruan ClamAV) dan `mb-api.abuse.ch` (MalwareBazaar)? Ada firewall untuk koneksi keluar?
5. Setuju pakai **`ConcurrentDatabaseReload no`** untuk menghemat RAM, dengan konsekuensi pemindaian terjeda beberapa detik saat database diperbarui?
6. Proses SENTINEL (pm2) berjalan sebagai user apa? User itu perlu akses **baca-tulis ke socket `clamd`** (biasanya cukup ditambahkan ke grup `clamav`). Akses clamd ke folder `quarantine/` **tidak** diperlukan: file dikirim lewat socket (`INSTREAM`).
7. ~~Redis~~ **Tidak diperlukan.** Antrean persisten memakai SQLite (`data/antrean.sqlite`); cukup pastikan folder `data/` bisa ditulis user pm2.
8. Untuk MalwareBazaar dibutuhkan **API key gratis** dari abuse.ch. Siapa yang mendaftarkan dan menyimpannya di `.env` server (`MALWAREBAZAAR_API_KEY`)?

**Konfigurasi yang dibutuhkan setelah clamd terpasang** (sudah diuji dengan ClamAV 1.4.3 sungguhan):

```
# /etc/clamav/clamd.conf
StreamMaxLength 40M     # WAJIB: bawaan 25M, gateway mengirim file sampai 32 MB.
                        # Terbukti: di atas batas ini clamd MEMUTUS koneksi.
LocalSocket /var/run/clamav/clamd.ctl   # bawaan Ubuntu; SENTINEL mencarinya otomatis
```

```
# .env SENTINEL (kosongkan kalau memakai socket bawaan Ubuntu)
CLAMD_SOCKET=/var/run/clamav/clamd.ctl
```

**File besar (perbaikan 2026-09-26, kasus APK 44 MB):** gateway kini mengunduh dokumen sampai 150 MB (`SENTINEL_BATAS_UNDUH_MB`). Supaya ClamAV ikut memindai file sebesar itu, naikkan `StreamMaxLength 160M` di `clamd.conf` **dan** set `CLAMD_BATAS_MB=160` di `.env`. Kalau dibiarkan 40, file di atas 40 MB tidak dikirim ke ClamAV (dicatat "tidak dipindai ClamAV"), tetapi tetap dibongkar pemeriksa lain (APK, arsip, dll.) dan dicek hash-nya.

Cara memastikan dari server: `echo PING | socat - UNIX-CONNECT:/var/run/clamav/clamd.ctl` harus membalas `PONG`, lalu log Core menampilkan `-> ClamAV: bersih` (bukan `[!] ClamAV tidak memindai`) untuk file yang masuk.

Kalau RAM tidak cukup untuk ClamAV, SENTINEL tetap berjalan: file dilaporkan "tidak dipindai ClamAV" (bukan bersih), dan semua pemeriksa lain (APK, PDF, HTML, arsip, Office, skrip, QR, VirusTotal, MalwareBazaar) tetap aktif.

---

## 9. Keputusan

| Keputusan | Status |
|---|---|
| APK tanpa tanda bahaya tetap mendapat pengingat ringan | ✅ Disetujui pemilik proyek (2026-09-26) |
| Program/skrip Windows dari chat minimal SUSPICIOUS | ✅ Disetujui pemilik proyek (2026-09-26) |
| Dokumen tidak pernah diunggah ke VirusTotal (hanya program) | ✅ Disetujui pemilik proyek (2026-09-26) |
| ClamAV di server | Kode ✅ selesai & teruji; pemasangan menunggu admin server (§8) |
| Urutan pengerjaan | ✅ Fase 0 → 6 semua dikerjakan (Fase 4 tidak perlu menunggu server: diuji dengan clamd lokal + CI) |

---

## 10. Kriteria selesai

- APK sintetis dengan izin SMS + string bot Telegram → alert **CRITICAL dalam < 30 dtk**, dengan alasan dalam bahasa awam.
- APK sintetis tanpa tanda bahaya → **pengingat ringan**, tidak disebut berbahaya.
- APK yang dinamai `Undangan.pdf` → dikenali sebagai APK dan dianggap penyamaran.
- ZIP berisi APK berbahaya → terdeteksi lewat isi di dalamnya.
- HTML login palsu yang meniru bank → CRITICAL.
- PDF dengan `/JavaScript` atau `/Launch` → HIGH/CRITICAL; PDF biasa berisi 40 link → selesai **< 60 dtk**.
- File EICAR dalam bentuk apa pun (langsung, di ZIP, berganti nama) → CRITICAL (Fase 4).
- Tidak ada lagi "bersih di semua mesin" untuk file yang belum dianalisis VirusTotal.
- Dokumen tidak pernah diunggah ke pihak ketiga.
- File yang tidak bisa diperiksa → dilaporkan "tidak bisa diperiksa", tidak pernah "aman".
- Semua uji offline hijau di CI, dan kontrol negatif ke kode lama gagal.

**Status:** semua kriteria di atas terpenuhi dan dijaga uji (lihat §11). Kriteria EICAR diuji di CI Linux; di Windows, Defender menghapus EICAR sebelum sempat dipindai, jadi uji lokal memakai penanda uji yang setara.

---

## 11. Hasil pengerjaan

### Commit

| Commit | Fase | Isi |
|---|---|---|
| `b2540ff` | 0 | Vonis VirusTotal jujur + alert susulan, jenis file dari isi, lampiran besar dilaporkan, retry LLM, penanda versi, dokumen tidak diunggah |
| `3b19e1a` | 1 | Cek link paralel, batas link, batas waktu, alert awal CRITICAL, cache + penggabungan pesan identik |
| `0c7d7ab` | 2 | Pembongkar APK (parser AXML sendiri) + pengingat APK bersih |
| `b6c8302` | 3 | HTML/SVG, isi aktif PDF (termasuk object stream), arsip rekursif + bom kompresi + sandi dari pesan, Office lanjutan & format lama, skrip |
| `bfe328f` | 4 | ClamAV (clamd INSTREAM) + MalwareBazaar, diuji dengan clamd sungguhan |
| `df81a50` | 5 | QR code di gambar |
| (commit ini) | 6 | Batas analisis bersamaan, antrean persisten SQLite, alat uji beban |

### Pengukuran (server uvicorn sungguhan, latensi jaringan tiruan yang wajar)

| Kasus | Sebelum | Sesudah |
|---|---|---|
| PDF 40 link | ± 3,8 menit | ± 40 dtk |
| PDF 20 link | ± 2 menit | ± 38 dtk |
| 3 PDF bersamaan | ± 6,4 menit (kode `main`) | ± 38 dtk |
| APK pencuri OTP | ± 1–1,5 mnt, lalu vonis "bersih" palsu | alert CRITICAL dalam hitungan detik, tanpa Hermes |
| Lonjakan 10 client (50 permintaan sekaligus), slot 4 | — | 50/50 alert, 23 analisis (penggabungan), p50 127 dtk, p95 205 dtk |
| Lonjakan 10 client, slot 8 | — | 50/50 alert, p50 67 dtk, p95 109 dtk |
| Lonjakan 25 client (125 permintaan), slot 8 | — | 125/125 alert, 53 analisis, p50 230 dtk |

Kapasitas kasar: ± `slot × 2` analisis per menit dengan Hermes ± 25 dtk. Lonjakan adalah kasus terburuk (semua pesan tiba di detik yang sama); lalu lintas nyata tersebar. Uji ulang kapan saja: `python scripts/uji_beban.py --client 10 --slot 8`.

### Cara verifikasi

- **Uji mutasi** di setiap fase: tiap perbaikan dikembalikan ke perilaku lama di salinan terpisah, dan harus ada uji yang gagal. Mutasi yang sempat lolos (balasan ERROR clamd, cadangan pembaca QR, batas waktu antre) menjadi uji baru.
- **Kontrol negatif**: uji gateway dijalankan terhadap commit sebelumnya dan harus gagal pada fitur baru.
- **ClamAV sungguhan**: 1.4.3 di Windows (lokal) dan Ubuntu (job CI `test-clamav`), dengan database uji `scripts/clamav_uji/`.
- **APK asli**: parser AXML divalidasi terhadap APK F-Droid (28 izin, 25 activity). Validasi ini juga mengoreksi kalibrasi: izin pasang-aplikasi dan overlay yang berdiri sendiri kini SUSPICIOUS, karena aplikasi sah memakainya.

### Temuan tambahan selama pengerjaan

- **gzip berisi nol** (bom kompresi paling umum) terbaca sebagai "tar kosong yang sah" dan lolos. Sekarang: CRITICAL.
- **clamd memutus koneksi** untuk file di atas `StreamMaxLength`, bukan membalas pesan. Sekarang dilaporkan jelas sebagai "tidak dipindai".
- **VBScript** memanggil `.Run` tanpa kurung, sehingga pola awal melewatkannya.
- **Crash Hermes** dulu berarti tidak ada alert sama sekali. Sekarang ringkasan pemindai tetap dikirim.

### Batas yang tetap berlaku

- Analisis statis tidak menangkap malware yang dienkripsi (packer) atau yang mengunduh kode jahatnya setelah terinstal. Packer yang dikenal dilaporkan sebagai SUSPICIOUS.
- Cek ulang hasil VirusTotal (alert susulan) dijadwalkan di memori; jadwal itu hilang kalau Core restart dalam 8 menit setelah unggah.
- Arsip RAR dan 7z hanya dibongkar isinya kalau `rarfile`+`unrar` / `py7zr` terpasang (opsional). Tanpa itu, sinyal lama (nama isi, terkunci sandi) tetap berlaku.
