# Panduan Setup Server — SENTINEL Threat Gateway

Ditulis 2026-09-23. Menggantikan berkas kosong sebelumnya.

Panduan ini untuk server Linux (Ubuntu/Debian). Kalau servernya Windows,
lompati bagian systemd dan pakai `start.bat` / PM2 seperti biasa.

---

## 0. Baca dulu: dua hal yang gampang bikin gagal

**1. Jangan pernah commit `auth_info_baileys_*/`.**
Folder itu berisi kredensial WhatsApp yang masih hidup (`noiseKey`,
`signedIdentityKey`, `signedPreKey`, `advSecretKey`). Siapa pun yang punya
berkas itu bisa menyamar sebagai device yang tertaut. `.gitignore` sudah
memperbaikinya (2026-09-23) — sebelumnya baris `auth_info_baileys/` **tidak**
cocok dengan folder per-nomor, sehingga ikut ter-commit.

Sebelum commit apa pun, pastikan:

```bash
git status --short | grep -E "auth_info|\.env$" && echo "BERHENTI — ada kredensial" || echo "aman"
```

**2. Dua `.env` harus ada dan isinya sama.**
`main.py` (Python) membaca `./.env`. `wa_gateway/index.js` (Node) membaca
`wa_gateway/.env` lewat `--env-file=../.env` di `ecosystem.config.js` **dan**
lewat `dotenv` bawaan. Kalau salah satu tidak ada, gejalanya membingungkan:
satu komponen jalan, satunya mati tanpa pesan jelas.

---

## 1. Prasyarat

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip nodejs npm git
node -v    # minimal v18, disarankan v20+
```

PM2 (opsional tapi disarankan agar tahan putus SSH):

```bash
sudo npm install -g pm2
```

---

## 2. Ambil kode

```bash
git clone https://github.com/Sancaaa/sentinel-threat-gateway.git
cd sentinel-threat-gateway
```

Kalau repo sudah ada di server, **jangan** `git pull` begitu saja — lihat §6.
Sesi WhatsApp yang sudah tertaut tidak boleh hilang.

---

## 3. Dependensi Python

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

`requirements.txt` sudah memuat: `requests`, `beautifulsoup4`, `pypdf`,
`fastapi`, `uvicorn`, `openai`, `python-dotenv`, `pyTelegramBotAPI`, serta tool
agent `ddgs`, `dnspython`, dan `python-whois`.

**Wajib — tool agent Hermes.** Tiga paket ini dipakai tool agent dan **bukan
opsional** kalau ingin OSINT serta intelijen domain berfungsi:

| Paket | Dipakai untuk | Kalau tidak terpasang |
|---|---|---|
| `ddgs` | `osint_search` | OSINT mati — dan pencarian HTML DuckDuckGo diblokir dari IP datacenter (balas `202` kosong) |
| `dnspython` | `dns_lookup` | tool domain untuk cek keberadaan domain mati |
| `python-whois` | `whois_lookup` | tool umur domain mati — padahal ini bukti phishing paling kuat yang tersedia |

Ketiganya sudah ada di `requirements.txt`, jadi `pip install -r requirements.txt`
sudah cukup. Verifikasi setelah deploy dengan skrip pemeriksa:

```bash
python scripts/verify_deploy.py
```

Skrip ini memeriksa dependensi, memastikan kode yang jalan **memang versi
terbaru** (bukan kode lama yang tertinggal), lalu menguji perilaku tiap tool
sungguhan — termasuk bahwa Safe Browsing benar-benar mendeteksi, bukan sekadar
"selalu balas bersih". Harapan akhirnya:

```
HASIL: 16 LULUS, 1 dilewati, 0 gagal
```

**Angkanya bisa berbeda di tempat lain, dan itu normal.** Ada tiga keadaan,
bukan dua: **lulus**, **gagal**, dan **dilewati**. Yang ketiga berarti "belum
teruji di sini" — bukan "berhasil". Kalau `osint_search` dilewati karena
jaringan, jalankan skrip ini di server; di sana DNS-nya bersih dan uji itu
jalan penuh.

> **`osint_search` gagal ~40% di laptop ini, dan itu bukan bug kode.**
> DNS jaringan lokal mengembalikan IP yang salah untuk `duckduckgo.com`
> (resolver lokal → `202.3.218.137`; resolver publik → `172.67.190.60` /
> Cloudflare). Jalur cadangan `scraping-html` bahkan gagal dengan
> `SSLCertVerificationError` — sertifikat yang dipersembahkan bukan milik
> DuckDuckGo, yang justru **membuktikan** hijacking-nya.
>
> Percobaan ulang 3x sempat dicoba dan **tidak menyelesaikannya**: 2 dari 15
> masih gagal, dan latensi rata-rata naik dari ~5 detik ke **11,7 detik**
> (terburuk 34 detik). Percobaan ulang dihapus. Yang benar adalah memperbaiki
> DNS laptop, bukan menambah retry di dalam kode.

> **Kenapa perlu skrip terpisah.** Log boot uvicorn **identik** antara kode lama
> dan kode baru (`Application startup complete` selalu sama). Jadi "server
> hidup" tidak membuktikan apa pun soal versi kode. Skrip ini memeriksa penanda
> yang hanya ada di kode baru.

> **Catatan terminal Windows.** Modul `ai_hermes` memaksa stdout/stderr ke UTF-8
> saat diimpor, karena terminal Windows default (cp1252) tidak bisa mencetak
> emoji di log. Tanpa itu, log OSINT akan melempar `UnicodeEncodeError` **di
> dalam `try` penyelamat kegagalan** — sehingga OSINT yang berhasil dilaporkan
> sebagai "semua penyedia gagal". Di server Linux masalah ini tidak pernah
> muncul.

> Kalau `osint_search` melaporkan `penyedia: scraping-html`, artinya `ddgs`
> tidak terpasang dan sistem jatuh ke cadangan yang rapuh — pasang `ddgs`.
> Kalau `penyedia: None`, semua penyedia gagal; **jangan** tafsirkan itu sebagai
> "domain bersih", dan jangan matikan verifikasi SSL untuk menembusnya.

**Opsional — PyMuPDF.** `scripts/pdf_link_extractor.py` mencoba `pypdf` dulu,
lalu `fitz` (PyMuPDF), lalu regex mentah. Karena semuanya dibungkus
`try/except`, ketiadaan `fitz` **tidak** membuat crash — tapi ekstraksi link
dari PDF jadi kurang akurat (hanya andal untuk anotasi `/Annots`).

```bash
pip install PyMuPDF    # opsional, memperbaiki ekstraksi link PDF
```

---

## 4. Dependensi Node

```bash
cd wa_gateway
npm install
cd ..
```

`package-lock.json` sudah ada, jadi `npm ci` lebih deterministik:

```bash
cd wa_gateway && npm ci && cd ..
```

---

## 5. Konfigurasi `.env`

Salin dari contoh, lalu isi:

```bash
cp .env.example .env
nano .env
```

Kunci yang **wajib** diisi:

| Variabel | Catatan |
|---|---|
| `SENTINEL_WEBHOOK_API_KEY` | **Wajib.** Generate: `python3 -c "import secrets; print(secrets.token_urlsafe(32))"` |
| `VIRUSTOTAL_API_KEY` | Untuk Lapis 4 |
| `DEEPSEEK_API_KEY` | LLM utama untuk Hermes agent |
| `GOOGLE_SAFEBROWSING_API_KEY` | Lihat peringatan di bawah |
| `SENTINEL_QUARANTINE_DIR` | Default `./quarantine` |

Kunci **opsional**:

| Variabel | Catatan |
|---|---|
| `PANITIA_API_KEY` | Kalau kosong, otomatis failover ke DeepSeek. Ini normal. |
| `TELEGRAM_BOT_TOKEN` | Hanya kalau gateway Telegram dipakai |

Lalu satu hal yang **sering terlewat** — Node juga butuh `.env`-nya sendiri:

```bash
cp wa_gateway/.env .env    # kalau wa_gateway/.env sudah ada isinya
# atau
cp .env wa_gateway/.env
```

> ⚠️ **`GOOGLE_SAFEBROWSING_API_KEY` memengaruhi perilaku Hermes.**
> Kalau kosong, `safe_browsing` mengembalikan `SKIPPED`, dan agent kehilangan
> satu-satunya tool yang bisa memberi **bukti pasti** sebuah URL berbahaya.
> Akibatnya agent tidak akan pernah bisa mencapai status `MALICIOUS` untuk URL
> — ia hanya sampai `SUSPICIOUS`. Sistemnya tetap benar, tapi demonya kurang
> meyakinkan. Isi kalau ada.

> ⚠️ **Kuota VirusTotal.** Setiap file `.apk/.exe/.zip` dengan hash yang belum
> dikenal akan diunggah. Di server lomba, pastikan kuota cukup — atau biarkan
> triage Hermes (Tingkat 2) yang memangkasnya. Triage hanya melewati upload
> kalau Hermes yakin file itu `SAFE`; kalau ragu, upload tetap jalan.

---

## 6. Kalau sudah pernah tertaut: jangan pairing ulang

Kalau server lama sudah punya sesi WhatsApp yang tertaut, **jangan** biarkan
`git pull` menimpanya dan jangan hapus foldernya. Yang harus dibawa:

```
wa_gateway/auth_info_baileys_<nomor>/     <- sesi tiap nomor client
wa_gateway/auth_info_baileys/             <- sesi bot utama
wa_gateway/wa_active_users.json           <- daftar nomor aktif
```

Cadangkan dulu sebelum menarik kode:

```bash
cd wa_gateway
tar czf ~/wa-sesi-backup-$(date +%F).tar.gz auth_info_baileys* wa_active_users.json
cd ..
```

Kalau folder sesi hilang, tiap client harus `/startSentinel <nomor>` ulang.

---

## 6b. CI/CD otomatis (GitHub Actions)

Repo punya dua workflow di `.github/workflows/`:

| Berkas | Jalan kapan | Isi |
|---|---|---|
| `ci.yml` | tiap push & PR ke `main` | menjalankan semua suite uji |
| `deploy.yml` | tiap push ke `main`, **hanya setelah `ci.yml` lulus** | `git pull` + restart PM2 di server |

### Secrets yang wajib diset

Buka **Settings → Secrets and variables → Actions**, lalu tambahkan. Tanpa
ini `ci.yml` **gagal** — bukan karena kode salah, tapi karena environment-nya
belum lengkap:

| Secret | Dipakai uji | Kalau kosong |
|---|---|---|
| `DEEPSEEK_API_KEY` | `test_hermes_agent` | uji loop agent lolos palsu (guard "tanpa key → fallback") |
| `TELEGRAM_BOT_TOKEN` | `test_alert_delivery` | stub Telegram membaca token asli |
| `VIRUSTOTAL_API_KEY` | `test_vt_states`, `verify_deploy` | uji "tidak melempar tanpa key" tetap lolos |
| `VPS_HOST`, `VPS_USER`, `VPS_SSH_KEY`, `VPS_PORT` | `deploy.yml` | deploy tidak bisa SSH ke server |

> **`GOOGLE_SAFEBROWSING_API_KEY` TIDAK perlu diset di CI.** Kunci produksi
> sengaja dibatasi di Google Cloud Console (IP/referrer), jadi kunci yang sama
> sah-sah saja ditolak `403` dari IP runner GitHub. Menjadikannya kegagalan CI
> berarti memaksa menurunkan keamanan kunci demi test. Di CI uji ini
> **dilewati** dan dilaporkan sebagai `[SKIP ]` — jujur bahwa bagian ini belum
> teruji, bukan mengaku sudah. Yang menguji kunci ini adalah **server**, karena
> di sanalah kunci itu menentukan agent bisa mencapai `MALICIOUS`.

> **`osint_search` juga bisa `[SKIP ]` di CI.** Runner GitHub memakai IP
> datacenter, dan DuckDuckGo memang membalas `202` kosong untuk scraper dari
> sana — persis masalah yang membuat `ddgs` dipilih sejak awal. Kalau
> pemeriksaan ini gagal **karena jaringan/DNS/timeout**, ia dilaporkan sebagai
> dilewati, bukan gagal. Tapi kalau ia jatuh ke penyedia cadangan
> `scraping-html` atau gagal karena sebab lain, itu tetap **GAGAL** — karena
> yang itu regresi kode sungguhan, bukan masalah jaringan.

> Untuk `VPS_SSH_KEY`, pakai kunci privat khusus deploy (ed25519 lebih baik
> dari RSA) — jangan kunci pribadi Anda. Kunci publiknya ditaruh di
> `~/.ssh/authorized_keys` milik user `VPS_USER` di server.

### Yang dilakukan `deploy.yml`

Urutannya disengaja, dan dua hal ini yang paling penting:

1. `git reset --hard origin/main` — bukan `git pull`. Working tree di server
   sering punya perubahan lokal (uji coba, konfigurasi) yang membuat `pull`
   berhenti dengan konflik. Sesi WhatsApp **tidak** tersentuh karena
   `auth_info_baileys*` ada di `.gitignore`.
2. **Verifikasi sebelum restart.** Kalau `verify_deploy.py` gagal, server
   **tidak** direstart — tetap jalan versi lama yang sehat. Merestart dulu
   lalu memeriksa berarti server bisa mati total dengan versi yang tidak
   bisa jalan.
3. Setelah restart, log boot dicetak dan memuat penanda versi kode.

### Kenapa dulu deploy tidak pernah benar-benar jalan

Workflow lama punya empat bug yang membuatnya tidak pernah mendeploy sambil
tetap melaporkan "sukses": path `/root/...` padahal repo ada di
`/home/sentinel/...`; nama proses `sentinel-core`/`sentinel-tele` padahal yang
benar `sentinel-fastapi`/`sentinel-wa-bot`; `sentinel-tele` bahkan memang
dikomentari di `ecosystem.config.js`; dan tidak ada verifikasi apa pun.

Akibatnya nyata: **server lomba sempat menjalankan kode lama** tanpa ada yang
tahu, karena "deploy sukses" tidak pernah berarti "kode baru jalan".

---

## 7. Menjalankan

### Opsi A — PM2 (disarankan)

```bash
pm2 start ecosystem.config.js
pm2 save
pm2 startup    # ikuti perintah yang dicetak untuk autostart saat boot
```

`ecosystem.config.js` sudah mengatur dua hal penting untuk WhatsApp:
`instances: 1` (dua proses yang memegang `auth_info_baileys` yang sama akan
saling menendang dengan status 440) dan `restart_delay: 10000` (WhatsApp
menahan reconnect agresif).

### Opsi B — skrip

```bash
chmod +x start.sh
./start.sh
```

`start.sh` menjalankan FastAPI dan Telegram di background, lalu Node di
foreground **supaya QR code bisa dipindai dari terminal**. Ini yang benar
untuk penautan pertama bot utama.

---

## 8. Verifikasi

FastAPI (port 8000) dan WA gateway (port 3000) **tidak punya endpoint
`/health`**. Jadi verifikasi dilakukan dari log, bukan HTTP.

```bash
# 1. proses hidup?
pm2 list
# atau kalau pakai start.sh:
ps aux | grep -E "uvicorn|index.js" | grep -v grep

# 2. tidak ada error saat boot
pm2 logs sentinel-fastapi --lines 50
pm2 logs sentinel-wa-bot  --lines 50
```

Yang **diharapkan** muncul di log WA gateway saat boot:

```
[Init] Identitas device: os=Windows platform=Chrome display="Chrome (Windows)" companionPlatformId=1
WA Gateway (bot utama) berjalan di port 3000
```

Baris identitas device itu penting — kalau `companionPlatformId` bukan `1`,
penautan lewat kode 8 karakter akan ditolak. Lihat
`wa_gateway/TROUBLESHOOTING-pairing.md` §3.1.

### Uji ujung-ke-ujung

```bash
# Hermes agent (tanpa API, 16 uji)
source venv/bin/activate
python scripts/test_hermes_agent.py

# micro-script (butuh jaringan untuk sebagian uji)
python scripts/test_micro_scripts.py
```

Keduanya harus mencetak `SEMUA UJI LULUS` / `All micro-script unit tests passed!`.

Lalu uji pipeline sungguhan lewat webhook:

```bash
curl -s -X POST http://127.0.0.1:8000/webhook/ingest \
  -H "Content-Type: application/json" \
  -H "X-API-Key: $SENTINEL_WEBHOOK_API_KEY" \
  -d '{"sender_id":"6281236405859","platform":"whatsapp",
       "urls":["http://bca-login.xyz/verifikasi?token=abc"],
       "original_sender":"Uji","original_message":"cek ini"}'
```

Harapan di log: `[Pipeline Start]` → `[Lapis 3]` → `[Lapis 5] Hermes agent
menyelidiki...` → beberapa baris `[HERMES] step N ->` → `[Pipeline] Status
SUSPICIOUS — mengirim alert`.

> ⚠️ **`[Pipeline Start]` TIDAK muncul = BackgroundTasks tidak jalan.**
> Ini pernah terjadi saat pengujian lokal. Endpoint membalas `{"status":"ok"}`
> padahal pipeline tidak pernah dieksekusi — artinya **tidak ada analisis dan
> tidak ada alert, tapi tidak ada error apa pun**. Kalau ini terjadi di server,
> jangan dianggap "berhasil" hanya karena responsnya 200.
> Perbaikannya: `pip install "fastapi[standard]"` lalu restart, dan pastikan
> `uvicorn` dijalankan dari root repo.

### Uji yang paling menentukan: apakah alert benar-benar sampai?

Seluruh rantai ini **belum pernah terbukti ujung-ke-ujung** — gateway dan Core
belum pernah jalan bersamaan saat pengiriman berhasil. Yang harus dibuktikan
di server:

1. Gateway jalan (port 3000) **dan** Core jalan (port 8000) bersamaan.
2. Kirim link mencurigakan dari HP client ke nomor lain.
3. Cek log gateway: `[<nomor>] Terdeteksi link/file dari: <nama>`.
4. Cek log Core: `[Pipeline] Status ... — mengirim alert ke <nomor>`.
5. **Cek HP client**: pesan harus muncul dari bot utama.

Kalau langkah 3 muncul tapi 4 tidak, masalahnya di `POST` ke
`http://127.0.0.1:8000/webhook/ingest` (pernah muncul
`ECONNREFUSED 127.0.0.1:8000` saat Core belum jalan).

Kalau 4 muncul tapi 5 tidak, masalahnya di `/api/send-message` — cek
`SENTINEL_WEBHOOK_API_KEY` cocok di kedua `.env`.

---

## 8a. Konsultasi: user mengobrol balik ke bot

Selain mengirim alert, bot juga **melayani percakapan**. Ini yang membuatnya
berguna setelah kejadian: user baru saja mengeklik link berbahaya dan bertanya
apa yang harus dilakukan.

```
User  : "saya kepencet linknya, gimana?"
HERMES: "Kalau belum sempat isi data apa pun, risikonya masih kecil.
         Yang perlu dilakukan sekarang: 1) jangan masukkan OTP ...
         Sudah sempat mengisi sesuatu?"
```

### Dua jalur masuk

| Jalur | Syarat |
|---|---|
| Dari HP user ke nomor bot | pesan masuk biasa (bukan dari bot) |
| Self-chat | chat ke nomor bot dari nomor bot itu sendiri |

Jalur pertama yang paling penting: user membalas alert **dari HP-nya**, bukan
dari self-chat.

### Prompt-nya dipisah dari prompt alert

Ini bukan detail kosmetik. Prompt pelaporan memaksa format baku
("STRUKTUR PESAN WAJIB MENGIKUTI FORMAT INI" + header badge + 4 paragraf).
Kalau prompt itu dipakai untuk mengobrol, Hermes tetap memaksa keluar format
laporan padahal user cuma bertanya — jawabannya jadi kaku dan tidak menolong.

Jadi ada dua prompt, dan keduanya **tidak boleh tertukar**:

| Prompt | Dipakai untuk | Sifat |
|---|---|---|
| `SYSTEM_PROMPT` | merangkai alert | format 5-paragraf, kontrak lomba |
| `CHAT_SYSTEM_PROMPT` | mengobrol balik | bahasa awam, boleh bertanya balik, singkat |

Aturan yang **sama** di keduanya: tidak boleh mengarang temuan. Hermes tidak
boleh menyebut hasil deteksi untuk link yang tidak pernah dipindai.

### Hubungannya dengan anti-loop (§8b)

Balasan konsultasi bot **tidak memuat URL**, jadi ia tidak bisa memicu loop
alert. Yang dijaga gerbang anti-loop adalah pesan bot yang **memuat tautan** —
dan itu hanya terjadi pada alert, bukan pada balasan percakapan.

Kalau Anda melihat bot membalas pesannya sendiri berulang, itu masalah lain —
lihat §8b.

### Guardrail: bot TIDAK boleh dipakai ngoding

Bot ini asisten **keamanan link/file**, bukan asisten pemrograman umum. Tanpa
penjagaan, pengguna bisa memakainya untuk minta kode — dan itu merusak maksud
proyeknya.

Penjagaannya ada di `scripts/chat_guard.py`, dan ditegakkan **di kode**, bukan
hanya di prompt. Prompt hanya lapis terakhir: LLM bisa dibujuk dengan desakan
("ayo dong cuma satu fungsi"), kode tidak bisa.

| Lapis | Isi | Biaya |
|---|---|---|
| 0 | Rate limit — 5 pesan/menit, 30/jam per pengguna | 0 panggilan LLM |
| 1 | Filter permintaan menulis kode | 0 panggilan LLM |
| 2 | `CHAT_SYSTEM_PROMPT` aturan 7 | lapis terakhir |

Urutannya sengaja: makin murah, makin awal. Pesan yang ditolak Lapis 0–1 tidak
pernah sampai ke DeepSeek, jadi penolakan menghemat kuota — bukan membuangnya.

**Yang ditolak:** `buatkan fungsi python …`, `bikin script …`, `tulis query sql …`,
dan yang menyamar sebagai keamanan seperti `buatkan port scanner`,
`bikin exploit`, `tuliskan payload xss`.

**Yang TIDAK ditolak** — ini sama pentingnya. Pengguna yang bertanya
*"link ini ada sql injection ngga?"* atau *"ini script jahat ya?"* sedang
bertanya soal **keamanan**, dan bot menolaknya justru saat pengguna paling
butuh bantuan. Karena itu:

- Permintaan menulis kode diperiksa **lebih dulu** daripada pengecualian
  keamanan. Kalau urutannya dibalik, `buatkan port scanner` akan lolos karena
  memuat kata bernuansa keamanan. **Ini pernah terjadi — ditemukan saat uji.**
- Istilah teknis seperti `keylogger` atau `exploit` **sendirian** tidak
  menolak; butuh kata kerja membuat. `apa itu phishing?` tetap dilayani.

Jalankan ujinya kapan pun Anda mengubah daftar pola:

```bash
python scripts/test_chat_guard.py     # 47 uji, tanpa LLM & tanpa jaringan
```

Uji itu memeriksa **dua sisi sekaligus** — permintaan kode harus ditolak, dan
pertanyaan keamanan harus lolos. Kalau hanya satu sisi yang diuji, guardrail
bisa jadi terlalu longgar atau terlalu ketat tanpa ketahuan.

Rate limit juga menyenyapkan diri: setelah menolak sekali, bot tidak membalas
lagi selama 60 detik, supaya pengguna yang spam tidak dibanjiri penolakan.

---

## 8b. ⚠️ Bot menganalisis pesannya SENDIRI (loop alert tak berujung)

Ini pernah terjadi nyata dan berbahaya: bot memindai ulang file/link yang sama
terus-menerus, termasuk saat Anda hanya chat biasa.

**Mekanismenya.** Teks alert SENTINEL selalu memuat URL yang sedang dianalisis.
Kalau bot ikut memindai pesannya sendiri:

```
link masuk  ->  alert keluar (memuat link itu)
            ->  alert itu pesan BOT sendiri
            ->  dipindai lagi  ->  alert lagi  ->  ...
```

**Tiap putaran memanggil DeepSeek dan tool agent**, jadi selain membanjiri
chat, ini membakar kuota LLM tanpa henti.

**Dua gerbang yang memutusnya** (`wa_gateway/index.js`, blok THREAT DETECTION):

| Gerbang | Aturan |
|---|---|
| `isFromMe` | Pesan yang bot kirim sendiri **tidak pernah** dianalisis |
| dedup `msg.key.id` | Satu pesan hanya dianalisis **sekali**, walau event-nya datang berulang saat reconnect |

Gerbang kedua disengaja: kalau hanya mengandalkan `isFromMe`, event yang
terpancar ulang saat reconnect bisa lolos dan memicu analisis ganda.

Kalau tautan ke Core diputus dan Anda **sengaja** ingin memproses ulang pesan
yang sama, restart proses:

```bash
pm2 restart sentinel-wa-bot
```

Ingatan anti-loop disimpan di memori (maksimum 2000 id), jadi restart
mengosongkannya.

**Yang menandakan loop ini masih terjadi** — kalau muncul baris ini berulang
untuk link yang sama tanpa Anda mengirim apa pun:

```
[gateway] Terdeteksi link/file dari: ... (laporan untuk 628...)
```

---

## 8c. Kenapa bot bisa terlihat "belum tertaut" padahal sesinya utuh

Gejala yang pernah terjadi nyata: setelah deploy ulang, chat dari client
terasa seperti belum pairing — bot membaca pesannya, tapi tidak ada balasan.

**Sesi WhatsApp TIDAK hilang.** `auth_info_baileys/` dan
`wa_active_users.json` ada di `.gitignore` dan **tidak pernah** ter-commit,
jadi `git reset --hard` di `deploy.yml` tidak menyentuhnya sama sekali. Bukti
sesi sehat:

```bash
cd ~/sentinel-threat-gateway/wa_gateway
ls -la auth_info_baileys/creds.json    # harus ada
cat wa_active_users.json               # harus memuat nomor client
pm2 logs sentinel-wa-bot --lines 30 --nostream | grep -E "Terhubung|belum tertaut|tujuan alert"
```

Yang **harus** muncul di log: `[gateway] 🚀 Terhubung ke WhatsApp!`.
Kalau yang muncul `[Init] ⚠️  Bot utama belum tertaut.`, baru sesinya benar-benar
hilang dan perlu pairing ulang.

### Penyebab sebenarnya: WhatsApp memakai LID

WhatsApp sudah migrasi ke **LID** (identitas anonim per-perangkat). Pesan
masuk dari client sekarang datang sebagai `136747530891451@lid`, **bukan**
`6281236405859@s.whatsapp.net`. Log gateway akan menunjukkan:

```
[Gateway] 📩 Pesan masuk dari LID: 136747530891451@lid | fromMe: false | text: "hi"
```

Bot utama memantau semua chat yang masuk ke nomornya, lalu meneruskan ke Core
dengan `sender_id` yang **harus berupa nomor client**, karena Core memakai
`sender_id` itu sebagai **tujuan kirim alert** (`main.py: send_alert_to_user`).

Bug lama: `sender_id` diisi `sessionKey`, yang untuk bot utama bernilai literal
`"gateway"` — bukan nomor telepon. Akibatnya alert dikirim ke tujuan yang tidak
ada. Bot tetap menandai pesan client `READ`, sehingga gejalanya menyesatkan:
**terlihat sudah diproses, padahal alertnya tidak pernah sampai.**

Sekarang aturannya:

| Client tertaut | Perilaku |
|---|---|
| tepat 1 | pakai nomor itu — tidak ada ambiguitas |
| lebih dari 1 | cari nomor yang cocok dengan pengirim; tidak cocok → **tidak dikirim**, dicatat di log |
| 0 | **tidak dikirim**, dicatat di log |

Bot **tidak menebak**. Tanpa pemetaan LID → nomor yang andal, menebak berarti
mengirim ancaman milik satu orang ke nomor orang lain. Lebih baik laporannya
hilang disertai peringatan di log daripada bocor ke orang yang salah.

Log yang menandakan masalah ini:
```
[gateway] ⚠️  Link/file terdeteksi dari X, TAPI tujuan alert tidak dapat
ditentukan (client tertaut: N). Tidak dikirim ke Core — ...
```

Kalau muncul, artinya `wa_active_users.json` kosong atau isinya tidak cocok
dengan pengirim. Perbaikannya `/startSentinel <nomor>` dari HP, bukan pairing QR.

---

## 9. Kalau ada yang aneh

| Gejala | Kemungkinan | Cek |
|---|---|---|
| Boot mati: `ImportError: scripts` | `uvicorn` dijalankan dari folder salah | Jalankan dari root repo, bukan dari `scripts/` |
| Boot mati: `No module named 'fastapi'` | venv tidak aktif | `source venv/bin/activate` |
| `{"status":"ok"}` tapi tidak ada log | BackgroundTasks tidak jalan | Lihat §8 |
| Core jalan, alert tidak sampai | API key beda antar `.env` | Bandingkan `SENTINEL_WEBHOOK_API_KEY` |
| Alert yang sama terkirim berulang tanpa henti | Bot memindai pesannya sendiri | §8b — cek log `Terdeteksi link/file` berulang untuk link yang sama |
| Balasan konsultasi tidak sampai ke user | `wa_active_users.json` kosong / tidak cocok | Log gateway: `Konsultasi ... dibalas ke <nomor>`. Kalau malah `tidak ada client tertaut`, jalankan `/startSentinel` — §8a |
| Bot terlihat "belum tertaut" padahal `creds.json` ada | Pesan client diakses lewat LID, bukan nomor | Log gateway: `Pesan masuk dari LID: ...@lid`. Kalau muncul `TAPI tujuan alert tidak dapat ditentukan`, lihat §8c |
| Gateway tidak bisa connect WA | Sesi hilang / dipakai proses lain | `instances: 1`, cek `auth_info_baileys/` |
| Pairing kode 8 char ditolak | `companionPlatformId` bukan 1 | Log boot, lalu `TROUBLESHOOTING-pairing.md` |
| Agent selalu `SUSPICIOUS`, tak pernah `MALICIOUS` | `GOOGLE_SAFEBROWSING_API_KEY` kosong | §5 |
| `osint_search` selalu gagal | DuckDuckGo diblokir jaringan server | Cek log `[OSINT]` |

---

## 10. Menyalakan fitur opsional

`tele_gateway.py` dinonaktifkan di `ecosystem.config.js` (dikomentari). Untuk
mengaktifkannya, hapus komentar pada blok `sentinel-tele-bot` dan isi
`TELEGRAM_BOT_TOKEN`.
