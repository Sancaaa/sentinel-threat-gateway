# SENTINEL Threat Gateway

**Hermes** adalah agen LLM yang menyelidiki ancaman di dalam WhatsApp: ia
membaca lampiran dan tautan yang masuk, memilih sendiri tool mana yang perlu
dipanggil untuk membuktikan kecurigaan, lalu menulis peringatan berbahasa
manusia ke korban — di chat yang sama, tanpa korban membuka aplikasi apa pun.

Hermes bukan pembungkus LLM biasa. Ia **agen dengan 7 tool**, dan ia mengambil
keputusan yang tidak bisa diambil pipeline deterministik: ketika tidak ada
scanner yang memvonis tetapi ada beberapa hal yang tidak beres, Hermes yang
menyelidiki dan memutuskan.

```text
Tautan mencurigakan masuk ke WhatsApp
        │
        ▼
Scanner deterministik: Safe Browsing CLEAN, heuristik DOM tidak yakin
        │
        ▼
  ┌──────────────────────────────────────────────────┐
  │  HERMES AGENT                                    │
  │                                                  │
  │  STEP 1  whois_lookup("bca-verifikasi.xyz")      │
  │          → umur 4 hari, domain_baru: true        │
  │                                                  │
  │  STEP 2  dns_lookup("bca-verifikasi.xyz")        │
  │          → tidak punya MX                        │
  │                                                  │
  │  STEP 3  fetch_page_text(url)                    │
  │          → judul "Login BCA", ada form password  │
  │                                                  │
  │  STEP 4  Berhenti. Menyimpulkan.                 │
  │          STATUS: SUSPICIOUS | domain baru +      │
  │          form kredensial meniru BCA              │
  └──────────────────────────────────────────────────┘
        │
        ▼
Alert dikirim ke korban + membuka percakapan konsultasi
```

Satu nomor WhatsApp bot, banyak nomor client tertaut. Korban cukup mengirim
link atau file seperti biasa — nol friksi, tidak ada aplikasi baru yang perlu
dipasang.

**Untuk juri & pembaca baru:** [§1 Hermes](#1-hermes--agen-llm-di-inti-sentinel)
adalah inti proyek ini. Detail konfigurasi, instalasi, dan tutorial ada di
bagian belakang.

---

## 1. Hermes — Agen LLM di Inti SENTINEL

### Kenapa SENTINEL butuh agen, bukan sekadar scanner

Scanner deterministik hanya bisa menjawab pertanyaan yang sudah diprogramkan:
"apakah URL ini ada di daftar hitam Google?", "apakah hash ini dikenal
VirusTotal?", "apakah halaman ini punya form password?". Tiga pertanyaan itu
punya kelemahan yang sama, dan kelemahan itulah yang jadi celah penyerang:

| Kelemahan scanner | Akibat nyata |
|---|---|
| Daftar hitam selalu terlambat | URL phishing baru belum terdaftar di mana pun saat korban pertama menerimanya |
| Hash hanya mengenal berkas yang sudah pernah dilihat | `Undangan.zip` berisi `Undangan.apk` tidak dikenal — arsipnya belum pernah dipindai |
| Aturan tidak bisa menalar konteks | Halaman berjudul "Login BCA" di domain acak lolos, karena tidak ada aturan yang menangkap "kombinasi ini janggal" |

Di titik-titik itulah **Hermes dipanggil**. Ia bukan pengganti scanner — ia
lapisan yang menangani tepat apa yang scanner tidak bisa jawab.

### Tiga mode Hermes

Satu modul (`scripts/ai_hermes.py`), tiga mode dengan prompt yang terpisah
karena kebutuhannya berbeda:

| Mode | Fungsi | Prompt | Kapan dipakai |
|---|---|---|---|
| **Alert** | Merangkai laporan JSON jadi pesan peringatan | `SYSTEM_PROMPT` | Setiap kali ada temuan berbahaya |
| **Konsultasi** | Menjawab korban yang mengobrol balik | `CHAT_SYSTEM_PROMPT` | Korban membalas alert ("saya kepencet linknya") |
| **Agent** | Menyelidiki dengan memanggil tool | `AGENT_SYSTEM_PROMPT` | Zona abu-abu + triage sebelum upload VirusTotal |

> **Kenapa prompt-nya dipisah.** `SYSTEM_PROMPT` adalah *spec format laporan*
> — header badge, empat paragraf wajib. Kalau dipakai untuk mengobrol, korban
> yang cuma bertanya "gimana ya?" akan dibalas dengan format laporan scan.
> Karena itu mode konsultasi punya prompt sendiri. Yang **tetap sama** di
> ketiganya: larangan mengarang temuan.

### Tool yang bisa dipanggil Hermes

Tujuh tool di `scripts/hermes_tools.py`, dengan kontrak seragam: menerima
argumen sederhana, mengembalikan dict JSON-serializable, dan **tidak pernah
melempar exception** — kegagalan dikembalikan sebagai `{"ok": false, "error": ...}`
supaya agent bisa mengoreksi diri, bukan crash.

| Tool | Yang dijawab | Kenapa penting |
|---|---|---|
| `vt_hash_lookup` | Reputasi berkas di VirusTotal | 0 byte bandwidth, instan |
| `url_heuristics` | Form password, peniruan merek, TLD berisiko | Mengunci indikator phishing paling umum |
| `safe_browsing` | Terdaftar di Google Safe Browsing? | Otoritatif — tapi lambat soal phishing baru |
| `osint_search` | Apa kata internet tentang domain/malware ini? | Menangkap kampanye yang belum masuk database |
| `fetch_page_text` | Isi & judul halaman | **Ini yang membedakan agent dari scanner**: membiarkan LLM menilai konteks, bukan sekadar ada/tidaknya form |
| `whois_lookup` | Umur & pemilik domain | **Bukti phishing yang mandiri** — domain penipuan hampir selalu berumur beberapa hari |
| `dns_lookup` | Catatan A/MX/NS/TXT | Domain phishing sering tidak punya MX karena tidak berniat menerima balasan |

`whois_lookup` dan `dns_lookup` sengaja diprioritaskan: keduanya **tidak butuh
API key** dan tidak bisa diblokir seperti mesin pencari, jadi Hermes tetap
punya bukti kuat saat OSINT sedang mati.

### Loop agent: cara Hermes menalar

`run_hermes_agent()` di `scripts/ai_hermes.py:692` menjalankan loop
function-calling:

```text
1. Kirim konteks awal + schema 7 tool ke LLM
2. LLM memilih: panggil tool, atau sudahi dengan kesimpulan?
   ├── Panggil tool → jalankan, kembalikan hasil, ulangi
   └── Selesai      → baca baris "STATUS: ..." dari jawaban
3. Batas keras 6 langkah (MAX_AGENT_STEPS)
   └── Kalau habis: paksa LLM menyimpulkan TANPA tool,
       supaya penyelidikan yang sudah jalan tidak terbuang
```

**Empat mekanisme yang membuat loop ini tidak boros dan tidak salah:**

| Mekanisme | Masalah yang dicegah |
|---|---|
| **Cache hasil tool** (`cache`) | LLM sering memanggil tool yang sama dengan argumen identik. Tanpa ini, satu penyelidikan membakar kuota untuk pertanyaan yang sama |
| **Pemutus tool mati** (`gagal_berulang`, batas 2) | Terbukti terjadi: satu langkah memanggil `osint_search` tiga kali dengan tiga rumusan berbeda, padahal ketiganya ditolak. Cache biasa tidak menolong karena kuncinya memuat argumen |
| **Truncation 6000 char** | Satu halaman berita bisa menghabiskan konteks LLM |
| **Fallback ke mode Alert** | Kalau agent gagal total, korban tetap dapat laporan — dari `generate_hermes_alert()` |

### Yang paling menentukan: disiplin tiga-keadaan

Ini keputusan desain terpenting di Hermes, dan alasan ia tidak menyesatkan
korban.

LLM punya kecenderungan alami membaca **"tool gagal" sebagai "tidak ada
ancaman"**. Prompt agent melarangnya secara eksplisit:

> *"Tool gagal" BUKAN "tidak ada ancaman". Kalau sebuah tool mengembalikan
> `ok: false`, artinya pertanyaan itu BELUM TERJAWAB — bukan terjawab "aman".*

Prompt saja tidak cukup, jadi kontraknya ditegakkan di kode. Setiap tool
membedakan tiga keadaan, dan nilainya tidak pernah disamakan:

| Keadaan | Tool mengembalikan | Arti bagi agent |
|---|---|---|
| Diperiksa, ada ancaman | `ok: true` + temuan | Bukti kuat |
| Diperiksa, bersih | `ok: true`, tanpa temuan | Bukti bahwa ini aman |
| **Tidak bisa diperiksa** | `ok: false`, `checked: false` | **Bukti kosong — jangan turunkan kecurigaan** |

Contoh nyata di `tool_osint_search` (`hermes_tools.py:141`): kalau **semua**
penyedia pencarian gagal, hasilnya `ok: false`. Kalau pencariannya berhasil
tapi memang tidak ada hasil, hasilnya `ok: true` dengan catatan *"Ini bukan
bukti bahwa domainnya aman."* Dua keadaan yang terlihat sama bagi manusia ini
dibedakan tegas, karena menyamakannya membuat agent menalar di atas premis palsu.

Contoh di `tool_whois_lookup` (`hermes_tools.py:241`): WHOIS kosong pada domain
yang jelas ada biasanya berarti **registry menolak menjawab** (umum pada
`.xyz`/`.top`), bukan bahwa domainnya tidak terdaftar. Tool mengembalikan
`ok: false` beserta instruksi eksplisit: *"Ini BUKAN bukti domain tidak
terdaftar; pakai dns_lookup untuk memastikan."*

### Batas kewenangan Hermes

Hermes **tidak pernah memvonis berkas "berbahaya"**, dan **tidak pernah
menurunkan** status yang sudah ditetapkan scanner deterministik. Ia hanya bisa
**menaikkan** ke `SUSPICIOUS` (`main.py:680-690, 720-722`).

Prompt agent mengunci ini:

> *"ANDA TIDAK BOLEH MENYIMPULKAN SEBUAH LINK 'PASTI BERBAHAYA' kecuali ada
> bukti kuat. Tanpa bukti kuat, kategorikan sebagai mencurigakan."*

Pembagiannya disengaja:

| Pihak | Boleh memutuskan |
|---|---|
| Scanner deterministik | **Berbahaya** (`CRITICAL`) — berdasarkan bukti yang bisa diverifikasi ulang |
| Hermes | **Mencurigakan** (`SUSPICIOUS`) — berdasarkan penalaran atas konteks |

Kalau Hermes boleh memvonis "berbahaya", satu halusinasi LLM cukup untuk
menuduh kiriman yang sah sebagai malware.

### Hermes sebagai pembuka percakapan

Ini bagian yang paling berdampak ke korban, dan sering terlewat.

Setiap alert **wajib** diakhiri pertanyaan tentang apa yang **sudah**
dilakukan korban. Alasannya ada di `ai_hermes.py:56-82`:

Saat alert pertama dibuat, Hermes tidak tahu korban sudah sampai tahap mana —
ia mengirim link, bukan cerita. Padahal pertolongan yang benar bergantung
sepenuhnya pada itu:

| Keadaan korban | Yang harus dilakukan |
|---|---|
| Belum dibuka | "Jangan dibuka, hapus saja" |
| Sudah dibuka | "Jangan isi apa pun di halaman itu" |
| Sudah isi password | "GANTI SEKARANG + nyalakan verifikasi 2 langkah" |
| Sudah isi data bank | "Telepon bank Anda, jangan lewat link apa pun" |

Tanpa pertanyaan itu, korban yang sudah menyerahkan kode OTP hanya diberi tahu
"ini phishing" — padahal yang ia butuhkan adalah tahu apa yang harus dilakukan
**sepuluh detik berikutnya**. Dan ia tidak akan bertanya sendiri, karena tidak
tahu bahwa itu perlu.

Pertanyaan itu membuka percakapan. Balasan korban masuk ke mode **Konsultasi**,
dengan riwayat percakapan disimpan di `CHAT_MEMORY` (`main.py:43`) sehingga
Hermes ingat konteks alert sebelumnya.

### Guardrail: Hermes dijaga kode, bukan hanya prompt

Prompt adalah lapis terakhir, bukan pertahanan utama — LLM bisa dibujuk dengan
desakan, kode tidak. Karena itu `scripts/chat_guard.py` memeriksa **sebelum**
LLM dipanggil:

* **Rate limit per pengirim** — spam dibatasi, dan penolakan dikirim sekali
  saja lalu jeda senyap (bukan membanjiri korban dengan pesan penolakan).
* **Filter topik** — permintaan di luar peran ditolak tanpa memanggil LLM sama
  sekali, sehingga hemat satu panggilan API penuh per pesan yang ditolak.

Menolak di sini menghemat biaya; prompt di `CHAT_SYSTEM_PROMPT` menangani
kasus yang lolos.

### Failover LLM

`_call_llm()` (`ai_hermes.py:509`) mencoba dua penyedia berurutan:

| Prioritas | Penyedia | Model default | Timeout |
|---|---|---|---|
| 1 | API Panitia | `oc/hy3-free` | 15 detik |
| 2 | DeepSeek | `deepseek-chat` | 30 detik |

Aturan yang tidak boleh dilanggar: **detail exception tidak pernah dikirim ke
pengguna**. Terbukti terjadi — DeepSeek pernah membalas `"Authentication Fails,
Your api key: **443d is invalid"`, dan potongan API key itu ikut terkirim ke
pesan WhatsApp client **dan** tersimpan di log PM2. Sekarang pesan kegagalan
selalu berupa teks umum, sementara detail aslinya hanya masuk log server.

### Integrasi Hermes framework panitia (belum tersambung)

`scripts/ai_hermes_local.py` adalah integrasi ke **framework Hermes milik
panitia** — bukan DeepSeek. Ia memanggil `hermes-cli` lewat subprocess
(`/root/.hermes/bin/hermes-cli ask "<prompt>"`) dan menyerahkan instruksi
gaya bahasa ke `SOUL.md` di server panitia.

**Status: sudah ditulis, belum tersambung.** Tidak ada satu pun modul yang
mengimpornya; `main.py:17` hanya mengimpor `scripts.ai_hermes`. Jadi jalur yang
benar-benar berjalan di produksi adalah `ai_hermes.py` (Panitia API → DeepSeek),
bukan framework lokal. Dicatat di sini apa adanya supaya tidak menyesatkan.

---

## 2. Arsitektur Sistem

### Tech stack

| Lapisan | Teknologi | Dipakai untuk |
|---|---|---|
| **Agen LLM** | OpenAI Python SDK (function calling), DeepSeek / API Panitia | Hermes: alert, konsultasi, agent |
| **Intelijen** | VirusTotal v3, Google Safe Browsing v4, WHOIS, DNS, DuckDuckGo | Lapis 3 & 4, plus 7 tool Hermes |
| **Backend** | Python 3.10+, FastAPI, Uvicorn, Pydantic | Core Pipeline, validasi payload |
| **Gateway** | Node.js 18+, Baileys, Express | Bot WhatsApp, pairing, monitoring |
| **Parsing berkas** | pypdf, PyMuPDF, zipfile/tarfile, rarfile, py7zr, BeautifulSoup | Membongkar PDF, arsip, dokumen Office, DOM |
| **Proses** | PM2 | Menjaga Core & bot tetap hidup |
| **CI/CD** | GitHub Actions | Uji otomatis + deploy ke VPS |

### Peta komponen

| Komponen | Status | Keterangan |
|---|---|---|
| **Hermes** (`scripts/ai_hermes.py`, `hermes_tools.py`) | **Inti** | Agen LLM — lihat §1 |
| Gateway WhatsApp (`wa_gateway/index.js`) | **Aktif** | Satu-satunya jalur masuk |
| Core Pipeline (`main.py`) | **Aktif** | FastAPI, port 8000 |
| Mock Server (`mock_server/`) | Aktif | Untuk demo & pengujian tanpa kuota API |
| Gateway Telegram (`tele_gateway.py`) | **Tidak dipakai** | Kode masih ada, tapi tidak dijalankan |

### Catatan tentang Telegram

Proyek ini sekarang **pure WhatsApp**. `tele_gateway.py` masih tersimpan di
repo, tetapi:

* dinonaktifkan di `ecosystem.config.js` (blok `sentinel-tele-bot` dikomentari),
* dinonaktifkan di `start.bat` (baris `python tele_gateway.py` dikomentari),
* **tidak** dijalankan oleh `setup_server.md`.

Perlu diketahui: `main.py` belum sepenuhnya bersih dari Telegram.
`send_alert_to_user()` masih punya cabang `platform == "telegram"` (baris 164),
dan validator `IngestPayload`/`ChatPayload` masih menerima nilai `"telegram"`.
Artinya kode Telegram belum mati total — hanya **tidak ada yang memanggilnya**.
Endpoint `/webhook/chat` secara eksplisit menolak platform selain WhatsApp
(baris 913).

### Alur lengkap

```text
[ WhatsApp — satu nomor bot utama, banyak nomor client tertaut ]
                        │
                        ▼
[ Gateway WhatsApp — wa_gateway/index.js ]
  Gerbang 0 : hanya percakapan yang menyangkut client tertaut
  Gerbang 0b: belum tertaut      → kirim ajakan /startSentinel, lalu berhenti
  Gerbang 1 : pesan bot sendiri tidak pernah dianalisis ulang
  Gerbang 2 : dedup msg_id — satu pesan dianalisis sekali
                        │
        ┌───────────────┴────────────────┐
        ▼                                ▼
  Ada URL / dokumen               Teks biasa
        │                                │
        ▼                                ▼
  POST /webhook/ingest            POST /webhook/chat
                                (konsultasi — Hermes menjawab)
        │
        ▼
[ Core Pipeline — FastAPI :8000 ]
  Lapis 1  : Identifikasi (SHA-256 + magic bytes)
  Lapis 2a : Buka isi PDF          → pdf_link_extractor.periksa_pdf()
  Lapis 2b : Buka isi arsip        → archive_inspector.periksa_arsip()
  Lapis 2c : Buka dokumen Office   → office_inspector.periksa_office()
  Lapis 3  : Analisis URL          → dom_phishing_detector
                                   + Google Safe Browsing v4
                                   + redirect_chain (hop + WHOIS/DNS)
  Lapis 4  : Berkas berat          → VirusTotal v3
             (hash lookup → triage Hermes → upload)
  Lapis 5  : Hermes agent          → LLM + 7 tool, menyelidiki zona abu-abu
                        │
                        ▼
[ Gerbang pengiriman ]
  CRITICAL / HIGH / SUSPICIOUS → alert dikirim ke nomor client
  SAFE                         → senyap (tidak ada pesan)
```

### Gerbang 0: siapa yang dilayani, dan siapa yang disuruh mendaftar

Ini aturan yang paling sering salah dipahami, termasuk oleh pengembangnya
sendiri. Semua bermuara pada satu pemisahan:

| Pertanyaan | Dijawab oleh | Bukan oleh |
|---|---|---|
| Nomor ini **tertaut**? | `wa_active_users.json` | peta LID |
| LID `136747…` ini **nomor berapa**? | peta LID | daftar client |

Dua hal ini dulu tercampur, dan campurannya berbahaya: peta LID dibangun dari
**semua folder sesi yang ada di disk** — di mesin pengembang isinya 3255 entri,
termasuk sesi yang sudah lama tidak dipakai. Begitu peta dijadikan penentu
keanggotaan, syarat "client tertaut" diam-diam berubah menjadi "nomor siapa pun
yang pernah lewat".

Yang benar, dan sudah begitu di kode sekarang: peta LID hanya **menerjemahkan
identitas**, lalu nomor hasil terjemahannya ditanyakan ke daftar client tertaut.
Peta membuka pintu untuk membaca identitas; daftar client yang memutuskan
pintunya dibuka.

| Situasi | Yang terjadi |
|---|---|
| Client tertaut kirim link ke bot | Dipindai → alert ke DM client |
| Client tertaut kirim teks biasa ke bot | Dijawab Hermes (konsultasi) |
| **Orang asing** kirim link ke client tertaut | Dipindai → alert ke **DM client** (pengirimnya tidak pernah dibalas) |
| Client kirim link **keluar** ke orang lain | Tidak diproses — bukan urusan bot |
| Link di **grup** yang berisi client tertaut | Dipindai → alert ke **DM client** (grup tidak pernah dibalas) |
| **Nomor belum tertaut** menghubungi bot | Bot membalas **ajakan `/startSentinel`**, lalu berhenti |

Baris terakhir berlaku selama sistem sudah punya minimal satu client tertaut.
Kalau belum ada sama sekali, bot diam — ini mencegahnya berjanji mendaftarkan
nomor padahal belum ada client yang bisa menerima alert.

Satu-satunya tempat bot mengirim pesan ke nomor yang **bukan** client tertaut
adalah ajakan pairing itu, dan isinya sengaja tidak memuat hasil pemindaian apa
pun: yang belum mendaftar tidak boleh menerima analisis.

### Lapis 2 — kenapa berkas dibongkar, bukan hanya di-hash

Mengirim berkas ke VirusTotal saja tidak cukup, dan alasannya berbeda di tiap
jenis berkas:

* **Arsip** — yang berbahaya adalah **kombinasi** nama yang meyakinkan di luar
  dan program di dalam. `Undangan Pernikahan.zip` yang berisi `Undangan.apk`
  belum pernah dilihat VirusTotal sebagai arsip, jadi hash-nya tidak berguna.
* **Dokumen Office** — makro (`vbaProject.bin`) dan tautan tersamarkan tidak
  terlihat dari luar, dan tidak akan pernah ditemukan lewat hash.
* **PDF** — tautan di dalam PDF modern dikompres (`/Filter/FlateDecode`) atau
  ditulis sebagai string heksadesimal; tidak ada di byte mentah.

### Tabel tingkat keputusan

| Tingkat | Fakta yang ada | Aksi |
|---|---|---|
| 5 | Dua scanner independen setuju (mis. Safe Browsing + DOM heuristik) | Kirim `CRITICAL` |
| 4 | Satu scanner memvonis | Kirim `CRITICAL` |
| 3 | Zona abu-abu, ada sinyal yang memicu agent | Kirim `SUSPICIOUS` |
| 2 | Zona abu-abu, hanya sinyal lemah, agent tidak menemukan tambahan | Senyap |
| 1 | Tidak ada anomali | Senyap |

### Status keparahan dan gerbang pengiriman

Didefinisikan di `main.py:244`:

| Status | Alert dikirim? |
|---|---|
| `SAFE` | **Tidak** — sengaja senyap |
| `SUSPICIOUS` | Ya |
| `HIGH` | Ya |
| `CRITICAL` | Ya |

`SAFE` sengaja tidak dikirim. Membanjiri korban dengan pesan "aman" akan
melatihnya mengabaikan SENTINEL, sehingga alert yang benar-benar berbahaya ikut
tenggelam.

### Aturan tiga-keadaan: "tidak bisa diperiksa" ≠ "aman"

Ini prinsip yang diulang di seluruh kode dan **tidak boleh** dilonggarkan:

| Modul | Keadaan "tidak diperiksa" | Bukan berarti |
|---|---|---|
| VirusTotal | `checked = False`, `status = ERROR/SKIPPED` | hash belum dikenal |
| Safe Browsing | `status = SKIPPED/ERROR` | URL bersih |
| Arsip | `ok = False`, ada `error` | arsip bersih |
| Office | `ok = False`, ada `error` | dokumen bersih |
| PDF | `ok = False`, ada `error` | PDF tanpa link |

Laporan selalu mencatat `*_unchecked_reason` supaya tidak pernah menyimpulkan
"aman" dari pemeriksaan yang tidak pernah terjadi.

### Batasan Hermes (disengaja)

Agent Hermes **hanya bisa menaikkan** status ke `SUSPICIOUS`. Ia tidak pernah
menurunkan status yang sudah ditetapkan scanner deterministik, dan tidak pernah
memvonis sebuah berkas "berbahaya". Batas ini ada di kode (`main.py:680-690`)
dan berlaku di semua mode.

---

## 3. Prasyarat & Instalasi

**Prasyarat:**

* Python 3.10 atau lebih baru
* Node.js 18+ (disarankan 20+) dan npm
* Git

```bash
git clone https://github.com/Sancaaa/sentinel-threat-gateway.git
cd sentinel-threat-gateway

# Dependensi Python
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt

# Dependensi gateway WhatsApp
cd wa_gateway
npm install
cd ..
```

### Dependensi opsional

| Paket | Untuk | Kalau tidak dipasang |
|---|---|---|
| `rarfile` + `py7zr` + `unrar` (biner) | Arsip `.rar` dan `.7z` | Dilaporkan **tidak bisa diperiksa**, bukan aman |
| PyMuPDF (`fitz`) | Parser PDF kedua | **Wajib** — sudah ada di `requirements.txt`. Tanpa ini, PDF terkompresi tidak terbaca |

`.zip`, `.tar`, dan `.tgz` ditangani pustaka standar Python, jadi SENTINEL tetap
berfungsi penuh untuk format yang paling sering dipakai.

```bash
pip install rarfile py7zr
sudo apt install unrar            # rarfile butuh ini untuk RAR sungguhan
```

---

## 4. Konfigurasi Environment Variable

Salin template lalu isi:

```bash
cp .env.example .env              # Windows: copy .env.example .env
```

### Variabel yang dikenali

| Variabel | Wajib | Keterangan |
|---|---|---|
| `SENTINEL_WEBHOOK_API_KEY` | **Ya** | Autentikasi antar komponen. **Kalau kosong, semua request ditolak 503** (fail-closed). Generate: `python -c "import secrets; print(secrets.token_urlsafe(32))"` |
| `SENTINEL_QUARANTINE_DIR` | Ya | Default `./quarantine`. Semua `file_path` dari webhook **harus** berada di dalam direktori ini |
| `VIRUSTOTAL_API_KEY` | Untuk Lapis 4 | Kuota gratis: 4 request/menit, 500/hari |
| `GOOGLE_SAFEBROWSING_API_KEY` | Untuk Lapis 3 | Kunci produksi dibatasi IP — kunci yang sama dari IP lain akan ditolak 403 |
| `PANITIA_API_KEY` | Prioritas 1 LLM | |
| `PANITIA_BASE_URL` | Prioritas 1 LLM | Default `https://9router.jcamp.io/v1` |
| `PANITIA_MODEL` | Prioritas 1 LLM | Default `oc/hy3-free` |
| `DEEPSEEK_API_KEY` | Failover LLM | Dipakai otomatis kalau Panitia gagal/timeout |
| `DEEPSEEK_BASE_URL` | Failover LLM | Default `https://api.deepseek.com` |
| `DEEPSEEK_MODEL` | Failover LLM | Default `deepseek-chat` |
| `WA_LOG_LEVEL` | Tidak | `info` (default) atau `debug`. Set `debug` untuk menelusuri masalah pairing |
| `PORT` | Tidak | Default 8000 |

**Untuk pengujian lokal dengan Mock Server, API key tidak wajib diisi** — kecuali
`SENTINEL_WEBHOOK_API_KEY` yang tetap harus ada agar Core mau menerima request.

> ⚠️ **`.env` tidak pernah ikut ter-commit** (sudah ada di `.gitignore`).
> Jangan pernah memindahkan isinya ke berkas lain, ke README, atau ke log.
> Kode sudah dirancang untuk tidak pernah mencetak kunci API ke pesan yang
> dikirim ke pengguna — ketentuan itu berlaku juga untuk Anda.

### Strategi failover LLM

`scripts/ai_hermes.py` mencoba **Panitia lebih dulu** (timeout 15 detik), lalu
otomatis beralih ke **DeepSeek** (timeout 30 detik). Kalau keduanya gagal,
Hermes mengembalikan pesan yang jujur bahwa analisis AI tidak tersedia —
**tanpa** menyertakan detail exception, karena pesan error dari penyedia LLM
bisa memuat potongan API key.

---

## 5. Menjalankan

### Opsi A — Skrip pembungkus (paling cepat)

```bash
# Windows
start.bat

# Linux / macOS
chmod +x start.sh && ./start.sh
```

> `start.bat` adalah acuan untuk proyek ini. `start.sh` masih memuat baris
> `python tele_gateway.py` dari era sebelum Telegram di-ditch — baris itu akan
> gagal kalau `TELEGRAM_BOT_TOKEN` tidak diset. Gunakan `start.bat` atau PM2.

### Opsi B — PM2 (disarankan untuk server)

```bash
pm2 start ecosystem.config.js
pm2 save
pm2 list          # harus muncul: sentinel-fastapi, sentinel-wa-bot
pm2 logs sentinel-fastapi
pm2 logs sentinel-wa-bot
```

`ecosystem.config.js` sudah dikonfigurasi dengan sengaja:

* `sentinel-wa-bot` memakai `instances: 1` — dua proses yang memegang folder
  `auth_info_baileys` yang sama akan saling menendang koneksi (status 440) dan
  bisa merusak `creds.json`.
* `max_restarts: 10` + `restart_delay: 10000` — WhatsApp menahan reconnect
  agresif. Restart-loop justru memperpanjang penalti.

### Opsi C — Manual (untuk pengembangan)

```bash
# Terminal 1 — Core
uvicorn main:app --host 127.0.0.1 --port 8000

# Terminal 2 — Gateway WhatsApp
cd wa_gateway && node index.js
```

---

## 6. Penautan WhatsApp

Ini bagian yang paling sering disalahpahami, jadi dibaca sampai habis.

### Arsitektur sesi: satu socket = satu nomor

| Folder | Isi | Dibuat oleh |
|---|---|---|
| `wa_gateway/auth_info_baileys/` | Kredensial **bot utama** | Login pertama bot utama |
| `wa_gateway/auth_info_baileys_<nomor>/` | Kredensial **tiap client** | Saat client menautkan nomornya |

Setiap nomor client mendapat sesi Baileys-nya sendiri. Ini bukan pilihan
desain yang bisa disederhanakan — lihat penjelasan di bawah.

`wa_gateway/wa_active_users.json` menyimpan daftar nomor client yang sedang
dipantau. **Berkas ini satu-satunya penentu siapa yang dilayani** — bukan
keberadaan folder sesi, dan bukan peta LID.

Selain `creds.json`, Baileys menulis berkas `lid-mapping-*.json` ke tiap folder
sesi. Berkas itu memetakan identitas LID (`136747530891451@lid`) ke nomor
telepon, dan **tersebar tidak beraturan**: pemetaan milik satu client bisa
tersimpan di folder client yang sama sekali lain — atau di folder bot utama,
yang justru tempat paling sering ia berada karena bot utamalah yang menerima
pesan. Karena itu pembacaannya memindai **semua** folder `auth_info_baileys*`.

> ⚠️ **Jalankan satu instance saja.** Dua proses yang memegang folder auth yang
> sama akan saling menendang (status 440) dan bisa merusak `creds.json` —
> artinya semua client harus pairing ulang.

> ⚠️ **LID tidak memuat digit nomor telepon.** Client `6281236405859` muncul di
> protokol sebagai `136747530891451@lid`. Setiap perbandingan identitas harus
> lewat peta LID; membandingkan `jid.includes(nomor)` untuk bentuk LID selalu
> meleset, dan kegagalannya **senyap** — bot hanya diam, tanpa satu pun error di
> log. Kalau chatbot tidak menjawab, periksa baris `PETA-LID` dan `DITOLAK` di
> log sebelum menuduh pairing.

### Langkah 1 — Login bot utama (sekali seumur hidup)

Bot utama **belum bisa mengirim pesan apa pun** sebelum ia sendiri tertaut, jadi
QR login-nya tidak mungkin dikirim lewat chat. QR dicetak sebagai teks di
terminal:

```bash
pm2 logs sentinel-wa-bot
# atau, kalau jalan manual: node index.js
```

Cari blok berikut, lalu pindai QR-nya dari HP **nomor bot utama**
(*WhatsApp → Setelan → Perangkat Tertaut → Tautkan Perangkat*):

```text
[GATEWAY] 🔑 BOT UTAMA BELUM TERTAUT — pindai QR di bawah ini.
```

QR berganti otomatis. Biarkan terminal tetap terbuka sampai muncul:

```text
[Gateway] 🚀 Terhubung ke WhatsApp!
```

**Ini satu-satunya tempat QR dipakai di seluruh sistem.** Nomor bot utama
sebaiknya nomor khusus — nomor pribadi tidak disarankan, karena seluruh chat
yang masuk ke nomor itu akan ikut diproses.

### Langkah 2 — Client menautkan nomornya (pakai KODE, bukan QR)

Setelah bot utama tertaut, client menjalankan alur ini **dari nomor apa pun yang
ingin dipantau**:

**a.** Client mengirim perintah ke nomor bot utama:

```text
/startSentinel 6281234567890
```

Nomor harus format internasional tanpa tanda baca, 8–15 digit. Awalan `0` lokal
akan dinormalisasi otomatis (`0812...` → `62812...`).

**b.** Bot membalas dengan **kode 8 karakter**:

```text
🔑 KODE TAUTAN SENTINEL

Nomor: 6281234567890
Kode: ABCD-EFGH

Cara memasukkan:
1️⃣ Buka WhatsApp di HP nomor di atas
2️⃣ Setelan → Perangkat Tertaut
3️⃣ Tautkan Perangkat → Tautkan dengan Nomor Telepon
4️⃣ Masukkan kode di atas

⚠️ Kode hangus dalam 3 menit.
```

**c.** Client memasukkan kode itu di HP-nya. Sesi aktif, dan nomor tersebut
tercatat di `wa_gateway/wa_active_users.json`.

**d.** Bot mengirim konfirmasi `✅ SENTINEL AKTIF` ke chat pengirim perintah.

Detail penting:

* **Kode berlaku 3 menit.** Lewat dari itu, bot mengirim pesan waktu habis dan
  sesinya dibuang. Ketik `/startSentinel <nomor>` lagi untuk kode baru.
* **Mengirim ulang perintah yang sama tidak membuat kode baru** — bot akan
  mengirim ulang kode yang masih berlaku, supaya kode yang mungkin sudah
  setengah dimasukkan tidak batal.
* Nomor yang salah ketik adalah penyebab kegagalan paling sering. Kode yang
  terbit tidak akan pernah cocok dengan HP yang memasukkannya.

### Kenapa kode, dan bukan QR

WhatsApp hanya mengizinkan **HP utama** (device primary) untuk menautkan device
baru. Device yang ditautkan lewat QR tidak bisa menautkan device lain. Jadi
model "client memindai QR dari bot" memang tidak mungkin.

Yang lebih menentukan: `requestPairingCode(nomor)` di Baileys membangun
`creds.me` dari **argumen nomornya** dan mengirim `link_code_companion_reg`
lewat socket yang memanggilnya. Kalau socket itu milik nomor lain, server
menolak. Itulah sebabnya tiap nomor client harus punya sesi Baileys sendiri,
dan sesi gateway hanya bertugas mengirim kode — bukan menerbitkan kredensial
atas nama nomor lain.

### Tabel perintah

| Perintah | Efek |
|---|---|
| `/startSentinel <nomor>` | Terbitkan kode tautan untuk nomor tersebut |
| `/startSentinel` (tanpa nomor) | Bot membalas petunjuk format nomor yang benar |
| `/stopSentinel <nomor>` | Hapus **satu** nomor dari daftar pantau |
| `/stopSentinel` (tanpa nomor) | Hapus **semua** nomor + `logout()` sesi bot utama |

`/startSentinel` **sengaja terbuka**: siapa pun yang menghubungi bot boleh
mendaftarkan nomornya, tanpa verifikasi. Ini keputusan sadar untuk kemudahan
demo — tidak ada daftar tunggu dan tidak ada kode undangan. Yang perlu diketahui
kalau sistem ini dipakai sungguhan:

* Orang lain bisa memicu pembuatan sesi Baileys untuk nomor **yang bukan
  miliknya**. Kode tautan tetap harus dimasukkan dari HP nomor itu, jadi tidak
  ada akun yang benar-benar bisa diambil alih — tapi sesi yang menganggur tetap
  memakan resource server.
* Batas satu instance tetap berlaku: keamanan bergantung pada `/stopSentinel`
  yang bisa dijalankan siapa pun, jadi jangan andalkan ini sebagai kontrol akses.

### Pemecahan masalah penautan

| Gejala | Artinya | Yang harus dilakukan |
|---|---|---|
| `Status Code: 428` berulang | `connectionClosed` — konstanta internal Baileys yang berarti TCP ditutup, **bukan** pesan dari WhatsApp | Tunggu. Backoff 2 menit sudah otomatis. **Jangan** restart berulang — itu memperpanjang penalti |
| `Status Code: 401` | Logged out. Kredensial dihapus, auto-reconnect dihentikan | Login ulang bot utama lewat QR di terminal |
| `Status Code: 403` | Akses ditolak. Nomor mungkin dibatasi | Auto-reconnect dihentikan **sengaja** untuk mencegah banned permanen. Hubungi dukungan WhatsApp |
| `Status Code: 440` | Connection replaced | Ada instance kedua yang jalan. Matikan salah satu |
| `Status Code: 515` setelah pairing | **Normal** — server minta reconnect setelah pair-success | Tidak ada. Bot reconnect otomatis dengan `devicePairingData` |
| HP bilang "couldn't link device" | Sesi teracuni, atau login tidak selesai | Ketik `/startSentinel <nomor>` lagi untuk sesi bersih |
| Bot **diam** walau sudah pairing, tanpa error di log | Gejala khas LID yang tidak terpetakan — identitas client tidak dikenali, jadi pesannya ditolak sebelum sempat diproses | Periksa `PETA-LID` dan baris `DITOLAK` di log. Lihat catatan LID di atas |

Untuk diagnosis mendalam, naikkan level log:

```bash
WA_LOG_LEVEL=debug pm2 restart sentinel-wa-bot
```

Setiap baris ber-tag `[PAIR ...]` adalah jejak terstruktur satu baris, mudah
di-`grep`. Panduan lengkap: [`wa_gateway/TROUBLESHOOTING-pairing.md`](wa_gateway/TROUBLESHOOTING-pairing.md).

### Log yang perlu dibaca saat bot tidak menjawab

Gateway menulis satu baris per pesan dengan tag `[MSG ...]`. Empat tag yang
menjawab hampir semua pertanyaan "kenapa bot diam?":

| Tag | Artinya | Yang perlu diperiksa |
|---|---|---|
| `PETA-LID` | Peta LID berhasil dibangun saat startup | `jumlah=` masuk akal? Kalau 0, tidak ada identitas yang bisa diterjemahkan |
| `DITOLAK` | Pesan ditolak Gerbang 0 — **ini yang biasanya berisi jawabannya** | Kolom `sebab:` menyebut alasannya persis |
| `SURUH-PAIRING` | Ajakan `/startSentinel` dikirim ke nomor belum tertaut | Wajar. Kalau muncul untuk client yang sudah tertaut, daftar client-nya bermasalah |
| `LOLOS` | Pesan lolos Gerbang 0 dan mulai diproses | Kalau `LOLOS` muncul tapi tidak ada balasan, masalahnya ada di Core, bukan di gateway |

Baris `💬 Konsultasi dari ... -> dibalas ke <nomor>` adalah penanda bahwa jalur
balasan benar-benar tersambung. Kalau pesan sudah `LOLOS` tetapi baris ini tidak
pernah muncul, penyebabnya hampir selalu `chatTarget` bernilai `null` — artinya
nomor client tidak berhasil ditentukan dari identitas LID.

### Endpoint internal gateway

`POST /api/send-message` di port 3000 — dipakai Sentinel Core untuk mengirim
alert. Butuh header `X-API-Key`.

```json
{
  "number": "6281234567890",
  "message": "Teks alert..."
}
```

| Status | Arti | Tindakan |
|---|---|---|
| `200` | Terkirim | — |
| `400` | Parameter `number`/`message` tidak ada | Bug di pemanggil |
| `401` | API key tidak cocok | Periksa `SENTINEL_WEBHOOK_API_KEY` di kedua `.env` |
| `503` | Bot utama belum terhubung ke WhatsApp | Tunggu bot tertaut |
| `500` | Gateway gagal mengirim | Periksa log gateway |

Core menangani setiap status ini secara berbeda dan mencatatnya ke log dengan
kategori yang bisa ditindaklanjuti (`main.py:140-241`).

---

## 7. Mock Server

Mock server memberi respons instan (0 ms) tanpa memakai kuota API publik —
berguna untuk demo, rekaman video, dan pengujian alur bot.

```bash
python mock_server/mock_server.py
```

Aktif di `http://localhost:8080`.

| Endpoint | Fungsi |
|---|---|
| `GET /health` | Cek status server |
| `GET /api/scenarios` | Daftar seluruh skenario |
| `GET /api/scenario/{key}` | Payload teknis + pesan alert untuk satu skenario |
| `POST /api/scan` | Simulasi hasil scan berdasarkan nama berkas |

### Empat skenario pengujian

| Key | Menguji |
|---|---|
| `scenario_1_apk_trojan` | APK Trojan bermodus undangan pernikahan / surat tilang |
| `scenario_2_pdf_phishing` | PDF berisi tautan phishing dengan form input password |
| `scenario_3_fake_extension` | `.pdf` yang sebenarnya binary APK |
| `scenario_4_clean_file` | Dokumen sah — memverifikasi SENTINEL **tidak** memunculkan peringatan palsu |

Skenario 4 sama pentingnya dengan tiga lainnya: peringatan palsu pada kiriman
sehari-hari adalah cara tercepat membuat korban mengabaikan peringatan yang benar.

### Pengujian dengan Postman

1. Buka Postman → **Import**.
2. Pilih `mock_server/SENTINEL_Postman_Collection.json`.
3. Jalankan request yang tersedia untuk memicu tiap skenario.

---

## 8. Pengujian

### Uji otomatis lokal

```bash
# Tidak butuh API key maupun jaringan
python scripts/test_no_secret_leak.py
python scripts/test_vt_states.py
python scripts/test_micro_scripts.py
python scripts/test_chat_guard.py
python scripts/test_archive_inspector.py
python scripts/test_office_inspector.py
python scripts/test_pdf_extractor.py
python scripts/test_redirect_chain.py

# Butuh API key di .env
python scripts/test_hermes_agent.py
python scripts/test_alert_delivery.py

# Verifikasi kesiapan deploy
python scripts/verify_deploy.py
```

| Skrip | Yang diuji |
|---|---|
| `test_no_secret_leak.py` | Tidak ada kredensial yang ikut ter-commit |
| `test_vt_states.py` | Tiga keadaan VirusTotal (dikenal / belum dikenal / gagal) |
| `test_micro_scripts.py` | Ekstraksi URL, perhitungan hash, heuristik DOM |
| `test_chat_guard.py` | Guardrail konsultasi — pertanyaan kode ditolak, pertanyaan keamanan lolos |
| `test_redirect_chain.py` | Link pendek berbahaya terdeteksi **dan** situs resmi tidak ikut dicurigai |
| `test_archive_inspector.py` | Deteksi isi arsip, plus pertahanan terhadap zip bomb & path traversal |
| `test_office_inspector.py` | Makro dan tautan tersembunyi; dokumen biasa tidak ikut dicurigai |
| `test_pdf_extractor.py` | Link PDF termasuk yang terkompresi dan heksadesimal |
| `test_hermes_agent.py` | Loop agent: pemilihan tool, cache, batas langkah, fallback |
| `test_alert_delivery.py` | Pengiriman alert dan pemetaan status code |
| `verify_deploy.py` | Penanda versi kode + tool agent benar-benar tersedia |

Beberapa uji memakai aturan **tiga-keadaan**: kegagalan melaporkan **"DILEWATI"**,
bukan lulus diam-diam. Contohnya bagian arsip di `test_archive_inspector.py` akan
melaporkan "DILEWATI" selama `rarfile`/`py7zr` belum dipasang.

### CI/CD

`.github/workflows/ci.yml` menjalankan dua job:

* **Uji tanpa API key** — selalu jalan.
* **Uji yang butuh API key** — butuh secrets repo (`DEEPSEEK_API_KEY`,
  `TELEGRAM_BOT_TOKEN`, `VIRUSTOTAL_API_KEY`). Job ini dilewati (bukan gagal)
  untuk PR dari fork, supaya kontribusi luar tidak terblokir karena sebab yang
  bukan salah mereka.

`deploy.yml` hanya berjalan **setelah CI lulus**, dan memverifikasi kode di
server **sebelum** restart PM2. Kalau verifikasi gagal, server tetap menjalankan
versi lama yang sehat daripada mati dengan versi yang tidak bisa jalan.

---

## 9. Struktur Direktori

```text
sentinel-threat-gateway/
├── .github/workflows/
│   ├── ci.yml                       # Uji otomatis (dua job: dengan & tanpa API key)
│   └── deploy.yml                   # Deploy ke VPS, hanya setelah CI lulus
├── docs/
│   ├── VIRUSTOTAL_SAFEBROWSING_API_DOSSIER.md  # Spesifikasi VirusTotal v3 & Safe Browsing v4
│   └── HERMES_PROMPT_ENGINEERING.md            # System prompt & format JSON Hermes
├── mock_server/
│   ├── dummy_payloads.json          # Dataset 4 skenario ancaman
│   ├── mock_server.py               # HTTP mock server lokal (port 8080)
│   └── SENTINEL_Postman_Collection.json
├── scripts/
│   ├── # --- Pipeline inti ---
│   ├── vt_client.py                 # Klien VirusTotal v3 (hash lookup & upload)
│   ├── safebrowsing_client.py       # Klien Google Safe Browsing v4
│   ├── dom_phishing_detector.py     # Heuristik DOM (form password, merek palsu, TLD)
│   ├── pdf_link_extractor.py        # Ekstraktor hyperlink dari PDF (3 jalur parser)
│   ├── archive_inspector.py         # Bongkar isi arsip, deteksi penyamaran & zip bomb
│   ├── office_inspector.py          # Deteksi makro & tautan tersembunyi di dokumen Office
│   ├── redirect_chain.py            # Telusuri rantai redirect + WHOIS/DNS domain tujuan
│   ├── chat_guard.py                # Rate limit + guardrail topik konsultasi
│   ├── # --- Lapis AI ---
│   ├── ai_hermes.py                 # Hermes: formatter alert + agent dengan tool
│   ├── ai_hermes_local.py           # Varian Hermes untuk model lokal
│   ├── hermes_tools.py              # 7 tool function-calling untuk agent
│   ├── # --- Pengujian ---
│   ├── test_no_secret_leak.py       # Tidak ada kredensial ter-commit
│   ├── test_vt_states.py            # Tiga keadaan VirusTotal
│   ├── test_micro_scripts.py        # Ekstraksi URL, hash, heuristik DOM
│   ├── test_chat_guard.py           # Guardrail konsultasi
│   ├── test_redirect_chain.py       # Rantai redirect & domain tujuan
│   ├── test_archive_inspector.py    # Isi arsip, zip bomb, path traversal
│   ├── test_office_inspector.py     # Makro & tautan tersembunyi
│   ├── test_pdf_extractor.py        # Link PDF (termasuk heksadesimal)
│   ├── test_hermes_agent.py         # Loop agent (butuh API key)
│   ├── test_alert_delivery.py       # Pengiriman alert (butuh API key)
│   └── verify_deploy.py             # Verifikasi kode di server sebelum restart
├── wa_gateway/
│   ├── index.js                     # Bot utama (Baileys): pairing, monitoring, konsultasi
│   ├── package.json                 # Dependensi Node.js gateway
│   ├── PLAN-client-linking.md       # Rancangan alur penautan client
│   ├── TROUBLESHOOTING-pairing.md   # Panduan diagnosis masalah pairing
│   ├── wa_active_users.json         # Daftar nomor client tertaut (runtime, gitignored)
│   └── auth_info_baileys*/         # Kredensial WhatsApp (runtime, gitignored)
├── .env.example                     # Template konfigurasi
├── .gitignore
├── ecosystem.config.js              # Konfigurasi proses PM2
├── main.py                          # Core Pipeline (FastAPI)
├── tele_gateway.py                  # Gateway Telegram — TIDAK DIPAKAI
├── start.bat / start.sh             # Skrip pembungkus
├── setup_server.md                  # Panduan setup server Linux (Ubuntu/Debian)
├── requirements.txt
├── LICENSE
└── README.md
```

---

## 10. Keamanan & Batasan

Bagian ini merangkum keputusan keamanan yang sudah tertanam di kode.

**Autentikasi.** Semua endpoint webhook (`/webhook/ingest`, `/webhook/chat`) dan
endpoint gateway (`/api/send-message`) memerlukan `X-API-Key`. Kalau
`SENTINEL_WEBHOOK_API_KEY` belum diset, server menolak **semua** request dengan
503 — gagal tertutup, bukan gagal terbuka. Ini disengaja: lebih baik mati total
daripada diam-diam terbuka.

**Path traversal.** `validate_file_path()` menolak `file_path` apa pun di luar
`SENTINEL_QUARANTINE_DIR` (dibandingkan lewat `os.path.realpath`, jadi symlink
tidak bisa dipakai untuk lolos).

**Privasi chat.** Bot hanya memproses percakapan yang menyangkut client tertaut:
chat client dengan bot, dan pesan yang **masuk ke** client tertaut dari siapa
pun. Pesan yang client kirim **keluar** ke orang lain tidak diproses — itu bukan
urusan bot. Grup dibaca untuk deteksi, tetapi tidak pernah dibalas.

Baris log untuk pesan yang dilewati sengaja **tidak memuat isi pesan** — log yang
memuat percakapan pribadi hanya memindahkan kebocoran dari LLM ke berkas log.
Yang dicatat adalah identitas (dari/ke) dan alasan penolakan, bukan teksnya.

**Kelemahan yang diketahui: `/startSentinel` terbuka.** Tidak ada autentikasi
siapa pun yang boleh mendaftarkan nomor. Kode tautan tetap harus dimasukkan dari
HP nomor bersangkutan, jadi tidak ada akun yang bisa diambil alih — tetapi siapa
pun yang tahu nomor bot dapat memicu pembuatan sesi, dan siapa pun dapat
menjalankan `/stopSentinel` untuk mematikan pemantauan. Untuk pemakaian
sungguhan, ini yang pertama perlu ditutup.

**Anti-loop.** Tiga gerbang berlapis di gateway (pesan bot sendiri, dedup
`msg_id`, batas chat dengan bot) ditambah pemutus anti-pantulan di Core
(`main.py:801`) yang membandingkan **teks** pesan masuk dengan balasan terakhir
yang kita kirim. Ini bukan rate limit — pengirimannya memang tidak pernah
dilakukan.

**Kredensial tidak pernah bocor ke pesan pengguna.** Detail exception dari
penyedia LLM bisa memuat potongan API key, jadi pesan kegagalan yang dikirim ke
WhatsApp selalu berupa teks umum, sementara detail aslinya hanya masuk log server.

**Yang belum ditangani.** Daftar ini jujur, bukan daftar fitur:

* `CHAT_MEMORY` disimpan di memori proses — hilang saat restart.
* Belum ada rate limit global per nomor; `chat_guard` membatasi per pengirim.
* Satu nomor bot untuk banyak client berarti semua client **berbagi** kuota
  DeepSeek, VirusTotal, dan Safe Browsing.

---

## 11. Dokumentasi Lanjutan

| Dokumen | Isi |
|---|---|
| [`setup_server.md`](setup_server.md) | Setup server Linux, systemd, PM2 |
| [`wa_gateway/TROUBLESHOOTING-pairing.md`](wa_gateway/TROUBLESHOOTING-pairing.md) | Diagnosis mendalam masalah pairing |
| [`wa_gateway/PLAN-client-linking.md`](wa_gateway/PLAN-client-linking.md) | Rancangan alur penautan client |
| [`docs/VIRUSTOTAL_SAFEBROWSING_API_DOSSIER.md`](docs/VIRUSTOTAL_SAFEBROWSING_API_DOSSIER.md) | Spesifikasi API & kuota |
| [`docs/HERMES_PROMPT_ENGINEERING.md`](docs/HERMES_PROMPT_ENGINEERING.md) | Prompt engineering & format keluaran |

---

## 12. Lisensi

Dilisensikan di bawah lisensi MIT. Lihat berkas [LICENSE](LICENSE) untuk
informasi lebih lanjut.
