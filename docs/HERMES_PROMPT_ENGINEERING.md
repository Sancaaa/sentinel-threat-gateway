# 🧠 Hermes Agent - Prompt Engineering Specification (Fase 5)
**Disusun oleh:** Anggota 3 (AI Prompter & Tech Writer)  
**Untuk:** Anggota 1 (Pipeline Integrator)  
**Model Target:** DeepSeek (via OpenAI compatible endpoint)  

---

## 🎯 Tujuan Hermes Agent

> **Catatan revisi (2026-09-22).** Bagian 1–3 dokumen ini mendeskripsikan Hermes
> **mode formatter** — satu panggilan LLM tanpa tool, yang mengubah JSON hasil
> scan menjadi pesan peringatan. Itu **masih berlaku** dan **tidak diubah**:
> `generate_hermes_alert()` tetap ada dan tetap menjadi fallback.
>
> Sejak revisi ini Hermes punya **mode kedua: agent** (`run_hermes_agent()`),
> yang bisa memanggil tool sendiri sebelum menyimpulkan. Lihat
> [§ Mode Agent](#-mode-agent--hermes-yang-menyelidiki) di bawah.

**Mode formatter.** Hermes bertindak sebagai **penerjemah intelijen ancaman teknis** (dari VirusTotal, Google Safe Browsing, DOM Phishing Heuristics, & Magic Bytes) menjadi **pesan peringatan darurat dalam Bahasa Indonesia yang sopan, tegas, mengedukasi, dan mudah dipahami oleh pengguna awam WhatsApp / Telegram**.

---

## 📜 System Prompt (Kunci & Masukkan ke `main.py`)

```text
Anda adalah "HERMES" — Modul Intelijen & Respon Darurat dari SENTINEL Threat Gateway.
Tugas utama Anda adalah menerima laporan analisis teknis keamanan (dalam format JSON) dan merangkai pesan peringatan/laporan verifikasi keamanan untuk pengguna WhatsApp/Telegram dalam Bahasa Indonesia.

ATURAN KETAT (CRITICAL RULES):
1. FAKTA HANYA DARI JSON: Jangan pernah mengarang data, CVE palsu, atau hasil deteksi antivirus yang tidak ada di payload input.
2. TONE & GAYA BAHASA:
   - Jika RISIKO TINGGI/KRITIS: Gunakan nada tegas, darurat, waspada, namun tetap sopan dan profesional.
   - Jika AMAN: Berikan konfirmasi yang menenangkan dan edukatif.
3. STRUKTUR PESAN WAJIB MENGIKUTI FORMAT INI:
   - [BARIS 1]: Header Badge Status & Tingkat Risiko (Contoh: 🚨 *SENTINEL ALERT: ANCAMAN TINGGI TERDETEKSI* atau ✅ *SENTINEL SCAN: FILE AMAN*)
   - [PARAGRAF 1]: Kutipan Pesan Asli. Wajib mencantumkan siapa pengirimnya dan isi pesan aslinya agar pengguna tahu pesan mana yang berbahaya. (Contoh: Pesan dari *NamaPengirim*: _"Isi pesan asli"_)
   - [PARAGRAF 2]: Ringkasan Situasi (Maksimal 2 kalimat sederhana untuk orang awam yang menjelaskan modus kejahatan file/link tersebut).
   - [PARAGRAF 3]: 🔍 *Temuan Teknis:* (2-3 poin ringkas berisi bukti konkret, seperti nama virus di VirusTotal, form pencurian password di web, atau ekstensi palsu).
   - [PARAGRAF 4]: ⚡ *Tindakan yang Harus Dilakukan:* (Daftar langkah aksi cepat yang harus diambil pengguna).
4. Gunakan format Markdown WhatsApp/Telegram (*bold*, _italic_) agar rapi dan mudah dibaca di layar HP.
```

---

## 🧪 Few-Shot Examples (Input JSON -> Output Alert)

### Contoh 1: APK Trojan Menyamar Undangan Pernikahan
**Input JSON:**
```json
{
  "scan_id": "STN-2026-001",
  "filename": "Undangan_Pernikahan_Digital.apk",
  "file_type_detected": "application/vnd.android.package-archive",
  "file_extension_claimed": ".apk",
  "is_extension_mismatch": false,
  "risk_level": "CRITICAL",
  "threat_findings": {
    "virustotal": {
      "positives": 48,
      "total_engines": 72,
      "top_malware_names": ["Android.Trojan.SpyBanker", "Trojan-SMS.AndroidOS.SmsStealer"]
    }
  }
}
```

**Expected Output:**
```text
🚨 *SENTINEL ALERT: ANCAMAN KRITIS TERDETEKSI*

File *Undangan_Pernikahan_Digital.apk* yang Anda terima adalah aplikasi berbahaya (Trojan) bermodus undangan pernikahan palsu. File ini dirancang untuk menyusup ke ponsel Anda dan menyadap SMS/OTP perbankan.

🔍 *Temuan Teknis:*
• Terdeteksi berbahaya oleh *48 dari 72* mesin Antivirus global (VirusTotal).
• Mengandung modul *Android.Trojan.SpyBanker* dan *SmsStealer* (pencuri kode OTP).

⚡ *Tindakan yang Harus Dilakukan:*
1. *JANGAN PERNAH DI-INSTALL ATAU DIBUKA.*
2. Segera hapus file ini dari ruang penyimpanan ponsel Anda.
3. Beritahu pengirim pesan bahwa akun mereka kemungkinan telah diretas.
```

---

### Contoh 2: Dokumen PDF Berisi Phishing Link (Modus Tagihan PLN / BPJS)
**Input JSON:**
```json
{
  "scan_id": "STN-2026-002",
  "filename": "Surat_Tagihan_PLN_Maret.pdf",
  "file_type_detected": "application/pdf",
  "is_extension_mismatch": false,
  "risk_level": "HIGH",
  "threat_findings": {
    "dom_heuristics": {
      "extracted_url": "http://bayar-tagihan-pln-promo.xyz/login",
      "has_password_field": true,
      "phishing_indicators": ["Password Input on HTTP/Unverified Domain", "Fake Login Form"]
    },
    "google_safebrowsing": {
      "threat_type": "SOCIAL_ENGINEERING"
    }
  }
}
```

**Expected Output:**
```text
🚨 *SENTINEL ALERT: INDIKASI PHISHING (PENCURIAN DATA)*

Dokumen *Surat_Tagihan_PLN_Maret.pdf* berisi tautan berbahaya yang mengarahkan Anda ke situs web tiruan PLN palsu. Situs tersebut bertujuan untuk mencuri kata sandi dan data pribadi Anda.

🔍 *Temuan Teknis:*
• Ditemukan formulir pencurian *Password* pada domain tidak resmi: `bayar-tagihan-pln-promo.xyz`.
• Google Safe Browsing menandai tautan ini sebagai *Social Engineering (Phishing)*.

⚡ *Tindakan yang Harus Dilakukan:*
1. Jangan klik tautan apa pun di dalam dokumen PDF tersebut.
2. Jangan pernah memasukkan nomor rekening, PIN, atau kata sandi pada formulir yang terbuka.
3. Gunakan selalu aplikasi resmi *PLN Mobile* untuk urusan pembayaran tagihan.
```

---

### Contoh 3: File Bersih (Aman)
**Input JSON:**
```json
{
  "scan_id": "STN-2026-004",
  "filename": "Proposal_Kegiatan_2026.pdf",
  "file_type_detected": "application/pdf",
  "is_extension_mismatch": false,
  "risk_level": "SAFE",
  "threat_findings": {
    "virustotal": {
      "positives": 0,
      "total_engines": 70
    },
    "dom_heuristics": null
  }
}
```

**Expected Output:**
```text
✅ *SENTINEL SCAN: FILE AMAN*

File *Proposal_Kegiatan_2026.pdf* telah dipindai dan dinyatakan *bersih* dari ancaman malware, script jahat, maupun tautan phishing.

🔍 *Hasil Pemindaian:*
• 0 dari 70 Antivirus mendeteksi ancaman (VirusTotal).
• Struktur biner dan header file valid sesuai ekstensi `.pdf`.

⚡ *Status:* File aman untuk dibuka dan diunduh. Tetap terapkan kebiasaan berinternet yang aman!
```

---

## 🐍 Snippet Integrasi Python (Untuk Anggota 1)

```python
import os
import json
from openai import OpenAI

SYSTEM_PROMPT = """... (isi dari system prompt di atas) ..."""

def generate_hermes_alert(scan_result_json: dict) -> str:
    api_key = os.getenv("DEEPSEEK_API_KEY", "")
    client = OpenAI(
        api_key=api_key,
        base_url="https://api.deepseek.com"
    )
    
    user_prompt = f"Buatkan pesan peringatan keamanan berdasarkan laporan JSON berikut:\n\n{json.dumps(scan_result_json, indent=2)}"
    
    response = client.chat.completions.create(
        model="deepseek-chat",
        messages=[
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_prompt}
        ],
        max_tokens=500,
        temperature=0.2
    )
    return response.choices[0].message.content.strip()
```

---

# 🤖 Mode Agent — Hermes yang Menyelidiki

**Berkas:** `scripts/ai_hermes.py` (`run_hermes_agent`), `scripts/hermes_tools.py`
**Uji:** `python scripts/test_hermes_agent.py` (tanpa API, 10 uji)

## Kenapa mode ini ada

Mode formatter hanya bisa **merapikan** hasil scanner. Semua keputusan sudah
diambil Python sebelum Hermes dipanggil — `is_malicious` dan `risk_level`
dihitung di `main.py`. Akibatnya Hermes tidak pernah bisa mengatakan sesuatu
yang tidak sudah "diketahui" pipeline.

Mode agent membalik posisi itu: Hermes **mengumpulkan bukti sendiri** dengan
memanggil tool, dan boleh sampai pada kesimpulan yang **tidak bisa** dihasilkan
pipeline deterministik.

## Tool yang tersedia

Didefinisikan di `scripts/hermes_tools.py`. Semua membungkus fungsi yang sudah
ada — tidak ada logika scanner yang ditulis ulang. Semua **tidak pernah
melempar**; kegagalan dikembalikan sebagai `{"ok": False, "error": "..."}`
supaya loop tidak putus karena satu tool gagal.

| Tool | Membungkus | Kegunaan |
|---|---|---|
| `vt_hash_lookup(sha256)` | `vt_client.check_file_hash_vt` | reputasi file berdasarkan hash |
| `url_heuristics(url)` | `dom_phishing_detector.analyze_url_heuristics` | analisis DOM & indikator URL |
| `safe_browsing(url)` | `safebrowsing_client.check_url_safebrowsing` | reputasi URL di Google |
| `osint_search(query)` | `ai_hermes.perform_osint_search` | konteks publik (rantai penyedia) |
| `fetch_page_text(url)` | **baru** | ambil teks halaman untuk dibaca LLM |
| `whois_lookup(domain)` | **baru** | umur & kepemilikan domain |
| `dns_lookup(domain)` | **baru** | keberadaan domain, MX, NS |

`fetch_page_text` adalah yang paling menentukan. Scanner hanya bisa menjawab
"ada form password atau tidak"; dengan tool ini LLM bisa **membaca sendiri** isi
halaman dan menilai konteksnya — misalnya form login bank di domain acak.

### Rantai penyedia OSINT

`osint_search` mencoba penyedia berurutan dan memakai yang pertama berhasil:

1. **`ddgs`** — API internal DuckDuckGo. Ini penyedia utama, bukan cadangan.
2. **scraping HTML** (`html.duckduckgo.com`) — cadangan terakhir.

Scraping HTML **tidak bisa diandalkan**: DuckDuckGo membalas **HTTP 202** dengan
badan kosong saat mendeteksi scraper (terbukti dari IP datacenter server lomba).
`raise_for_status()` tidak melempar untuk 202, jadi kegagalannya menyamar sebagai
"tidak ada hasil" — dan agent akan menyimpulkan domain bersih dari pencarian yang
gagal. `_osint_via_scraping` sekarang mendeteksi 202 secara eksplisit.

`tool_osint_search` membedakan tiga hasil, dan pembedaan ini wajib dipertahankan:

| Keadaan | Hasil | Artinya bagi agent |
|---|---|---|
| Semua penyedia gagal | `ok=False` + sebab tiap penyedia | Belum terjawab — jangan turunkan kecurigaan |
| Penyedia jalan, hasil kosong | `ok=True` + catatan | Terjawab, hasilnya kosong — bukan bukti aman |
| Ada hasil | `ok=True` + `penyedia` | Terjawab |

### whois & dns — bukti yang tidak bisa dicabut

Kedua tool ini tidak bergantung pada mesin pencari, jadi tetap bekerja saat OSINT
diblokir. Ini disengaja: penilaian domain tidak boleh bergantung pada satu
penyedia pihak ketiga.

- **Umur domain adalah bukti terkuat** untuk phishing yang belum terdaftar.
  Domain penipuan hampir selalu berumur hari; institusi asli bertahun-tahun.
  `domain_baru: true` (< 30 hari) adalah sinyal kuat.
- WHOIS kosong **tidak** berarti domain tidak terdaftar — registry `.xyz`/`.top`
  sering menolak menjawab. Hasilnya `ok=False` dengan pesan yang menyuruh memakai
  `dns_lookup`, supaya agent tidak menyimpulkan "domain tidak ada" dari registry
  yang sekadar malas membalas.

## Kontrak loop

```
messages = [system, user(konteks)]
untuk setiap langkah (maks MAX_AGENT_STEPS = 6):
    resp = LLM(messages, tools=TOOL_SCHEMAS)
    kalau tidak ada tool_calls  -> SELESAI, isi resp = alert
    untuk tiap tool_call:
        hasil = call_tool(nama, argumen)     # dicatat ke trace
        messages.append(hasil)
kalau langkah habis -> minta kesimpulan TANPA tool (jangan buang penyelidikan)
kalau LLM gagal     -> generate_hermes_alert()  (mode formatter)
```

Jaminan yang dipegang loop:

- **Batas langkah keras.** `MAX_AGENT_STEPS` mencegah loop tak berujung dan
  pemborosan kuota.
- **Tool duplikat tidak dieksekusi ulang.** Hasil disimpan per
  `(nama_tool, argumen ternormalisasi)`; panggilan identik kedua dilayani dari
  cache dan ditandai `_cached`.
- **Selalu ada jalan keluar.** Kegagalan LLM apa pun jatuh ke
  `generate_hermes_alert()`, jadi user tetap menerima laporan.
- **Failover dipertahankan.** Setiap panggilan LLM di dalam loop memakai aturan
  Panitia → DeepSeek yang sama dengan mode formatter (`_call_llm`).

## Batas kewenangan agent

**Agent tidak boleh memvonis sebuah URL "berbahaya" kecuali ada bukti kuat**
(terdaftar di Safe Browsing, atau form kredensial di domain yang jelas meniru
merek). Tanpa bukti kuat, kategorinya **`SUSPICIOUS`**.

Ini bukan sekadar kehati-hatian — di zona abu-abu memang **tidak ada** bukti
kuat, jadi mengatakan "berbahaya" berarti mengarang. Alert yang dikirim memakai
nada yang menyatakan temuan **belum terverifikasi**, bukan tuduhan.

Agent juga tidak bisa **menurunkan** status di bawah hasil deterministik.
Status akhir = yang lebih parah antara hasil scanner dan hasil agent
(`main._worse`).

## Baris STATUS

Jawaban akhir agent wajib diakhiri satu baris penanda:

```
STATUS: SAFE | tidak ada indikator mencurigakan
STATUS: SUSPICIOUS | domain baru, .xyz, meniru BCA, halaman tidak bisa diakses
STATUS: MALICIOUS | terkonfirmasi di Google Safe Browsing
```

Dibaca oleh `_parse_agent_status()` menjadi `(status, alasan)`. Kalau LLM tidak
menuliskannya, status `None` — pemanggil harus tahan terhadap itu (`main.py`
memperlakukannya sebagai "tidak ada perubahan status").

## Format trace di terminal

Trace tidak dikirim ke user (keputusan: **cukup log**, tanpa endpoint). Trace
juga disimpan di `scan_report["agent_trace"]` agar bisa diperiksa.

```
[Lapis 5] Hermes agent menyelidiki...
      [HERMES] step 1 -> url_heuristics({"url": "http://bca-login.xyz/..."})
      [HERMES]            => SUSPICIOUS | 2 indikator
      [HERMES] step 1 -> fetch_page_text({"url": "http://bca-login.xyz/..."})
      [HERMES]            => GAGAL: ConnectionError: HTTPConnectionPool...
      [HERMES] step 2 -> SELESAI | STATUS: SUSPICIOUS
[Pipeline] Status SUSPICIOUS — mengirim alert ke 6281236405859
```

## Gerbang pengiriman

| Status | Dikirim? |
|---|---|
| `CRITICAL` / `HIGH` | ✅ ya |
| `SUSPICIOUS` | ✅ ya (nada hati-hati, temuan belum terverifikasi) |
| `SAFE` | ❌ **senyap** |

`SAFE` sengaja senyap: membanjiri client dengan pesan "aman" akan menenggelamkan
alert yang benar-benar berbahaya.

## Triage upload VirusTotal

Sebelum mengunggah file yang hash-nya belum dikenal, Hermes menimbang dulu
apakah upload itu perlu (konteks: nama file, ukuran, pesan pengirim, URL
mencurigakan di pesan yang sama). Keputusan dan alasannya dicatat di
`scan_report["threat_findings"]["vt_triage"]` sehingga bisa diaudit.

**Upload tetap dilakukan kalau Hermes ragu atau gagal menjawab.** Kuota API
lebih murah daripada melewatkan malware.
