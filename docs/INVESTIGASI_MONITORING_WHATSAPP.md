# Investigasi pemantauan WhatsApp Sentinel

Tanggal: 26 September 2026. Checkout yang diperiksa: `9e46af8f4b442cbc47d753e1f415b54e6adfbcfd`.
Baileys dalam lockfile: `7.0.0-rc14`.

**Kesimpulan: dua gejala utama dapat direproduksi dari logika gateway Sentinel sebelum Hermes dipanggil.**
Kode menggunakan identitas pengirim untuk menentukan siapa yang berhak dilindungi dan menerima laporan.
Pada pemantauan akun yang sudah pairing, identitas penentunya seharusnya pemilik sesi penerima.
Ada pula cacat integrasi status Hermes dengan Core, pemulihan sesi setelah restart, serta pengolahan pesan dan file.

Investigasi ini menambahkan dua skrip diagnostik dan laporan ini. Logika aplikasi belum diperbaiki.

> **Status (branch `dev/rama`):** temuan di laporan ini sudah diperbaiki; lihat
> `docs/PEMBAGIAN_TUGAS_DEV_RAMA.md`. Dua skrip diagnostik (`scripts/investigate_*.py/.js`)
> sengaja **tidak** disimpan karena mendokumentasikan perilaku yang rusak. Penggantinya
> adalah uji penerimaan yang mengharapkan perilaku benar: `scripts/test_gateway_routing.js`
> dan `scripts/test_status_contract.py` (keduanya dijalankan CI). Perintah di bagian 2
> di bawah merujuk skrip lama tersebut.

**1. Apa yang sebenarnya dijalankan Sentinel**

```mermaid
flowchart TD
    G[Nomor bot utama / sesi gateway] -->|perintah pairing| C[Sesi Baileys per akun client]
    W[Pesan pribadi atau grup milik client] --> C
    C --> F[Filter pesan, ekstraksi URL/file, pemilihan penerima laporan]
    F -->|POST /webhook/ingest| P[FastAPI: scanner URL/file]
    P --> H[Hermes: investigasi dengan tool]
    H --> R[Core: gabungkan status dan putuskan pengiriman]
    R -->|POST /api/send-message| G
    G --> D[DM laporan ke client]
    U[Client mengobrol dengan bot utama] -->|POST /webhook/chat| Q[Hermes konsultasi]
    Q --> G
```

Ada dua fungsi berbeda: konsultasi melalui bot utama dan pemantauan pasif melalui sesi client.
Chatbot yang lancar membuktikan jalur konsultasi bekerja, tetapi belum membuktikan sesi pemantau menerima
pesan, melewati filter, dan mengirim investigasi ke penerima yang benar.

Hermes yang terhubung ke aplikasi adalah `scripts/ai_hermes.py`: agen melalui SDK OpenAI-compatible,
dengan API Panitia dan fallback DeepSeek. `scripts/ai_hermes_local.py` tidak diimpor oleh `main.py`.
Karena itu instalasi `hermes-cli` lokal bukan komponen yang menentukan alur ini.

Sumber: `wa_gateway/index.js:936,1501,2151,2328,2354`; `main.py:17,503,691,737`.

**2. Bukti dan batas verifikasi**

Jalankan dari root repo:

```powershell
node scripts/investigate_gateway.js
python scripts/investigate_core.py
```

- Gateway: 16 observasi, menggunakan isi callback `messages.upsert` asli yang dieksekusi dalam VM.
  Helper ekstraksi URL, pengenalan self-chat, dan pemilihan reply JID juga diambil dari sumber asli.
  Socket, HTTP, penulisan file, unduhan, dan timer diganti fixture. Pemeriksaan startup menjalankan
  fungsi startup asli dengan impor Baileys dan pembuatan socket diganti fixture.
- Core: 9 observasi, menggunakan fungsi asli yang dimuat dari AST. Respons scanner, Hermes, dan
  pengiriman dikendalikan fixture. Pemeriksaan pemblokiran event loop memakai `BackgroundTask`
  Starlette yang benar-benar terpasang, bukan tiruan scheduler.
- Semua 25 observasi berhasil direproduksi. Termasuk kontrol positif dan kebijakan senyap untuk SAFE;
  angka ini bukan jumlah 25 bug. Exit code 0 berarti observasi sesuai, **bukan** aplikasi sudah sehat.
- URL memakai domain `.invalid`; tidak ada pesan WhatsApp, panggilan LLM, atau pemindaian URL sungguhan.
  Skrip tidak memuat `.env`, kredensial WhatsApp, atau menjalankan gateway.
- Pemeriksaan sintaks JavaScript dan Python berhasil. Suite produksi secara keseluruhan tidak dijalankan;
  checkout ini tidak memiliki dependensi aplikasi lengkap, `.env`, sesi aktif, atau log VPS.

Hasil membuktikan perilaku checkout ini. Commit yang berjalan di VPS, bentuk event konkret dari HP,
dan keadaan koneksi/dekripsi tetap perlu dicocokkan dengan log produksi. Belum ada dasar untuk
menyimpulkan seluruh gangguan protokol Baileys mustahil; bug aplikasi di bawah sudah cukup menjelaskan
gejala tanpa memerlukan dugaan gangguan protokol.

**3. Akar pertama: pengirim non-pairing dibuang sebelum investigasi**

Sumber: `wa_gateway/index.js:1675,1766,1938,1953`.

Kode membentuk `jidLawan` dari `participant || remoteJid`, lalu mencari nomor tersebut di `activeUsers`.
Jika tidak cocok, `bukanChatDenganBot` bernilai true dan handler langsung `return`.
Tidak ada pengecualian untuk pesan masuk pada sesi client yang sudah aktif.

Contoh: A sudah pairing; X belum pairing. X mengirim link ke A.

| Nilai pada sesi A | Isi |
|---|---|
| `sessionKey` | nomor A |
| `isGateway` | false |
| `remoteJid` | nomor/JID X |
| `fromMe` | false |
| `cocokNomorClient` | false, karena yang dicari X |
| Hasil | `DITOLAK`, 0 panggilan Core |

Jika pengirim diganti B yang juga pairing, pesan lolos dan menghasilkan satu panggilan ingest.
Ini mereproduksi pola yang dilaporkan pengguna: pengujian antarnomor yang sama-sama pairing bekerja,
tetapi kiriman dari orang lain tidak. URL yang digunakan sama, sehingga reputasi URL dan jawaban LLM
bukan variabel yang menyebabkan perbedaan dalam reproduksi ini.

Perbaikan yang diperlukan: otorisasi pemantauan berdasarkan sesi penerima yang aktif.
Pengirim eksternal tidak perlu mendaftar agar pesannya diperiksa untuk melindungi A.
Pisahkan aturan ini dari otorisasi konsultasi dengan bot.

**4. Akar kedua: pesan grup tidak memiliki target laporan yang benar**

Sumber: `wa_gateway/index.js:1828,2094,2112,2129`.

Grup bisa lolos filter awal ketika ada client terdaftar. Namun `reportTarget` kemudian dicari dengan
mencocokkan `msg.key.participant` terhadap client terdaftar. `participant` adalah pengirim pesan grup.

| Pesan yang diterima sesi A | Perilaku yang direproduksi |
|---|---|
| Anggota X yang tidak pairing mengirim link | `reportTarget=null`; 0 ingest |
| Anggota B yang pairing mengirim link dengan JID nomor | ingest ditujukan ke B, bukan A |
| Anggota B memakai `900000000002@lid`, pemetaan tersedia | lookup gagal; 0 ingest |

Kasus LID juga memiliki cacat tersendiri: `petaLid` memakai kunci angka polos, sedangkan lookup pada
baris 2099 memakai `pTanpaDevice` yang masih memuat `@lid` ketika tidak ada suffix device.

Untuk sesi client A yang menerima pesan dari grup, penerima perlindungan sudah diketahui: A.
Nama grup dan anggota pengirim merupakan konteks investigasi. Tidak perlu menebak penerima dari
anggota pengirim, dan tidak perlu mengirim laporan ke grup agar grup bisa dipantau.

Komentar pada baris 1804 menyebut semua pesan grup berstatus `fromMe`. Asumsi itu keliru:
decoder Baileys menentukannya berdasarkan apakah pengirim anggota grup adalah akun sesi sendiri.
Pesan anggota lain tidak otomatis `fromMe=true`. [Decoder resmi Baileys rc14](https://github.com/WhiskeySockets/Baileys/blob/v7.0.0-rc14/src/Utils/decode-wa-message.ts).

**5. Restart menghilangkan pemantauan client**

Sumber: `wa_gateway/index.js:29,936,1501,2455,2467`.

Saat pairing, sesi per client memang dibuat. Tetapi startup hanya memanggil
`createSession(GATEWAY_KEY, true)`. Daftar `activeUsers` dibaca, tanpa membuat kembali socket client.
Reproduksi startup dengan dua client tersimpan tetap hanya menghasilkan satu sesi: `gateway`.

Dampak setelah restart/deploy: bot utama dapat menyambung dan melayani konsultasi, sementara
tidak ada socket untuk membaca DM dan grup milik client. Kredensial tersimpan bukan koneksi aktif.
PM2 menjaga proses hidup, tetapi proses hidup belum membuktikan seluruh akun sedang dipantau.

Perbaikan: pulihkan sesi masing-masing client aktif dari kredensial yang tersimpan, tangani status
tercabut/gagal secara eksplisit, dan sediakan status koneksi per akun.

**6. Obrolan grup biasa menutup jendela pemindaian selama 30 detik**

Sumber: `wa_gateway/index.js:2137,2170,2213`.

`ingatanGrup` diisi dalam cabang pesan teks **tanpa URL/file**, sebelum konsultasi grup dilewati.
Cabang URL/file kemudian melihat entri ini dan melewati investigasi karena menganggap grup baru dilaporkan.

Reproduksi: pesan grup `hello`, kemudian link dari B yang biasanya lolos. Hasilnya 0 ingest.
Timer diperbarui oleh teks grup berikutnya; grup yang terus aktif dapat terus menunda pemindaian.
Selain itu, ID pesan ditandai sebelum pemeriksaan cooldown sehingga pengulangan event yang sama
bisa tetap ditolak dedup meskipun timer sudah habis.

Perbaikan: dedup berdasarkan pesan dan penerima, dengan status pekerjaan yang jelas.
Aktivitas obrolan biasa tidak boleh menonaktifkan pemeriksaan ancaman yang berbeda.

**7. Hermes bisa sudah menghasilkan laporan berbahaya, tetapi Core memilih diam**

Sumber: `scripts/ai_hermes.py:621,673,787`; `main.py:244,252,720,725`.

Kontrak status berbeda:

| Komponen | Status |
|---|---|
| Prompt dan parser Hermes | SAFE, SUSPICIOUS, MALICIOUS |
| Urutan keparahan Core | SAFE, SUSPICIOUS, HIGH, CRITICAL |
| Gerbang pengiriman Core | SUSPICIOUS, HIGH, CRITICAL |

`_worse()` memberi indeks 0 kepada status yang tidak dikenal. Akibatnya
`_worse('SAFE', 'MALICIOUS')` menghasilkan `SAFE`, lalu laporan dibuang oleh gerbang pengiriman.

Reproduksi dengan fungsi pipeline asli:

| Scanner awal | Hermes | Jumlah alert |
|---|---|---:|
| Tidak menemukan ancaman | SAFE | 0, sesuai kebijakan senyap |
| Tidak menemukan ancaman | SUSPICIOUS | 1 |
| Tidak menemukan ancaman | MALICIOUS | 0, cacat integrasi |
| Menemukan ancaman | MALICIOUS | 1, karena scanner sudah menaikkan ke CRITICAL |

Ini menjelaskan jalur berbeda dari dua gejala awal: investigasi sudah berlangsung, tetapi keputusan
pengiriman salah. Sangat relevan jika tool Hermes baru menemukan bukti yang tidak ditemukan scanner awal.

Perbaikan: satu kontrak status yang tervalidasi. Tentukan pemetaan MALICIOUS berdasarkan bukti dan
kebijakan risiko; status yang tidak dikenal tidak boleh diam-diam diperlakukan setara SAFE.
Mengganti prompt saja tidak memperbaiki gerbang pengiriman.

**8. Background task memblokir Core selama menunggu scanner/LLM**

Sumber: `main.py:322,508,511,691,737,778,792,841,932`.

`process_threat_pipeline` dan `process_chat_reply` dideklarasikan `async def`, tetapi tidak memiliki
satu pun `await`. Keduanya memanggil I/O sinkron seperti `requests` dan SDK LLM sinkron.
Background task async dijalankan di event loop; tugas sinkron dijalankan di thread pool oleh
[implementasi Starlette](https://github.com/Kludex/starlette/blob/main/starlette/background.py).

Uji dengan BackgroundTask asli, pipeline asli, dan jeda 120 ms pengganti LLM membuktikan bahwa
callback heartbeat yang telah dijadwalkan baru berjalan setelah pipeline selesai. Panggilan agen
berjalan di thread yang sama dengan event loop.

Dampak: request berikutnya tertahan selama analisis. Ini faktor keterlambatan saat beban meningkat,
bukan penjelasan utama mengapa hanya pengirim paired yang lolos.

Perbaikan: pindahkan kerja sinkron ke worker/thread yang sesuai atau gunakan I/O async secara menyeluruh.
Untuk target 24 jam, pekerjaan dan pengiriman yang perlu bertahan dari restart memerlukan antrian persisten.

**9. Lampiran ditulis di lokasi yang ditolak Core**

Sumber: `wa_gateway/index.js:2039`; `main.py:39,116,772`; `.env.example`.

Gateway menulis `path.join(__dirname, '..', fileName)`, yaitu root proyek.
Core secara default hanya menerima berkas di `quarantine/`.
Reproduksi dokumen mencatat tujuan unduhan `root/sentinel-fixture.pdf`; validator asli menolaknya
dengan HTTP 400 sebelum analisis. Konfigurasi produksi bisa berbeda, sehingga klaim ini berlaku
pada default dan template konfigurasi yang diperiksa.

Perbaikan: samakan lokasi karantina kedua proses, buat nama internal yang aman/unik, dan gunakan
nama asli hanya sebagai metadata. Jangan melonggarkan validasi Core untuk menerima sembarang path.

**10. Cakupan pesan dan penentuan penerima masih memiliki celah**

| Temuan | Bukti | Dampak |
|---|---|---|
| Hanya `m.messages[0]` dibaca | Dua pesan URL dalam satu event menghasilkan satu ingest; baris 1400 | Pesan lain dalam batch hilang |
| Wrapper pesan tidak dinormalisasi | URL dalam `ephemeralMessage` menghasilkan 0 ingest; baris 1410 | Sebagian bentuk pesan tidak terbaca |
| Caption gambar tidak dibaca | `imageMessage.caption` berisi URL menghasilkan 0 ingest | Link pada caption terlewat; caption video juga tidak dibaca oleh kode ini |
| Target DM tergantung urutan daftar | B mengirim ke A; `activeUsers=[B,A]` menghasilkan target B; baris 2123 | Laporan dapat salah penerima |
| Dedup global lintas sesi | Event grup sama diterima dua sesi; hanya sesi pertama memproses; baris 443,2001 | Tidak memastikan tiap akun terlindungi menerima laporannya |
| ID ditandai sebelum POST berhasil | POST gagal, event diulang, tetap hanya satu percobaan POST; baris 2015 | Gangguan Core bisa menghilangkan investigasi tanpa retry |
| Teks pribadi pihak ketiga masuk konsultasi | B yang terdaftar mengirim teks biasa ke A, menghasilkan `/webhook/chat`; baris 2170,2328 | Aturan chatbot dan pemantauan tercampur |
| Self-chat berisi URL dibuang | `fromMe=true` + URL menghasilkan 0 ingest; baris 1994 | Uji kirim-ke-diri-sendiri bukan kontrol pemantauan masuk yang valid saat ini |

Baileys mendefinisikan `messages.upsert.messages` sebagai array dan menyediakan helper normalisasi
wrapper pesan. Kedua kemampuan tersebut perlu dipakai dengan benar di integrasi Sentinel.
[Tipe event rc14](https://github.com/WhiskeySockets/Baileys/blob/v7.0.0-rc14/src/Types/Events.ts),
[normalisasi pesan rc14](https://github.com/WhiskeySockets/Baileys/blob/v7.0.0-rc14/src/Utils/messages.ts).

**11. Riwayat Git menjelaskan regresi**

Commit `d06acd3` sebelumnya menambahkan pengecualian pesan masuk ke client, memilih sesi client sebagai
target DM, menutup konsultasi pihak ketiga, dan mengubah background task menjadi fungsi sinkron.
Commit terbaru `9e46af8` mengembalikan perubahan-perubahan tersebut.

Bukti lebih kuat daripada judul commit: blob Git `HEAD:wa_gateway/index.js` identik dengan `HEAD~2:wa_gateway/index.js`
(`be6d0b11c9c463f3f5542b099009d58e09ab019b`), dan `main.py` juga identik
(`d682eb5a41b8ef969546216e45ace5ecf7b9de70`). Keduanya kembali ke isi sebelum `d06acd3`.

Namun mengembalikan keseluruhan `d06acd3` juga tidak cukup: versi itu mengirim laporan grup ke JID grup
dan memilih socket tanpa memastikan keanggotaan grup. Itu tidak sesuai rancangan laporan DM ke pemilik
akun yang dipantau, serta belum menangani pemulihan sesi dan beberapa cacat lainnya.

CI yang ada berfokus pada scanner dan helper Python. Tidak ada pengujian event gateway yang mencakup
matriks pengirim/penerima/grup. Parser Hermes menerima MALICIOUS dalam uji unit, tetapi tidak ada uji
integrasi yang memastikan status tersebut melewati gerbang Core. Karena itu uji komponen dapat lolos
sementara fitur utama gagal.

**12. Urutan perbaikan yang disarankan**

1. Tetapkan identitas terpisah untuk pemilik sesi terlindungi, pengirim sumber, chat sumber, dan penerima
   laporan. Untuk pemantauan sesi client, penerima laporan adalah pemilik sesi aktif tersebut.
2. Pisahkan routing konsultasi bot dari pemantauan DM/grup. Pesan dari siapa pun yang masuk ke client
   terlindungi boleh diperiksa; teks biasa pihak ketiga tidak otomatis menjadi konsultasi.
3. Pulihkan semua sesi client aktif setelah restart, dengan status koneksi dan kegagalan per akun.
4. Proses seluruh pesan dalam batch, normalisasi wrapper, ambil caption, dan perbaiki lokasi unduhan.
5. Perbaiki dedup/cooldown dan retry. Analisis yang sama boleh dicache, tetapi pengiriman harus dilacak
   per penerima. Kegagalan sebelum job diterima tidak boleh ditandai selesai.
6. Satukan kontrak status Hermes/Core dan keluarkan operasi sinkron dari event loop.
7. Tambahkan pengujian penerimaan yang mengharapkan perilaku benar ke CI. Skrip investigasi saat ini
   mendokumentasikan perilaku rusak; skrip tersebut tidak boleh dianggap suite penerimaan produksi.

Kriteria selesai: pengirim non-pairing -> A menghasilkan investigasi untuk A; anggota grup mana pun -> A
menghasilkan investigasi untuk A; obrolan grup tidak menekan pemindaian; A dan B sama-sama menerima
perlindungan pada grup bersama; restart memulihkan monitoring tanpa pairing baru; ancaman yang baru
ditemukan Hermes tetap menghasilkan alert; dokumen berhasil mencapai pipeline; konsultasi bot tetap bekerja.

**13. Cara mencocokkan dengan VPS tanpa menebak**

Catat `git rev-parse HEAD` dan log startup tiap sesi client. Untuk satu pesan uji yang masuk ke A,
ikuti jejak berikut pada log gateway dan Core:

| Jejak terakhir | Lokasi masalah yang perlu diperiksa |
|---|---|
| Tidak ada sesi client tersambung setelah restart | Pemulihan sesi |
| `DITOLAK`, sebab lawan bicara bukan client tertaut | Filter pengirim |
| `LOLOS`, kemudian tujuan alert tidak dapat ditentukan | Pemilihan penerima |
| Grup baru saja dilaporkan, padahal sebelumnya hanya teks biasa | Cooldown grup |
| Error post Core HTTP 400 untuk dokumen | Lokasi karantina |
| `[Pipeline Start]`, lalu `[Lapis 5]` | Investigasi memang telah mencapai Hermes |
| Hermes MALICIOUS, lalu `Status SAFE — senyap` | Kontrak status |
| `ALERT TIDAK TERKIRIM` / HTTP 503 | Pengiriman via bot utama |

Ingest gateway saat ini belum menyertakan `msg_id`, meskipun model Core menyediakannya.
Tambahkan ID korelasi, session owner, source chat/sender, keputusan filter, status scan, dan status delivery
untuk memperjelas observasi berikutnya. Isi percakapan lengkap dan kredensial tidak diperlukan untuk itu.

Untuk uji penerimaan, gunakan nomor eksternal yang belum pairing dan domain/berkas uji keamanan yang
terkendali. Keberhasilan offline di laporan ini bukan klaim telah memverifikasi pengiriman nyata di HP.
