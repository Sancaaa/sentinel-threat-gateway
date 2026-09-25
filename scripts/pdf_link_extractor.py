"""
Ekstraktor link PDF untuk SENTINEL Threat Gateway.

Kenapa berkas ini ditulis ulang
-------------------------------

Versi sebelumnya mencoba tiga jalur (pypdf -> PyMuPDF -> regex atas byte
mentah) dengan **setiap** percobaan dibungkus `except: pass`, lalu selalu
mengembalikan daftar. Akibatnya, lima keadaan yang sangat berbeda
menghasilkan nilai yang sama persis:

    berkas tidak ada        -> []
    berkas BUKAN PDF        -> []
    PDF rusak               -> []
    PDF kosong              -> []
    PDF bersih tanpa link   -> []

Pemanggil tidak punya cara apa pun membedakan **"sudah diperiksa, tidak ada
link"** dari **"gagal membaca sama sekali"**. Untuk modul yang tugasnya justru
menemukan link phishing tersembunyi, "tidak ada link" yang keliru berarti
lampiran berbahaya dinyatakan bersih.

Ini pola yang sama dengan tiga-keadaan VirusTotal di proyek ini — kegagalan
yang menyamar sebagai hasil bersih.

Dua bug nyata lain yang ikut ditemukan saat pemeriksaan
-------------------------------------------------------

1. **Regex tidak bisa membaca stream PDF terkompresi.**

   Sebagian besar PDF sungguhan mengompres isinya (`/Filter/FlateDecode`).
   URL di dalamnya tidak lagi terbaca sebagai teks, jadi jalur regex
   kehilangan seluruh link — tanpa satu pun pesan. Diuji: URL di dalam stream
   terkompresi hanya ketemu karena `pypdf` berjalan.

   Ini penting karena `fitz` (PyMuPDF) **tidak ada di `requirements.txt`**.
   Di laptop pengembang keduanya terpasang, jadi jalur regex tidak pernah
   benar-benar diuji sampai ke server.

2. **URL di dalam anotasi terpotong.**

   PDF menulis `(` dan `)` di dalam string sebagai `\\(` dan `\\)`. Baris
   `.split(")")[0]` memotong di tanda kurung yang sudah di-escape, sehingga
   `http://jahat.top/(a)` terbaca `http://jahat.top/(a` — dan kalau tanda
   kurungnya ada di dalam domain, yang dinilai adalah **domain yang salah**.

Batas kewenangan tidak berubah: modul ini hanya mengumpulkan URL. Tidak ada
vonis apa pun di sini.
"""

import os
import re
from typing import Any, Dict, List, Tuple

# Batas ukuran berkas yang dibaca jalur regex. PDF normal jauh di bawah ini;
# yang lebih besar hampir pasti bukan lampiran WhatsApp.
BATAS_BACA_BYTE = 64 * 1024 * 1024

# --- Pembersihan URL -----------------------------------------------------

# Escape oktal PDF: `\050` = `(`, `\051` = `)`, `\134` = `\`.
_RE_OKTAL = re.compile(r"\\([0-7]{1,3})")

# Escape satu karakter PDF: `\(`, `\)`, `\\`.
_RE_ESCAPE = re.compile(r"\\([()\\])")


def _unescape_pdf(teks: str) -> str:
    """
    Buka escape PDF pada sebuah string.

    Dikerjakan SEBELUM pemotongan, dan itu urutan yang penting: kalau
    dipotong dulu, `\\)` akan dianggap sebagai penutup string dan URL-nya
    terpotong di tengah — bug yang membuat domain bisa salah dinilai.
    """
    # Oktal dulu (`\050`), baru escape karakter (`\(`).
    teks = _RE_OKTAL.sub(lambda m: chr(int(m.group(1), 8)), teks)
    teks = _RE_ESCAPE.sub(lambda m: m.group(1), teks)
    return teks


def _tutup_kurung_berlebih(u: str) -> str:
    """
    Buang kelebihan tanda kurung PENUTUP di ujung URL.

    Kenapa perlu, dan kenapa hanya `)`:

    Di dalam PDF, URL bisa diapit tanda kurung sebagai pembatas string —
    `(http://x.xyz/a)`. Kurung penutup itu bagian sintaks PDF, bukan bagian
    URL. Tapi `(` dan `)` yang SAH juga boleh ada di dalam URL, jadi tidak
    bisa dibuang sembarangan.

    Aturannya: buang `)` di ujung selama jumlah `)` melebihi jumlah `(`.
    Dengan begitu `http://x.xyz/a(b)` tetap utuh (kurungnya berpasangan),
    sedangkan `http://x.xyz/a)` kehilangan kurung pembatasnya.

    Hanya `)` — bukan `(`. Membuang `(` di ujung akan merusak URL yang sah.
    """
    while u.endswith(")") and u.count(")") > u.count("("):
        u = u[:-1]
    return u


def _bersihkan_url(kotor: str) -> str:
    """
    Bersihkan URL yang sudah di-unescape.

    Dipotong di pembatas yang memang menandai akhir URL di dalam PDF —
    BUKAN di tanda kurung, karena tanda kurung yang sah sudah di-unescape
    menjadi karakter biasa dan boleh ada di dalam URL.
    """
    u = (kotor or "").strip()

    # Buang teks setelah pembatas struktur PDF.
    for pembatas in (">", "]", '"', "'"):
        if pembatas in u:
            u = u.split(pembatas)[0]

    # Spasi/tab/newline juga menandai akhir URL. Dikerjakan terpisah supaya
    # `(http://x.xyz/a b)` tidak menyisakan potongan yang tidak berarti.
    u = re.split(r"[\s]", u)[0] if u else ""

    # Tanda baca di ujung hampir selalu bagian kalimat, bukan bagian URL.
    u = u.rstrip(".,;:")

    # Buang kurung penutup yang jadi pembatas PDF (lihat _tutup_kurung_berlebih).
    u = _tutup_kurung_berlebih(u)

    # Hanya terima yang benar-benar URL web.
    if not u.lower().startswith(("http://", "https://")):
        return ""
    # Harus ada domain, bukan sekadar skema.
    sisa = u.split("://", 1)[1]
    if "." not in sisa.split("/")[0]:
        return ""
    return u


# --- Jaring URL dari teks ------------------------------------------------

# Pola URL di dalam teks PDF yang MASIH TER-ESCAPE.
#
# ⚠️  Urutannya penting, dan versi pertama berkas ini salah.
#
# PDF menulis kurung di dalam string sebagai `\(` dan `\)`. Kalau seluruh
# berkas di-unescape DULU lalu dicari, `URI(http://x.top/\(a\)b)` menjadi
# `URI(http://x.top/(a)b)` — dan sekarang tidak ada lagi cara membedakan
# kurung yang MENUTUP string dari kurung yang memang bagian URL. Regex
# berhenti di `)` pertama dan URL-nya terpotong jadi `http://x.top/(a`.
#
# Jadi batasnya dicari dalam bentuk TER-ESCAPE (`\(` bukan penutup, `\)`
# bukan penutup), lalu HANYA potongan URL-nya yang di-unescape.
#
#   [^()]  karakter biasa
#   \\[()] kurung yang di-escape — bagian URL, bukan pembatas
_RE_URL_ESCAPED = re.compile(
    r"https?://(?:[^\s()<>\"'\]\[{}|\\^`]|\\[()\\])+",
    re.IGNORECASE,
)


def _url_dari_teks(teks: str) -> List[str]:
    """
    Ambil URL dari teks PDF yang MASIH dalam bentuk ter-escape.

    `teks` harus BELUM di-unescape — lihat penjelasan di `_RE_URL_ESCAPED`.
    """
    keluar: List[str] = []
    for m in _RE_URL_ESCAPED.finditer(teks):
        # Unescape HANYA potongan URL-nya, bukan seluruh berkas.
        u = _bersihkan_url(_unescape_pdf(m.group(0)))
        if u:
            keluar.append(u)
    return keluar


# --- Tiga jalur -----------------------------------------------------------


def _lewat_pypdf(path: str) -> Tuple[List[str], str]:
    """Jalur 1: anotasi lewat pypdf. Mengembalikan (url, error)."""
    try:
        from pypdf import PdfReader
    except ImportError:
        return [], "pypdf tidak terpasang"

    try:
        reader = PdfReader(path)
        url: List[str] = []
        for page in reader.pages:
            if "/Annots" not in page:
                continue
            for annot in page["/Annots"]:
                obj = annot.get_object()
                target = (obj.get("/A") or {}).get("/URI")
                if target:
                    u = _bersihkan_url(_unescape_pdf(str(target)))
                    if u:
                        url.append(u)
        return url, ""
    except Exception as e:
        return [], f"{type(e).__name__}: {str(e)[:150]}"


def _lewat_fitz(path: str) -> Tuple[List[str], str]:
    """
    Jalur 2: lewat PyMuPDF. Mengembalikan (url, error).

    Dua sumber, dan yang kedua mudah terlewat:

    1. **Anotasi link** (`get_links`) — URL yang bisa diklik.
    2. **Teks halaman** (`get_text`) — URL yang cuma DITULIS, bukan link.

    Sumber kedua itu yang paling sering dipakai phishing: penyerang menulis
    `http://verifikasi-rekening.top` sebagai teks biasa supaya korbannya
    mengetik ulang, dan tidak ada anotasi apa pun untuk ditemukan. Sebelum
    ini jalur `fitz` hanya membaca anotasi, jadi URL semacam itu tidak pernah
    terlihat — di PDF yang justru paling berbahaya.

    `get_text` juga sudah membuka stream terkompresi DAN menerjemahkan string
    heksadesimal (`<42756b61>`) menjadi huruf, dua hal yang tidak bisa
    dilakukan regex atas byte mentah. Karena itu jalur ini yang menutup
    kelemahan tersebut, bukan jalur regex.
    """
    try:
        import fitz
    except ImportError:
        return [], "PyMuPDF (fitz) tidak terpasang"

    try:
        doc = fitz.open(path)

        # ⚠️  MuPDF membuka PDF yang rusak dengan SANGAT toleran. Berkas yang
        #     xref-nya hancur tetap "berhasil dibuka" — tapi hasilnya nol
        #     halaman, tanpa error, tanpa peringatan. Tanpa pemeriksaan di
        #     bawah, keadaan "tidak bisa dibaca" itu masuk sebagai jalur
        #     SUKSES dan pemanggil menyimpulkan "PDF sudah diperiksa, tidak
        #     ada link".
        #
        #     Itu persis bug yang berkas ini ditulis untuk menghapusnya.
        #
        #     `page_count == 0` bukan berarti rusak: PDF yang benar-benar sah
        #     boleh tidak punya halaman (mis. hanya berisi formulir atau
        #     metadata). Karena itu yang dipakai pembeda antara "rusak" dan
        #     "sah tapi kosong" adalah `xref_length()` — PDF sah punya
        #     katalog, trailer, dan halaman di tabel xref-nya, yang rusak
        #     hanya menyisakan satu objek.
        if doc.page_count == 0 and doc.xref_length() <= 2:
            doc.close()
            return [], ("berkas tidak bisa dibaca — xref rusak "
                        "(MuPDF membukanya tapi tidak menemukan objek)")
        if doc.needs_pass:
            doc.close()
            return [], "PDF terkunci kata sandi — isinya tidak bisa diperiksa"

        # ⚠️  DAN INI YANG PALING BERBAHAYA: PyMuPDF memilih cara membuka
        #     berkas dari EKSTENSINYA.
        #
        #     Untuk berkas berekstensi selain `.pdf`, ia jatuh ke mode teks
        #     dan membungkus byte APA PUN menjadi dokumen satu halaman. Diuji:
        #
        #         png.txt  (isi PNG)      -> dibuka sebagai 1 halaman
        #         zip.txt  (isi ZIP)      -> dibuka sebagai 1 halaman
        #         foto.txt (teks biasa)   -> dibuka sebagai 1 halaman
        #
        #     Artinya jalur ini mengaku "berhasil membaca PDF" untuk berkas
        #     yang sama sekali bukan PDF — dan hasilnya `ok=True`, "sudah
        #     diperiksa, tidak ada link".
        #
        #     PDF yang sungguh bisa dibaca wajib punya tabel xref. Berkas yang
        #     dibungkus mode teks selalu nol.
        if doc.xref_length() == 0:
            doc.close()
            return [], ("bukan PDF yang bisa dibaca — MuPDF hanya "
                        "membungkusnya sebagai teks (tidak ada tabel xref)")

        url: List[str] = []
        try:
            for page in doc:
                # (1) Anotasi link.
                for link in page.get_links():
                    if link.get("uri"):
                        u = _bersihkan_url(_unescape_pdf(str(link["uri"])))
                        if u:
                            url.append(u)
                # (2) Teks halaman. Di-unescape dulu karena `get_text` bisa
                #     mengembalikan sisa escape PDF pada sebagian dokumen —
                #     di sini tidak ada pembatas kurung lagi yang perlu
                #     dijaga, jadi urutan sebaliknya dari jalur regex.
                try:
                    teks = page.get_text() or ""
                except Exception:
                    continue  # satu halaman gagal jangan membatalkan sisanya
                url.extend(_url_dari_teks(_unescape_pdf(teks)))
        finally:
            doc.close()
        return url, ""
    except Exception as e:
        return [], f"{type(e).__name__}: {str(e)[:150]}"


def _dekompresi_stream(data: bytes) -> bytes:
    """
    Buka stream PDF yang terkompresi, untuk jalur regex.

    Tanpa ini, jalur regex kehilangan SELURUH link di PDF sungguhan —
    karena hampir semua PDF mengompres isinya, dan regex mencari pola teks
    yang sudah tidak ada lagi di byte mentah.
    """
    import zlib

    keluar = bytearray(data)
    for kata in (b"stream\r\n", b"stream\n"):
        pos = 0
        while True:
            i = data.find(kata, pos)
            if i < 0:
                break
            mulai = i + len(kata)
            akhir = data.find(b"endstream", mulai)
            if akhir < 0:
                break
            potongan = data[mulai:akhir]
            try:
                keluar.extend(zlib.decompress(potongan))
            except Exception:
                # Bukan stream FlateDecode, atau rusak. Lewati — jangan
                # menghentikan seluruh dekompresi karena satu stream.
                pass
            pos = akhir
    return bytes(keluar)


def _lewat_regex(path: str) -> Tuple[List[str], str]:
    """
    Jalur 3 (fallback): baca byte mentah, dengan dekompresi stream.

    Ini jalur terakhir dan paling lemah. Kalau ia yang dipakai, pemanggil
    berhak tahu — karena hasilnya tidak sekuat dua jalur di atas.
    """
    try:
        with open(path, "rb") as f:
            data = f.read(BATAS_BACA_BYTE)
    except Exception as e:
        return [], f"tidak bisa membaca berkas: {type(e).__name__}"

    try:
        # Cek header supaya berkas yang jelas bukan PDF tidak dipaksa dibaca.
        if not data.startswith(b"%PDF"):
            return [], "berkas tidak berawalan %PDF — bukan dokumen PDF"

        # ⚠️  Header `%PDF` saja TIDAK cukup untuk menyebut berkas ini PDF.
        #
        #     Berkas teks biasa yang kebetulan diawali `%PDF` (atau PDF yang
        #     dipotong tepat setelah headernya) akan lolos pemeriksaan di
        #     atas — dan karena jalur ini tidak melempar apa pun, ia akan
        #     dihitung sebagai jalur SUKSES. Akibatnya berkas yang sama
        #     sekali bukan PDF dilaporkan sebagai "sudah diperiksa, tidak ada
        #     link".
        #
        #     Penanda `%%EOF` adalah bagian wajib struktur PDF: ia menandai
        #     akhir tabel xref. PDF yang sungguh bisa dibaca selalu
        #     memilikinya.
        if b"%%EOF" not in data:
            return [], ("tidak ada penanda %%EOF — berkas tidak utuh "
                        "atau bukan PDF")

        #     Tapi `%%EOF` saja juga BELUM cukup, dan itu ketahuan dari uji:
        #     berkas teks yang ditulis `%PDF\nhalo\n%%EOF\n` lolos begitu saja
        #     — tidak ada satu pun objek PDF di dalamnya, tapi headernya benar
        #     dan penanda akhirnya benar. Dari luar ia tampak seperti PDF.
        #
        #     Yang membedakannya adalah tabel xref: setiap PDF wajib memuat
        #     `startxref` yang menunjuk ke tabel itu. Berkas yang tidak
        #     memilikinya tidak dapat diperiksa, apa pun isi headernya.
        if b"startxref" not in data:
            return [], ("tidak ada tabel xref (startxref) — berkas bukan "
                        "PDF yang bisa dibaca")

        # ⚠️  JANGAN unescape di sini — `_url_dari_teks` yang melakukannya,
        # setelah batas URL-nya ditemukan. Meng-unescape lebih dulu membuat
        # kurung pembatas PDF tidak bisa dibedakan dari kurung asli di dalam
        # URL, dan URL-nya terpotong di tengah.
        teks = _dekompresi_stream(data).decode("latin1", errors="ignore")
        return _url_dari_teks(teks), ""
    except Exception as e:
        return [], f"{type(e).__name__}: {str(e)[:150]}"


# --- API publik -----------------------------------------------------------


def periksa_pdf(path: str) -> Dict[str, Any]:
    """
    Ekstrak link dari PDF dengan TIGA KEADAAN yang bisa dibedakan.

    Mengembalikan dict:
        ok=True                      -> berhasil diperiksa; `url` mungkin kosong
        ok=False                     -> TIDAK diperiksa; `error` menjelaskan sebabnya
        `url`                        -> daftar URL unik (selalu ada, mungkin kosong)
        `jalur`                      -> jalur mana yang menghasilkan link
        `jalur_gagal`                -> {nama_jalur: alasan} untuk yang gagal

    ⚠️  Perbedaan `ok=True` dengan `url: []` dan `ok=False` itu inti berkas
    ini. Yang pertama berarti "diperiksa, tidak ada link". Yang kedua berarti
    "tidak diperiksa sama sekali". Menyamakan keduanya adalah bug yang sudah
    berulang di proyek ini.

    TIDAK PERNAH melempar.
    """
    hasil: Dict[str, Any] = {
        "ok": False,
        "url": [],
        "jalur": None,
        "jalur_gagal": {},
        "error": "",
    }

    if not path:
        hasil["error"] = "path kosong"
        return hasil

    if not os.path.exists(path):
        hasil["error"] = "berkas tidak ada"
        return hasil

    try:
        if os.path.isdir(path):
            hasil["error"] = "path adalah direktori, bukan berkas"
            return hasil
        if os.path.getsize(path) == 0:
            hasil["error"] = "berkas kosong (0 byte)"
            return hasil
    except Exception as e:
        hasil["error"] = f"tidak bisa membaca info berkas: {type(e).__name__}"
        return hasil

    semua: List[str] = []
    sukses: List[str] = []

    for nama, fungsi in (("pypdf", _lewat_pypdf), ("fitz", _lewat_fitz),
                         ("regex", _lewat_regex)):
        url, err = fungsi(path)
        if err:
            hasil["jalur_gagal"][nama] = err
            continue
        sukses.append(nama)
        if url:
            semua.extend(url)

    # --- Koreksi: jalur lemah tidak boleh menyelamatkan berkas yang rusak ---
    #
    # Diuji: PDF yang xref-nya hancur ditolak `pypdf` DAN `fitz` dengan alasan
    # yang tepat — tapi jalur regex tetap "berhasil" (ia hanya mencari pola
    # teks, jadi tidak pernah sadar berkasnya rusak) dan mengembalikan daftar
    # kosong. Hasil akhirnya `ok=True`, dan pemanggil menyimpulkan "PDF sudah
    # diperiksa, tidak ada link" — padahal tidak ada satu pun parser PDF yang
    # sanggup membukanya.
    #
    # Jalur regex memang sengaja dipakai sebagai jaring terakhir, dan pada
    # berkas yang memang PDF ia berguna (ia satu-satunya yang bekerja tanpa
    # `pypdf`/`fitz`). Tapi "saya tidak menemukan apa-apa di byte mentah"
    # bukan bukti berkasnya sudah diperiksa — apalagi kalau dua parser PDF
    # yang sesungguhnya sudah bilang berkasnya rusak.
    #
    # Karena itu: kalau regex satu-satunya yang "berhasil" PADAHAL `fitz`
    # gagal, itu kegagalan, bukan keberhasilan.
    if sukses == ["regex"] and "fitz" in hasil["jalur_gagal"]:
        hasil["jalur_gagal"]["regex"] = (
            "hanya menemukan pola teks, dan parser PDF mana pun tidak ada "
            "yang sanggup membuka berkas ini — tidak bisa dipastikan "
            "isinya sudah diperiksa"
        )
        sukses = []

    hasil["jalur"] = sukses[0] if len(sukses) == 1 else (sukses or None)

    # Buang duplikat, pertahankan urutan kemunculan.
    unik: List[str] = []
    for u in semua:
        if u not in unik:
            unik.append(u)
    hasil["url"] = unik

    # --- Inti tiga-keadaan ---
    #
    # `ok=True` HANYA kalau minimal satu jalur benar-benar selesai tanpa
    # error. Kalau ketiganya gagal — pypdf rusak, fitz tidak terpasang, dan
    # berkasnya bukan PDF — maka kita TIDAK memeriksa apa pun, dan itu harus
    # terlihat sebagai kegagalan, bukan sebagai daftar kosong.
    hasil["ok"] = bool(sukses)
    if not sukses:
        rinci = "; ".join(f"{k}: {v}" for k, v in hasil["jalur_gagal"].items())
        hasil["error"] = f"semua jalur gagal — {rinci}"

    # Kalau hanya regex yang berhasil padahal dua jalur lain gagal, hasilnya
    # jauh lebih lemah dan pemanggil berhak tahu. Ini yang terjadi di server
    # tanpa `fitz`, dan sebelumnya tidak ada satu pun tanda di log.
    if sukses == ["regex"]:
        hasil["peringatan"] = (
            "hanya jalur regex yang berhasil — link di dalam stream "
            "terkompresi tidak terbaca, dan URL bisa terpotong"
        )

    return hasil


def extract_links_from_pdf(pdf_path: str) -> List[str]:
    """
    Bentuk lama: kembalikan daftar URL saja.

    Dipertahankan supaya pemanggil yang sudah ada tidak putus, tapi
    **pemanggil baru sebaiknya memakai `periksa_pdf()`** — fungsi ini membuang
    perbedaan penting antara "tidak ada link" dan "gagal diperiksa".

    Daftar kosong di sini berarti salah satu dari keduanya; kalau Anda perlu
    tahu yang mana, pakai `periksa_pdf()`.
    """
    return periksa_pdf(pdf_path).get("url", [])


if __name__ == "__main__":
    import json
    import sys

    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    for p in sys.argv[1:]:
        print(f"\n=== {p} ===")
        h = periksa_pdf(p)
        print(json.dumps(h, indent=2, ensure_ascii=False)[:1200])
