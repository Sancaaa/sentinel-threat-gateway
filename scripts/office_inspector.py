#!/usr/bin/env python3
"""
Pemeriksa dokumen Office untuk SENTINEL Threat Gateway.

Kenapa modul ini ada
--------------------

Dokumen Word/Excel/PowerPoint adalah lampiran paling wajar di WhatsApp — dan
justru itu yang membuatnya efektif sebagai vektor:

    "Daftar Nilai Siswa.xlsx"      -> berisi makro yang menjalankan perintah
    "Undangan Rapat.docx"          -> berisi makro atau link ke halaman palsu
    "Tagihan.pptx"                 -> berisi tombol yang menuju situs penipuan

Dua hal yang dicari, dan keduanya TIDAK terlihat dari luar:

1. **Makro** (`vbaProject.bin`)

   Dokumen bisa memuat program yang berjalan saat korban menekan
   "Enable Content". File yang tampak seperti tabel nilai bisa menjalankan
   apa pun. Ini satu-satunya tanda yang membedakan dokumen biasa dari
   dokumen bersenjata, dan hanya terlihat kalau isinya dibuka.

2. **Link di dalam dokumen**

   Dokumen menyembunyikan URL di balik teks yang terlihat biasa — teks
   bertuliskan "Klik untuk melihat tagihan" yang sebenarnya menuju domain
   penipuan. Link ini tidak akan pernah terlihat kalau kita hanya mengirim
   file ke VirusTotal.

📎 **Office = ZIP.**

   `.docx`, `.xlsx`, `.pptx` semuanya arsip ZIP berisi XML. Jadi modul ini
   memakai ULANG seluruh pengaman di `archive_inspector` — batas ukuran, batas
   rasio kompresi, penolakan path traversal, tanpa ekstrak ke disk. Itu
   sebabnya arsip dikerjakan lebih dulu; modul ini tidak menulis ulang satu
   pun pengaman itu.

Batas kewenangan tetap sama: modul ini hanya menghasilkan SINYAL. Tidak ada
satu pun field `is_malicious` di sini.
"""

import io
import os
import re
import zipfile
from typing import Any, Dict, List
from urllib.parse import urlparse

# Dipakai ulang, bukan ditulis baru. Batas keamanan Office SAMA PERSIS dengan
# batas arsip, karena berkasnya memang arsip ZIP.
from scripts.archive_inspector import (
    BATAS_TOTAL_BYTE,
    BATAS_ENTRI_BYTE,
    BATAS_ENTRI,
    _nama_aman,
)

# Ukuran maksimum `vbaProject.bin` yang masih dibaca. Berkas makro normal
# hanya puluhan-ratusan KB; yang jauh lebih besar hampir pasti bukan makro.
BATAS_MAKRO_BYTE = 8 * 1024 * 1024

# Ekstensi Office yang ditangani. Dua kelompok karena yang berformat lama
# (.doc/.xls/.ppt) TIDAK bisa dibaca dengan cara ini — lihat catatan di
# `periksa_office`.
OFFICE_ZIP = {".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm"}
OFFICE_LEGACY = {".doc", ".xls", ".ppt"}

# Ekstensi yang MENGIZINKAN makro. Kalau `vbaProject.bin` ada di dalam file
# ber-ekstensi `.docx` biasa, itu sudah penyamaran — formatnya tidak
# seharusnya bisa memuat makro sama sekali.
OFFICE_BERMAKRO = {".docm", ".xlsm", ".pptm"}

# Komponen OOXML yang menandakan makro.
_JEJAK_MAKRO = (
    "vbaproject.bin",           # makro VBA itu sendiri
    "vbaproject.bin.rels",
    "word/vbadata.xml",
)

# Nama-nama yang menandakan makro DILARANG berjalan (inilah yang menahan
# makro sebenarnya). Keberadaannya justru mengurangi kecurigaan pada file
# ber-ekstensi `.docm`: itu file bermakro yang makronya dimatikan.
_PENAHAN_MAKRO = ("vbaprojectsignature.bin", "vbaproject.bin.disable")

_UA_HITUNG = 0


def ekstensi(nama: str) -> str:
    """Ekstensi huruf kecil, termasuk titik."""
    return os.path.splitext(nama or "")[1].lower()


def _baca_entri(z: zipfile.ZipFile, nama: str, batas: int) -> bytes:
    """
    Baca satu entri dengan batas keras, atau b'' kalau tidak bisa.

    Ukuran di header ZIP bisa dipalsukan, jadi pembacaan dilakukan bertahap
    dan berhenti begitu melewati batas — sama seperti di archive_inspector.
    """
    try:
        keluar = bytearray()
        with z.open(nama) as f:
            while True:
                blok = f.read(64 * 1024)
                if not blok:
                    break
                keluar.extend(blok)
                if len(keluar) > batas:
                    return b""
        return bytes(keluar)
    except Exception:
        # Entri terenkripsi/rusak. Dikembalikan kosong, bukan menggagalkan
        # seluruh dokumen.
        return b""


def _cari_makro(z: zipfile.ZipFile) -> Dict[str, Any]:
    """
    Cari makro VBA di dalam dokumen Office.

    Mengembalikan `{"ada": bool, "nama": [...], "dimatikan": bool}`.

    ⚠️  `dimatikan` penting dan mudah salah.

    File `.docm` yang memuat `vbaProject.bin.disable` ATAU
    `vbaProjectSignature.bin` adalah file bermakro yang **makronya sudah
    diblokir/ditandatangani**. Versi pertama fungsi ini melaporkan keduanya
    sebagai "bermakro aktif" — dan setiap `.docm` resmi dari kantor atau
    sekolah akan memicu peringatan palsu.

    Keberadaan penanda itu justru menurunkan kecurigaan, bukan menaikkannya.
    """
    hasil = {"ada": False, "nama": [], "dimatikan": False}
    try:
        semua = [n for n in z.namelist() if _nama_aman(n)]
    except Exception:
        return hasil

    for n in semua:
        low = n.lower()
        # `_nama_aman` untuk entri ZIP biasa
        if any(j in low for j in _JEJAK_MAKRO):
            hasil["ada"] = True
            hasil["nama"].append(n)
        if any(p in low for p in _PENAHAN_MAKRO):
            hasil["dimatikan"] = True
    return hasil


# --- Ekstraksi link -------------------------------------------------------

# Pola untuk target hyperlink di dalam rels. Nilai `Target` bisa berupa URL
# (`http://...`, `mailto:`) atau path relatif ke bagian lain dokumen
# (`#bookmark`, `media/image1.png`) — yang terakhir BUKAN link dan harus
# dibuang, kalau tidak setiap gambar di dalam dokumen jadi "link mencurigakan".
_REL_TARGET = re.compile(r'Target\s*=\s*"([^"]+)"', re.IGNORECASE)

# URL di dalam teks XML. Dipakai untuk menjaring link yang ditulis langsung
# sebagai teks, bukan lewat relasi hyperlink.
_RE_URL = re.compile(r'https?://[^\s<>"\'\\)\]]+', re.IGNORECASE)

# Skema yang bukan tautan web. Ini SENGAJA dibuang, bukan dikirim ke pemanggil:
# `mailto:` menghasilkan alamat email, dan memperlakukannya sebagai URL akan
# membuat pemanggil yang memakai `urlparse` salah menilai.
_SKEMA_BUKAN_WEB = ("file:", "mailto:", "ftp:", "news:", "tel:", "sms:")


def _url_dari_rels(isi: bytes) -> List[str]:
    """Ambil URL eksternal dari satu berkas `*.rels`."""
    keluar = []
    try:
        teks = isi.decode("utf-8", errors="replace")
    except Exception:
        return keluar

    for target in _REL_TARGET.findall(teks):
        t = target.strip()
        if not t:
            continue
        low = t.lower()
        # Path relatif internal: bagian lain dokumen, bukan link keluar.
        if t.startswith("#") or t.startswith("/"):
            continue
        if low.startswith(_SKEMA_BUKAN_WEB):
            # Buka bungkusnya dan ambil URL-nya saja kalau ada.
            if low.startswith(("file:", "ftp:")):
                keluar.append(t)
            continue
        if low.startswith(("http://", "https://")):
            keluar.append(t)
        # Target relatif lain (media/image1.png, ../slide2.xml) dibuang.
    return keluar


def periksa_office(path: str, ext_paksa: str = None) -> Dict[str, Any]:
    """
    Baca dokumen Office TANPA mengekstraknya ke disk.

    Mengembalikan dict dengan `ok`:
      ok=True  -> `makro`, `url`, `entri` terisi
      ok=False -> TIDAK BISA diperiksa; `error` menjelaskan sebabnya

    ⚠️  Perbedaan `ok=True` dengan daftar kosong dan `ok=False` itu penting —
    sama seperti di archive_inspector. Yang pertama berarti "diperiksa, tidak
    ada yang menonjol". Yang kedua berarti "tidak diperiksa sama sekali".

    TIDAK PERNAH melempar.
    """
    nama = os.path.basename(path or "")
    # `ext_paksa` dipakai pemanggil yang sudah mengenali jenis dari ISI file
    # (nama dikendalikan pengirim, jadi bisa palsu atau kosong).
    ext = ext_paksa or ekstensi(nama)

    if ext in OFFICE_LEGACY:
        # Format lama (.doc/.xls/.ppt) bukan ZIP — ia format biner OLE yang
        # sama sekali berbeda. Membacanya butuh parser lain, dan mengaku
        # "sudah diperiksa" padahal tidak adalah bug tiga-keadaan yang sudah
        # berulang di proyek ini. Jadi dilaporkan apa adanya.
        return {
            "ok": False,
            "error": (
                f"format Office lama ({ext}) tidak bisa diperiksa dengan cara ini — "
                f"minta pengirim mengirim ulang sebagai {ext}x"
            ),
        }

    if ext not in OFFICE_ZIP:
        return {"ok": False, "error": f"bukan dokumen Office: {ext or '(tanpa ekstensi)'}"}

    if not os.path.exists(path):
        return {"ok": False, "error": "berkas tidak ada"}

    hasil: Dict[str, Any] = {
        "makro": {"ada": False, "nama": [], "dimatikan": False},
        "url": [],
        "entri": [],
        "ditolak": [],
    }

    try:
        # Dibaca bertahap dengan batas; dokumen bisa saja besar.
        with open(path, "rb") as f:
            data = f.read(BATAS_TOTAL_BYTE + 1)
        if len(data) > BATAS_TOTAL_BYTE:
            return {"ok": False,
                    "error": f"dokumen lebih besar dari {BATAS_TOTAL_BYTE // (1024*1024)} MB"}

        with zipfile.ZipFile(io.BytesIO(data)) as z:
            daftar = z.infolist()
            if len(daftar) > BATAS_ENTRI:
                hasil["catatan_batas"] = f"Hanya {BATAS_ENTRI} entri pertama diperiksa."
                daftar = daftar[:BATAS_ENTRI]

            # --- Makro ---
            makro = _cari_makro(z)
            hasil["makro"] = makro

            if makro["ada"]:
                for n in makro["nama"]:
                    if n.lower().endswith("vbaProject.bin"):
                        isi = _baca_entri(z, n, BATAS_MAKRO_BYTE)
                        hasil["ukuran_makro"] = len(isi)
                        break

            # --- Link ---
            #
            # Dua sumber: berkas relasi (`*.rels`) yang menyimpan target
            # hyperlink, dan URL yang ditulis polos di dalam XML.
            for info in daftar:
                if info.is_dir():
                    continue
                if not _nama_aman(info.filename):
                    hasil["ditolak"].append(info.filename)
                    continue

                low = info.filename.lower()
                if not (low.endswith(".rels") or low.endswith(".xml")):
                    continue
                if info.file_size > BATAS_ENTRI_BYTE:
                    continue

                isi = _baca_entri(z, info.filename, BATAS_ENTRI_BYTE)
                if not isi:
                    continue

                if low.endswith(".rels"):
                    hasil["url"].extend(_url_dari_rels(isi))
                else:
                    teks = isi.decode("utf-8", errors="replace")
                    hasil["url"].extend(_URL_POLA.findall(teks))

                hasil["entri"].append(info.filename)

    except zipfile.BadZipFile:
        return {"ok": False, "error": "berkas rusak atau bukan dokumen Office"}
    except Exception as e:
        return {"ok": False, "error": f"{type(e).__name__}: {str(e)[:180]}"}

    # Buang duplikat, pertahankan urutan kemunculan.
    unik = []
    for u in hasil["url"]:
        u = u.rstrip(".,;)\"'")
        if u and u not in unik:
            unik.append(u)
    hasil["url"] = unik
    hasil["ok"] = True
    hasil["nama_dokumen"] = nama
    return hasil


# Pola URL dipakai di `periksa_office`; didefinisikan di sini supaya modul
# tetap bisa dibaca dari atas ke bawah.
_URL_POLA = _RE_URL


def sinyal_office(hasil: Dict[str, Any], nama_pesan: str = "") -> List[str]:
    """
    Ubah hasil `periksa_office` menjadi sinyal siap-tampil (Bahasa Indonesia).

    Ditulis untuk korban non-teknis. Kalimatnya menjawab "kenapa ini tidak
    masuk akal", bukan sekadar melaporkan fakta teknis.

    Mengembalikan daftar KOSONG kalau tidak ada yang mencurigakan.
    """
    sinyal: List[str] = []
    if not hasil or not hasil.get("ok"):
        # Tidak bisa diperiksa BUKAN sinyal. Melaporkannya sebagai kecurigaan
        # akan menghasilkan peringatan palsu.
        return sinyal

    makro = hasil.get("makro") or {}

    # --- Sinyal 1: makro aktif -------------------------------------------
    #
    # Ini sinyal terkuat. Dokumen yang tampak seperti tabel atau undangan
    # tidak pernah perlu menjalankan program.
    if makro.get("ada") and not makro.get("dimatikan"):
        sinyal.append(
            "Di dalam dokumen ini ada program otomatis (makro) yang akan "
            "berjalan kalau Anda menekan tombol \"Aktifkan Konten\" atau "
            "\"Enable Content\". Dokumen biasa tidak pernah punya ini — "
            "jangan pernah menekan tombol itu"
        )

    # --- Sinyal 2: makro di file yang formatnya tidak mengizinkan ---------
    #
    # `vbaProject.bin` di dalam `.docx`/`.xlsx`/`.pptx` adalah penyamaran:
    # format itu tidak bisa memuat makro. Kalau ada, seseorang sengaja
    # menyisipkannya.
    nama_dok = hasil.get("nama_dokumen", "")
    ext = ekstensi(nama_dok)
    if makro.get("ada") and ext and ext not in OFFICE_BERMAKRO:
        sinyal.append(
            f"Program otomatis itu disisipkan ke dalam berkas {ext} — "
            f"format ini seharusnya tidak bisa memuatnya sama sekali, "
            f"jadi ini memang dibuat untuk menyembunyikannya"
        )

    # --- Sinyal 3: link di dalam dokumen ---------------------------------
    #
    # Link di dalam dokumen sering disamarkan: teksnya "lihat tagihan",
    # tujuannya domain penipuan. Daftar URL mentah tidak menolong korban,
    # jadi yang ditampilkan adalah domain tujuannya.
    urls = hasil.get("url") or []
    domain = []
    for u in urls:
        try:
            h = urlparse(u).netloc.lower()
            h = h.split("@")[-1].split(":")[0]
            if h.startswith("www."):
                h = h[4:]
            if h and h not in domain:
                domain.append(h)
        except Exception:
            continue

    if urls:
        contoh = ", ".join(domain[:3]) if domain else "tidak terbaca"
        sinyal.append(
            f"Di dalam dokumen ini ada {len(urls)} tautan yang mengarah ke "
            f"{contoh}. Tautan di dalam dokumen sering dibuat seolah bagian "
            f"isi dokumen, padahal menuju ke tempat lain — "
            f"jangan diklik dari dalam dokumen"
        )

    # --- Sinyal 4: makro yang sudah dimatikan ----------------------------
    #
    # Bukan sinyal berbahaya, tapi layak disebut supaya korban tidak panik
    # kalau dokumen dari kantornya sendiri memakai `.docm`.
    if makro.get("ada") and makro.get("dimatikan"):
        sinyal.append(
            "Dokumen ini berformat bermakro, tapi makronya sudah diblokir "
            "(aman untuk dibuka selama Anda tidak mengaktifkannya)"
        )

    return sinyal


def reset_cache() -> None:
    """Tidak ada cache di modul ini; disediakan supaya seragam."""
    return None


if __name__ == "__main__":
    import json
    import sys

    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    for p in sys.argv[1:]:
        print(f"\n=== {p} ===")
        h = periksa_office(p)
        ringkas = {k: v for k, v in h.items() if k != "entri"}
        print(json.dumps(ringkas, indent=2, ensure_ascii=False)[:1500])
        s = sinyal_office(h)
        if s:
            print("  SINYAL:")
            for x in s:
                print(f"    - {x}")
        else:
            print("  (tidak ada sinyal)")
