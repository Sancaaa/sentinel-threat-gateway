#!/usr/bin/env python3
"""
Pemeriksa arsip untuk SENTINEL Threat Gateway.

Kenapa modul ini ada
--------------------

Vektor ini kuat dan khas untuk pengguna non-teknis (orang tua, guru, murid),
karena **nama file** membuat korban membuka tanpa curiga:

    "Undangan Pernikahan.rar"   -> berisi Undangan.apk
    "Daftar Nilai Siswa.zip"    -> berisi Daftar.exe
    "Surat Undangan Rapat.rar"  -> berisi Surat.scr

Versi sebelumnya hanya mengenali `.zip` dan **tidak membuka isinya sama
sekali** — yang di-hash adalah arsipnya, yang belum pernah dilihat VirusTotal.
Hasilnya "belum ada di VT", dan tidak ada informasi apa pun.

Nilai modul ini bukan sekadar daftar isi. Yang membuatnya berguna bagi korban
adalah kalimat yang bisa langsung dimengerti:

    Arsip ini berisi `Undangan.apk`. File .apk tidak pernah dikirim lewat
    undangan pernikahan — jangan dipasang.

Bukan "arsip berisi 1 file executable", tapi penjelasan KENAPA itu tidak
masuk akal.

⚠️  MODUL INI MEMBUKA FILE YANG DIKIRIM PENYERANG.

Karena itu setiap batas di bawah bukan saran, melainkan syarat. Lihat bagian
"Pengaman" — zip bomb, path traversal, dan arsip terenkripsi ditangani
sebelum isinya dibaca.
"""

import io
import os
import zipfile
import tarfile
from typing import Any, Dict, List

# --- Batas keamanan ------------------------------------------------------
#
# Nilai-nilai ini melindungi dari arsip yang dibuat khusus untuk merusak
# pemeriksa. Jangan dinaikkan tanpa alasan yang sangat kuat.

# Total ukuran hasil ekstrak. Zip bomb kecil (42 KB -> 4 GB) sudah umum.
BATAS_TOTAL_BYTE = 50 * 1024 * 1024      # 50 MB

# Ukuran arsip yang boleh DIBACA daftar isinya (bukan diekstrak). Sedikit di
# atas batas unduh gateway (150 MB) supaya semua yang diunduh bisa diperiksa.
BATAS_BERKAS_ARSIP = 160 * 1024 * 1024


def _sebagai_berkas(data):
    """Terima bytes (pemanggil lama/uji) ATAU berkas yang sudah dibuka."""
    return io.BytesIO(data) if isinstance(data, (bytes, bytearray)) else data

# Ukuran satu entri. Satu file besar di dalam arsip kecil tetap mencurigakan.
BATAS_ENTRI_BYTE = 20 * 1024 * 1024      # 20 MB

# Rasio kompresi. File normal jarang melewati 20:1; zip bomb biasanya ribuan:1.
BATAS_RASIO = 100

# Jumlah entri. Arsip dengan ribuan entri hampir selalu serangan, bukan kiriman.
BATAS_ENTRI = 100

# Ekstensi yang berbahaya kalau ADA DI DALAM arsip.
#
# Ini inti nilai modul ini: `.apk` di dalam "Undangan Pernikahan.rar" adalah
# kombinasi yang tidak masuk akal, dan itulah yang dikatakan ke korban.
EKSTENSI_BERBAHAYA = {
    ".apk": "aplikasi Android",
    ".exe": "program Windows",
    ".scr": "screensaver Windows (cara menyamarkan program)",
    ".bat": "skrip perintah Windows",
    ".cmd": "skrip perintah Windows",
    ".com": "program Windows lama",
    ".msi": "pemasang Windows",
    ".vbs": "skrip Visual Basic",
    ".js":  "skrip JavaScript",
    ".jar": "aplikasi Java",
    ".ps1": "skrip PowerShell",
    ".hta": "aplikasi HTML Windows",
    ".lnk": "pintasan Windows (sering menunjuk ke program jahat)",
    ".iso": "berkas disk image",
    ".img": "berkas disk image",
    ".dll": "pustaka Windows",
    # Arsip bersarang: penyerang menyembunyikan program di dalam arsip lagi.
    ".zip": "arsip lain di dalamnya",
    ".rar": "arsip lain di dalamnya",
    ".7z":  "arsip lain di dalamnya",
}

# Ekstensi dokumen yang wajar ada di dalam arsip. Dipakai untuk menjelaskan
# konteks: arsip yang HANYA berisi dokumen tidak mencurigakan.
EKSTENSI_DOKUMEN = {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".jpg", ".jpeg", ".png", ".gif", ".txt", ".csv", ".mp3", ".mp4",
}

# Ekstensi arsip yang ditangani.
ARSIP_DIDUKUNG = {".zip", ".rar", ".7z", ".tar", ".gz", ".tgz"}


def ekstensi(nama: str) -> str:
    """Ekstensi huruf kecil, termasuk titik. '' kalau tidak ada."""
    return os.path.splitext(nama or "")[1].lower()


def _nama_aman(nama: str) -> bool:
    """
    Tolak entri yang mencoba keluar dari direktori arsip.

    Ini serangan path traversal: entri bernama `../../etc/passwd` atau
    `/etc/cron.d/x` yang, kalau diekstrak, menulis ke luar folder tujuan.

    Modul ini sengaja **tidak pernah mengekstrak ke disk** — hanya membaca ke
    memori. Jadi serangan ini tidak bisa berhasil di sini. Tapi entri seperti
    itu tetap ditolak dan **dicatat sebagai sinyal**, karena arsip yang
    memuatnya memang dibuat untuk menyerang.
    """
    if not nama:
        return False
    # Path absolut, atau naik ke atas direktori.
    n = nama.replace("\\", "/")
    if n.startswith("/") or n.startswith("../") or "/../" in n:
        return False
    # Drive letter Windows (C:\...).
    if len(n) > 1 and n[1] == ":":
        return False
    return True


def _periksa_zip(data: bytes) -> Dict[str, Any]:
    """Baca daftar isi ZIP tanpa mengekstrak ke disk."""
    hasil: Dict[str, Any] = {"entri": [], "ditolak": [], "terenkripsi": False}

    with zipfile.ZipFile(_sebagai_berkas(data)) as z:
        infos = z.infolist()

        if len(infos) > BATAS_ENTRI:
            hasil["catatan_batas"] = (
                f"Arsip memuat {len(infos)} entri — lebih dari batas "
                f"{BATAS_ENTRI}. Hanya {BATAS_ENTRI} pertama yang diperiksa."
            )
            infos = infos[:BATAS_ENTRI]

        total = 0
        for info in infos:
            # Entri direktori bukan berkas; lewati.
            if info.is_dir():
                continue

            if not _nama_aman(info.filename):
                hasil["ditolak"].append(info.filename)
                continue

            # Zip bomb: rasio kompresi ekstrem.
            #
            # Diperiksa TANPA mengekstrak. `zipfile` menyimpan ukuran asli di
            # header, dan header itu bisa dipalsukan — karena itu pemeriksaan
            # ukuran sebenarnya juga dilakukan saat membaca (lihat di bawah).
            rasio = (info.file_size / info.compress_size) if info.compress_size else 0
            if info.file_size > BATAS_ENTRI_BYTE or rasio > BATAS_RASIO:
                hasil.setdefault("bomb", []).append(
                    f"{info.filename} (rasio {rasio:.0f}:1, {info.file_size // 1024} KB)"
                )
                continue

            total += info.file_size
            if total > BATAS_TOTAL_BYTE:
                hasil["catatan_batas"] = (
                    hasil.get("catatan_batas", "")
                    + f" Total hasil ekstrak melewati batas "
                      f"{BATAS_TOTAL_BYTE // (1024*1024)} MB — sisa entri dilewati."
                ).strip()
                break

            # Entri terenkripsi: flag bit 0 di header.
            if info.flag_bits & 0x1:
                hasil["terenkripsi"] = True
                hasil["entri"].append({
                    "nama": info.filename,
                    "ukuran": info.file_size,
                    "sha256": None,
                    "terenkripsi": True,
                })
                continue

            hasil["entri"].append({
                "nama": info.filename,
                "ukuran": info.file_size,
                "sha256": _hash_entri_zip(z, info),
                "terenkripsi": False,
            })

    return hasil


def _hash_entri_zip(z: zipfile.ZipFile, info: zipfile.ZipInfo) -> str:
    """
    Hash isi satu entri, dibaca dengan batas.

    Membaca lewat `read()` sekaligus akan mengalokasikan seluruh isi di memori
    — dan header ukuran bisa dipalsukan, jadi entri yang mengaku 1 KB bisa
    sebenarnya ratusan MB. Karena itu dibaca bertahap dengan batas keras.
    """
    import hashlib

    h = hashlib.sha256()
    dibaca = 0
    try:
        with z.open(info) as f:
            while True:
                # Baca per potongan, bukan sekaligus.
                blok = f.read(64 * 1024)
                if not blok:
                    break
                dibaca += len(blok)
                if dibaca > BATAS_ENTRI_BYTE:
                    # Header berbohong. Berhenti dan tandai.
                    return None
                h.update(blok)
    except Exception as e:
        # Entri yang tidak bisa dibaca (rusak, terenkripsi walau flag tidak
        # diset) dikembalikan sebagai None, bukan menggagalkan seluruh arsip.
        return None
    return h.hexdigest()


def _periksa_rar(data: bytes) -> Dict[str, Any]:
    """
    Baca daftar isi RAR. Butuh `rarfile` + tool `unrar`/`bsdtar` di sistem.

    Kalau tidak tersedia, hasilnya dilaporkan sebagai TIDAK BISA DIPERIKSA —
    bukan sebagai "arsip bersih". Perbedaan itu penting: kegagalan yang
    menyamar sebagai hasil bersih adalah bug yang sudah berulang di proyek ini.
    """
    try:
        import rarfile
    except ImportError:
        return {"ok": False, "error": "pustaka `rarfile` tidak terpasang"}

    hasil: Dict[str, Any] = {"entri": [], "ditolak": [], "terenkripsi": False}
    try:
        with rarfile.RarFile(_sebagai_berkas(data)) as r:
            infos = r.infolist()
            if len(infos) > BATAS_ENTRI:
                infos = infos[:BATAS_ENTRI]
                hasil["catatan_batas"] = f"Hanya {BATAS_ENTRI} entri pertama diperiksa."

            for info in infos:
                if info.isdir():
                    continue
                if not _nama_aman(info.filename):
                    hasil["ditolak"].append(info.filename)
                    continue
                if info.file_size > BATAS_ENTRI_BYTE:
                    hasil.setdefault("bomb", []).append(info.filename)
                    continue
                if info.needs_password():
                    hasil["terenkripsi"] = True
                hasil["entri"].append({
                    "nama": info.filename,
                    "ukuran": info.file_size,
                    "sha256": None,   # membaca butuh unrar; hash ditangani VT
                    "terenkripsi": bool(info.needs_password()),
                })
    except Exception as e:
        # Termasuk kasus `unrar` tidak ada di sistem.
        return {"ok": False, "error": f"{type(e).__name__}: {str(e)[:180]}"}

    hasil["ok"] = True
    return hasil


def _periksa_tar(data: bytes) -> Dict[str, Any]:
    """Baca daftar isi TAR. Murni stdlib, tidak butuh tool luar."""
    hasil: Dict[str, Any] = {"entri": [], "ditolak": [], "terenkripsi": False, "ok": True}
    try:
        with tarfile.open(fileobj=_sebagai_berkas(data), mode="r:*") as t:
            anggota = t.getmembers()
            if len(anggota) > BATAS_ENTRI:
                anggota = anggota[:BATAS_ENTRI]
                hasil["catatan_batas"] = f"Hanya {BATAS_ENTRI} entri pertama diperiksa."

            total = 0
            for m in anggota:
                if not m.isfile():
                    continue
                if not _nama_aman(m.name):
                    hasil["ditolak"].append(m.name)
                    continue
                if m.size > BATAS_ENTRI_BYTE:
                    hasil.setdefault("bomb", []).append(m.name)
                    continue
                total += m.size
                if total > BATAS_TOTAL_BYTE:
                    hasil["catatan_batas"] = "Total ukuran melewati batas."
                    break
                hasil["entri"].append({
                    "nama": m.name,
                    "ukuran": m.size,
                    "sha256": None,
                    "terenkripsi": False,
                })
    except Exception as e:
        return {"ok": False, "error": f"{type(e).__name__}: {str(e)[:180]}"}
    return hasil


# Jenis dari file_type.kenali_jenis (isi file) -> ekstensi pemeriksa.
_EKSTENSI_DARI_JENIS = {"zip": ".zip", "rar": ".rar", "7z": ".7z", "tar": ".tar", "gzip": ".gz"}


def periksa_arsip(path: str, jenis: str = None) -> Dict[str, Any]:
    """
    Baca daftar isi arsip TANPA mengekstrak ke disk.

    Mengembalikan dict dengan `ok`:
      ok=True  -> daftar `entri` terisi (mungkin kosong)
      ok=False -> arsip TIDAK BISA diperiksa; `error` menjelaskan sebabnya

    ⚠️  Perbedaan `ok=True` dengan `entri: []` dan `ok=False` itu penting.
    Yang pertama berarti "diperiksa, tidak ada isinya yang menonjol". Yang
    kedua berarti "tidak diperiksa sama sekali". Menyamakan keduanya adalah
    bug yang sudah berulang di proyek ini (lihat tiga-keadaan VirusTotal).

    TIDAK PERNAH melempar.
    """
    nama = os.path.basename(path or "")
    # `jenis` (dari ISI file) mengalahkan ekstensi: ZIP yang dinamai `.docx` atau
    # tanpa ekstensi tetap dibuka sebagai ZIP, bukan "tidak didukung".
    ext = _EKSTENSI_DARI_JENIS.get(jenis) or ekstensi(nama)

    if ext not in ARSIP_DIDUKUNG:
        return {"ok": False, "error": f"bukan arsip yang didukung: {ext or '(tanpa ekstensi)'}"}

    try:
        ukuran_arsip = os.path.getsize(path)
    except Exception as e:
        return {"ok": False, "error": f"tidak bisa membaca berkas: {type(e).__name__}"}

    # Arsipnya sendiri lebih besar dari batas BACA: jangan dibuka sama sekali.
    #
    # ⚠️  Dulu batas ini = BATAS_TOTAL_BYTE (50 MB, batas EKSTRAKSI), dan seluruh
    # arsip dibaca ke memori. Sejak gateway mengunduh sampai 150 MB, arsip 60 MB
    # akan jadi "tidak bisa dibuka". Daftar isi dibaca langsung dari berkas
    # (tanpa menampungnya di memori); batas ekstraksi TIDAK berubah.
    if ukuran_arsip > BATAS_BERKAS_ARSIP:
        return {
            "ok": False,
            "error": f"arsip lebih besar dari {BATAS_BERKAS_ARSIP // (1024*1024)} MB — tidak dibuka",
        }

    try:
        with open(path, "rb") as data:
            if ext in (".zip",):
                hasil = _periksa_zip(data)
                hasil["ok"] = True
            elif ext == ".rar":
                hasil = _periksa_rar(data)
            elif ext in (".7z",):
                return _periksa_7z(data)
            else:  # .tar .gz .tgz
                hasil = _periksa_tar(data)
    except zipfile.BadZipFile:
        return {"ok": False, "error": "berkas ZIP rusak atau bukan ZIP"}
    except Exception as e:
        return {"ok": False, "error": f"{type(e).__name__}: {str(e)[:180]}"}

    hasil["nama_arsip"] = nama
    return hasil


def _periksa_7z(data: bytes) -> Dict[str, Any]:
    """Baca daftar isi 7z. Butuh `py7zr`."""
    try:
        import py7zr
    except ImportError:
        return {"ok": False, "error": "pustaka `py7zr` tidak terpasang"}

    hasil: Dict[str, Any] = {"entri": [], "ditolak": [], "terenkripsi": False}
    try:
        with py7zr.SevenZipFile(_sebagai_berkas(data), mode="r") as z:
            daftar = z.list()[:BATAS_ENTRI]
            for info in daftar:
                if info.is_directory:
                    continue
                if not _nama_aman(info.filename):
                    hasil["ditolak"].append(info.filename)
                    continue
                if info.uncompressed and info.uncompressed > BATAS_ENTRI_BYTE:
                    hasil.setdefault("bomb", []).append(info.filename)
                    continue
                hasil["entri"].append({
                    "nama": info.filename,
                    "ukuran": info.uncompressed,
                    "sha256": None,
                    "terenkripsi": bool(info.encrypted),
                })
                if info.encrypted:
                    hasil["terenkripsi"] = True
    except Exception as e:
        return {"ok": False, "error": f"{type(e).__name__}: {str(e)[:180]}"}

    hasil["ok"] = True
    hasil["nama_arsip"] = ""
    return hasil


def sinyal_arsip(hasil: Dict[str, Any], nama_pesan: str = "") -> List[str]:
    """
    Ubah hasil `periksa_arsip` menjadi sinyal siap-tampil (Bahasa Indonesia).

    Ditulis untuk **korban non-teknis**, bukan untuk operator. Karena itu tiap
    kalimat menjawab "kenapa ini tidak masuk akal", bukan sekadar melaporkan
    fakta teknis.

    Mengembalikan daftar KOSONG kalau tidak ada yang mencurigakan.
    """
    sinyal: List[str] = []
    if not hasil:
        return sinyal

    if not hasil.get("ok"):
        # Tidak bisa diperiksa BUKAN sinyal — itu kegagalan kita, dan
        # melaporkannya sebagai kecurigaan akan menghasilkan peringatan palsu.
        return sinyal

    entri = hasil.get("entri") or []
    berbahaya = [e for e in entri if ekstensi(e.get("nama", "")) in EKSTENSI_BERBAHAYA]
    dokumen = [e for e in entri if ekstensi(e.get("nama", "")) in EKSTENSI_DOKUMEN]

    # --- Sinyal 1: program di dalam arsip -------------------------------
    #
    # Ini sinyal terkuat, dan yang paling bisa dimengerti korban. Kalimatnya
    # sengaja menyebut nama berkasnya: korban bisa mencocokkan dengan yang
    # ia lihat di HP-nya.
    for e in berbahaya[:3]:
        ext = ekstensi(e["nama"])
        jenis = EKSTENSI_BERBAHAYA[ext]
        sinyal.append(
            f"Arsip ini berisi `{e['nama']}` — {jenis}. "
            f"Berkas seperti ini tidak wajar dikirim sebagai {nama_pesan or 'lampiran'}"
        )

    # --- Sinyal 2: kombinasi yang tidak masuk akal -----------------------
    #
    # Arsip yang isinya HANYA dokumen itu wajar. Ada dokumen + program di
    # dalamnya: itu pola penyamaran yang khas.
    if dokumen and berbahaya:
        sinyal.append(
            "Di dalamnya ada dokumen biasa DAN berkas program — "
            "pola khas menyamarkan program di balik dokumen"
        )

    # --- Sinyal 3: arsip terenkripsi -------------------------------------
    #
    # Banyak malware dikirim sebagai arsip berpassword, dengan passwordnya
    # ditulis di pesan. Ini SENGAJA tidak dibuka: passwordnya ada di teks
    # pesan, dan mencoba menebaknya membuang waktu tanpa manfaat.
    if hasil.get("terenkripsi"):
        sinyal.append(
            "Arsip ini terkunci dengan kata sandi. Penipu sering memakainya "
            "supaya berkas di dalamnya tidak bisa diperiksa — "
            "jangan masukkan kata sandi yang dikirim bersama pesannya"
        )

    # --- Sinyal 4: arsip yang dibuat untuk merusak pemeriksa -------------
    if hasil.get("bomb"):
        sinyal.append(
            f"Arsip ini dirancang meledak saat dibuka "
            f"({len(hasil['bomb'])} berkas dengan kompresi ekstrem) — "
            f"jangan dibuka"
        )

    if hasil.get("ditolak"):
        sinyal.append(
            "Ada berkas di dalamnya yang mencoba keluar dari folder arsip "
            "(nama berkas mencurigakan) — ini dibuat untuk menyerang"
        )

    # --- Sinyal 5: arsip bersarang ---------------------------------------
    if any(ekstensi(e.get("nama", "")) in (".zip", ".rar", ".7z") for e in entri):
        sinyal.append(
            "Di dalamnya masih ada arsip lain — penyerang memakainya untuk "
            "menyembunyikan isi sebenarnya dari pemeriksaan"
        )

    return sinyal


def reset_cache() -> None:
    """Tidak ada cache di modul ini; disediakan supaya seragam dengan modul lain."""
    return None


if __name__ == "__main__":
    import json
    import sys

    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    for p in sys.argv[1:]:
        print(f"\n=== {p} ===")
        h = periksa_arsip(p)
        print(json.dumps(h, indent=2, ensure_ascii=False)[:1500])
        s = sinyal_arsip(h)
        if s:
            print("  SINYAL:")
            for x in s:
                print(f"    - {x}")
        else:
            print("  (tidak ada sinyal)")
