"""
Kenali jenis file dari ISINYA (magic bytes), bukan dari namanya.

==================== KENAPA INI HARUS ADA ====================

Pipeline lama memilih pemeriksaan dengan `nama.endswith(".pdf")` dan
sejenisnya. Dua akibat nyata:

1. Cabang VirusTotal memakai `file_path.endswith(('.apk', ...))` TANPA
   `.lower()`, jadi `Undangan.APK` tidak pernah dicek sama sekali.
2. Penyerang mengendalikan nama file. APK yang dinamai `Undangan.pdf` masuk ke
   pemeriksa PDF (yang gagal membacanya), dan tidak pernah diperlakukan sebagai
   aplikasi. Padahal nama palsu itu sendiri adalah bukti niat menipu.

Nama file tetap dicatat (`ekstensi_klaim`), tapi yang menentukan pemeriksaan
adalah isi. Selisih keduanya menjadi sinyal penyamaran.
"""
import os
import zipfile
from typing import Any, Dict

# Jenis yang bisa DIJALANKAN atau DIPASANG. Dipakai untuk kebijakan (program
# dari chat minimal SUSPICIOUS) dan untuk batas upload VirusTotal: hanya jenis
# ini yang boleh diunggah, dokumen tidak pernah (privasi).
JENIS_PROGRAM = {"apk", "exe", "msi", "jar", "elf", "skrip"}

# Jenis yang lazim dikirim sebagai "dokumen/media" biasa. Program yang
# mengaku salah satu dari ini = penyamaran.
EKSTENSI_DOKUMEN_MEDIA = {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".csv",
    ".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp", ".heic",
    ".mp4", ".mov", ".mp3", ".ogg", ".opus", ".m4a", ".wav",
}

EKSTENSI_SKRIP = {
    ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta",
    ".sh", ".py", ".scr", ".lnk",
}

_EKSTENSI_OFFICE_LAMA = {".doc", ".xls", ".ppt"}


def _baca_awal(path: str, n: int = 8192) -> bytes:
    with open(path, "rb") as f:
        return f.read(n)


def _jenis_zip(path: str) -> str:
    """ZIP bisa berarti banyak hal: APK, JAR, dokumen Office, atau arsip biasa."""
    try:
        with zipfile.ZipFile(path) as z:
            nama = set(z.namelist())
    except Exception:
        return "zip"  # rusak/terenkripsi: tetap arsip, pemeriksa arsip yang menilai
    if "AndroidManifest.xml" in nama and any(
            n.startswith("classes") and n.endswith(".dex") for n in nama):
        return "apk"
    if "AndroidManifest.xml" in nama:
        return "apk"  # APK tanpa dex masih APK (bisa memuat kode belakangan)
    if "[Content_Types].xml" in nama:
        return "office"
    if "META-INF/MANIFEST.MF" in nama and any(n.endswith(".class") for n in nama):
        return "jar"
    return "zip"


def _tampak_html(awal: bytes) -> str:
    teks = awal[:4096].decode("utf-8", errors="ignore").lstrip("﻿ \t\r\n").lower()
    if teks.startswith("<svg") or ("<svg" in teks[:512] and "<html" not in teks):
        return "svg"
    penanda = ("<!doctype html", "<html", "<head", "<body", "<script", "<form", "<meta ")
    if any(teks.startswith(p) for p in penanda) or "<html" in teks or "<form" in teks:
        return "html"
    return ""


def kenali_jenis(path: str) -> Dict[str, Any]:
    """
    Kembalikan:
      jenis          : pdf | apk | jar | office | office_lama | zip | rar | 7z |
                       gzip | tar | exe | msi | elf | html | svg | gambar |
                       skrip | teks | tidak_dikenal
      ekstensi_klaim : ekstensi dari nama file (huruf kecil)
      menyamar       : True kalau isinya PROGRAM tapi namanya dokumen/media
      program        : True kalau jenisnya bisa dijalankan/dipasang
    TIDAK PERNAH melempar.
    """
    klaim = os.path.splitext(os.path.basename(path or ""))[1].lower()
    hasil = {"jenis": "tidak_dikenal", "ekstensi_klaim": klaim,
             "menyamar": False, "program": False}
    try:
        awal = _baca_awal(path)
    except Exception as e:
        hasil["error"] = f"tidak bisa dibaca: {type(e).__name__}"
        return hasil

    jenis = "tidak_dikenal"
    if awal.startswith(b"%PDF") or b"%PDF-" in awal[:1024]:
        jenis = "pdf"
    elif awal.startswith(b"PK\x03\x04") or awal.startswith(b"PK\x05\x06"):
        jenis = _jenis_zip(path)
    elif awal.startswith(b"Rar!\x1a\x07"):
        jenis = "rar"
    elif awal.startswith(b"7z\xbc\xaf\x27\x1c"):
        jenis = "7z"
    elif awal.startswith(b"\x1f\x8b"):
        jenis = "gzip"
    elif len(awal) > 262 and awal[257:262] == b"ustar":
        jenis = "tar"
    elif awal.startswith(b"MZ"):
        jenis = "exe"
    elif awal.startswith(b"\x7fELF"):
        jenis = "elf"
    elif awal.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        # OLE2: dokumen Office lama ATAU installer MSI. Bedakan dari nama —
        # nama di sini hanya memilih sub-jenis, keduanya tetap diperiksa.
        jenis = "msi" if klaim == ".msi" else "office_lama"
    elif (awal.startswith(b"\x89PNG") or awal.startswith(b"\xff\xd8\xff")
          or awal.startswith(b"GIF8") or awal[8:12] == b"WEBP" or awal.startswith(b"BM")):
        jenis = "gambar"
    else:
        html = _tampak_html(awal)
        if html:
            jenis = html
        elif klaim in EKSTENSI_SKRIP:
            jenis = "skrip"
        elif awal.startswith(b"#!"):
            jenis = "skrip"
        elif awal and all(b in b"\t\n\r" or 32 <= b < 127 or b >= 128 for b in awal[:512]):
            jenis = "teks"

    hasil["jenis"] = jenis
    hasil["program"] = jenis in JENIS_PROGRAM
    # Penyamaran: yang BISA DIJALANKAN mengaku dokumen/media. Arsip biasa yang
    # dinamai .docx tidak termasuk — itu bisa sekadar nama yang salah.
    hasil["menyamar"] = hasil["program"] and klaim in EKSTENSI_DOKUMEN_MEDIA
    return hasil
