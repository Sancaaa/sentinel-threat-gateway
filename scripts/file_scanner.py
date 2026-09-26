"""
Orkestrator pemindaian ISI file (docs/RENCANA_PEMINDAI_FILE.md §4).

Semua pemeriksaan file berlabuh di sini, dengan bentuk temuan yang seragam:

    {"kode": "APK_BACA_SMS", "tingkat": "HIGH", "penjelasan": "..."}

`tingkat` memakai urutan yang sama dengan Core: INFO < SUSPICIOUS < HIGH <
CRITICAL. INFO bukan vonis bahaya — dipakai untuk pengingat ringan (APK tanpa
tanda bahaya).

Prinsip yang tidak boleh dilanggar:
  - "Tidak bisa diperiksa" TIDAK PERNAH sama dengan "aman". Itu jadi temuan
    tersendiri (biasanya SUSPICIOUS), bukan daftar kosong.
  - Jenis file ditentukan dari ISI (file_type.kenali_jenis), bukan dari nama.
  - Dokumen user TIDAK PERNAH diunggah ke pihak ketiga. Hanya program.
  - File di dalam arsip/dokumen dipindai ULANG dengan pemeriksa yang sama
    (rekursif, dibatasi kedalaman dan ukuran).
  - TIDAK PERNAH melempar: satu pemeriksa yang rusak tidak boleh membuat
    seluruh file lolos tanpa laporan.
"""
import gzip
import hashlib
import os
import re
import shutil
import tarfile
import tempfile
import time
import zipfile
from typing import Any, Callable, Dict, List, Optional, Tuple

try:
    from scripts import file_type as _ft
except ImportError:  # dijalankan dari dalam folder scripts/
    import file_type as _ft

URUTAN_TINGKAT = ["INFO", "SUSPICIOUS", "HIGH", "CRITICAL"]

JENIS_ARSIP = {"zip", "rar", "7z", "tar", "gzip"}
JENIS_OFFICE = {"office", "office_lama"}
# Jenis yang layak dicek reputasinya (hash). Gambar tidak: volumenya sangat
# tinggi di grup dan hampir tidak pernah membawa malware — kuota VirusTotal
# (4/menit, 500/hari) lebih berharga untuk program dan dokumen aktif.
JENIS_CEK_REPUTASI = _ft.JENIS_PROGRAM | JENIS_ARSIP | JENIS_OFFICE | {"pdf", "html", "svg"}

# Rekursi: arsip di dalam arsip, file di dalam PDF/Office. Dua lapis sudah
# menangkap penyamaran yang umum; lebih dari itu membuka jalan untuk arsip
# yang saling bersarang tanpa ujung.
KEDALAMAN_MAKS = 2
BATAS_ANAK = 50

# Batas unggah API publik VirusTotal. Program yang lebih besar hanya dicek
# hash-nya (tidak ada batas ukuran untuk hash).
BATAS_UNGGAH_VT = 32 * 1024 * 1024


def temuan(kode: str, tingkat: str, penjelasan: str, **detail) -> Dict[str, Any]:
    assert tingkat in URUTAN_TINGKAT, tingkat
    t = {"kode": kode, "tingkat": tingkat, "penjelasan": penjelasan}
    if detail:
        t["detail"] = detail
    return t


def tingkat_terparah(daftar: List[Dict[str, Any]]) -> Optional[str]:
    if not daftar:
        return None
    return max((t["tingkat"] for t in daftar), key=URUTAN_TINGKAT.index)


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for potongan in iter(lambda: f.read(1024 * 1024), b""):
            h.update(potongan)
    return h.hexdigest()


class _Stopwatch:
    """Catat durasi tiap tahap supaya tahap yang lambat terlihat di log server."""

    def __init__(self, log: Callable[[str], None]):
        self.log, self.durasi = log, {}

    def tahap(self, nama: str):
        sw = self

        class _Ctx:
            def __enter__(self):
                self.t0 = time.perf_counter()

            def __exit__(self, *exc):
                ms = int((time.perf_counter() - self.t0) * 1000)
                sw.durasi[nama] = sw.durasi.get(nama, 0) + ms
                sw.log(f"    [durasi] {nama}: {ms} ms")
                return False
        return _Ctx()


def _impor(nama_modul: str):
    """Impor modul pemeriksa, baik dari root proyek maupun dari folder scripts/."""
    import importlib
    try:
        return importlib.import_module(f"scripts.{nama_modul}")
    except ImportError:
        return importlib.import_module(nama_modul)


# ─── Rekursi: pindai file di dalam file ──────────────────────────────────

def _nama_aman_sementara(nama: str) -> str:
    dasar = os.path.basename(str(nama).replace("\\", "/")) or "berkas"
    return re.sub(r"[^\w.\-]+", "_", dasar)[-120:]


def _pindai_anak(daftar: List[Tuple[str, bytes]], sumber: str, konteks, hasil) -> None:
    """
    Pindai file-file yang dikeluarkan dari arsip/PDF/Office dengan pemeriksa
    yang SAMA, lalu gabungkan temuannya ke induk (penjelasan diberi konteks).
    """
    if not daftar:
        return
    if konteks["kedalaman"] >= KEDALAMAN_MAKS:
        hasil["catatan"].append(
            f"{len(daftar)} file di dalam {sumber} tidak dibongkar lagi "
            f"(batas {KEDALAMAN_MAKS} lapis). Belum diperiksa ≠ aman.")
        return
    folder = tempfile.mkdtemp(prefix="sentinel_anak_")
    try:
        for i, (nama, data) in enumerate(daftar[:BATAS_ANAK]):
            p = os.path.join(folder, f"{i}_{_nama_aman_sementara(nama)}")
            with open(p, "wb") as f:
                f.write(data)
            anak = pindai_file(p, konteks["pesan"], log=lambda m: konteks["log"]("  " + m),
                               vt=konteks["vt"], clamav=konteks["clamav"], mb=konteks["mb"],
                               kedalaman=konteks["kedalaman"] + 1,
                               nama_klaim=os.path.basename(str(nama)))
            for t in anak["temuan"]:
                t2 = dict(t)
                t2["penjelasan"] = f"Di dalam {sumber}, `{os.path.basename(str(nama))}`: {t['penjelasan']}"
                t2["detail"] = dict(t.get("detail") or {}, dalam=str(nama))
                hasil["temuan"].append(t2)
            hasil["url"].extend(anak["url"])
            hasil["catatan"].extend(anak["catatan"][:2])
            if anak.get("vt_tertunda") and not hasil.get("vt_tertunda"):
                hasil["vt_tertunda"] = anak["vt_tertunda"]
        if len(daftar) > BATAS_ANAK:
            hasil["catatan"].append(f"{len(daftar) - BATAS_ANAK} file lain di dalam {sumber} "
                                    f"tidak diperiksa (batas {BATAS_ANAK}).")
    finally:
        shutil.rmtree(folder, ignore_errors=True)


# ─── Arsip ────────────────────────────────────────────────────────────────

# Awalan catatan ekstraksi yang harus menjadi temuan CRITICAL (bom kompresi).
_PENANDA_BOM = "[BOM] "

_POLA_SANDI = re.compile(
    r"(?:password|passwd|pass|pw|sandi|kata\s*sandi|kode|pin)\s*(?:arsip|zip|file)?\s*"
    r"(?:adalah|nya|:|=|-)?\s*[\"'`]?([^\s\"'`,;]{3,64})", re.I)


def _kandidat_sandi(pesan: str) -> List[str]:
    """Penipu mengirim arsip terkunci + sandinya di pesan, supaya antivirus buta."""
    return list(dict.fromkeys(m.group(1) for m in _POLA_SANDI.finditer(pesan or "")))[:5]


def _ekstrak_arsip(path: str, jenis: str, sandi: List[str]) -> Tuple[List[Tuple[str, bytes]], List[str]]:
    """
    Keluarkan isi arsip ke MEMORI dengan batas keamanan yang sama seperti
    archive_inspector (ukuran per entri, total, rasio kompresi, jumlah entri,
    nama yang keluar folder). Kembalikan (daftar (nama, isi), catatan).
    """
    ai = _impor("archive_inspector")
    batas_entri, batas_total = ai.BATAS_ENTRI_BYTE, ai.BATAS_TOTAL_BYTE
    keluar: List[Tuple[str, bytes]] = []
    catatan: List[str] = []
    total = 0

    def terima(nama, data):
        nonlocal total
        total += len(data)
        keluar.append((nama, data))

    if jenis == "zip":
        with zipfile.ZipFile(path) as z:
            for info in z.infolist()[:ai.BATAS_ENTRI]:
                if info.is_dir() or not ai._nama_aman(info.filename):
                    continue
                rasio = (info.file_size / info.compress_size) if info.compress_size else 0
                if info.file_size > batas_entri or rasio > ai.BATAS_RASIO:
                    continue
                if total + info.file_size > batas_total:
                    catatan.append("Sebagian isi arsip tidak dibongkar (batas ukuran total).")
                    break
                pwd_coba = [None] if not info.flag_bits & 0x1 else [s.encode() for s in sandi]
                for pwd in pwd_coba:
                    try:
                        with z.open(info, pwd=pwd) as f:
                            data = f.read(batas_entri + 1)  # header ukuran bisa dipalsukan
                        if len(data) <= batas_entri:
                            terima(info.filename, data)
                        break
                    except (RuntimeError, zipfile.BadZipFile, NotImplementedError, ValueError):
                        continue
                else:
                    if info.flag_bits & 0x1:
                        catatan.append(f"`{info.filename}` terkunci sandi dan tidak bisa dibuka.")
    elif jenis in ("tar", "gzip"):
        try:
            tf = tarfile.open(path)
            # ⚠️  Aliran NOL yang dikompres gzip adalah "tar kosong yang sah"
            # (blok nol = penanda akhir tar). Bom kompresi berisi nol — bentuk
            # yang paling umum — dulu lolos sebagai "arsip ok, 0 entri".
            if jenis == "gzip" and not tf.getmembers():
                tf.close()
                tf = None
        except tarfile.TarError:
            tf = None
        if tf is not None:
            with tf:
                for m in tf.getmembers()[:ai.BATAS_ENTRI]:
                    if not m.isfile() or not ai._nama_aman(m.name) or m.size > batas_entri:
                        continue
                    if total + m.size > batas_total:
                        catatan.append("Sebagian isi arsip tidak dibongkar (batas ukuran total).")
                        break
                    f = tf.extractfile(m)
                    if f:
                        data = f.read(batas_entri + 1)
                        if len(data) <= batas_entri:
                            terima(m.name, data)
        else:  # .gz berisi satu file (bukan tar)
            with gzip.open(path) as f:
                data = f.read(batas_entri + 1)
            if len(data) <= batas_entri:
                terima(os.path.basename(path).rsplit(".", 1)[0] or "isi", data)
            else:
                catatan.append(_PENANDA_BOM + "Isi .gz melebihi batas ukuran — tidak dibongkar.")
    elif jenis == "7z":
        try:
            import py7zr
        except ImportError:
            return [], ["Isi arsip 7z belum bisa dibongkar (pustaka py7zr tidak terpasang)."]
        for pwd in [None] + sandi:
            try:
                with py7zr.SevenZipFile(path, mode="r", password=pwd) as z:
                    daftar = [i for i in z.list() if not i.is_directory][:ai.BATAS_ENTRI]
                    if sum(i.uncompressed or 0 for i in daftar) > batas_total or any(
                            (i.uncompressed or 0) > batas_entri for i in daftar):
                        return [], ["Isi arsip 7z melebihi batas ukuran — tidak dibongkar."]
                    nama_ok = [i.filename for i in daftar if ai._nama_aman(i.filename)]
                    for nama, bio in (z.read(nama_ok) or {}).items():
                        terima(nama, bio.read(batas_entri + 1)[:batas_entri])
                break
            except Exception:
                keluar.clear()
                total = 0
                continue
        else:
            catatan.append("Arsip 7z terkunci sandi dan tidak bisa dibuka.")
    elif jenis == "rar":
        try:
            import rarfile
            with rarfile.RarFile(path) as z:
                for info in z.infolist()[:ai.BATAS_ENTRI]:
                    if info.isdir() or not ai._nama_aman(info.filename) or info.file_size > batas_entri:
                        continue
                    if total + info.file_size > batas_total:
                        break
                    for pwd in ([None] if not info.needs_password() else sandi):
                        try:
                            terima(info.filename, z.read(info, pwd=pwd)[:batas_entri])
                            break
                        except Exception:
                            continue
        except Exception as e:
            return [], [f"Isi arsip RAR belum bisa dibongkar ({type(e).__name__}; butuh rarfile + unrar)."]
    return keluar, catatan


def _catat_ekstraksi(catatan: List[str], hasil) -> None:
    for c in catatan:
        if c.startswith(_PENANDA_BOM):
            hasil["temuan"].append(temuan(
                "ARSIP_BOM_KOMPRESI", "CRITICAL",
                "Arsip ini dirancang 'meledak' saat dibuka (isinya jauh lebih besar dari "
                "ukuran kirimannya) — jangan dibuka."))
            c = c[len(_PENANDA_BOM):]
        hasil["catatan"].append(c)


def _periksa_arsip(path, konteks, hasil):
    ai = _impor("archive_inspector")
    jenis = hasil["jenis"]
    arsip = ai.periksa_arsip(path, jenis=jenis)
    hasil["threat_findings"]["arsip"] = arsip
    if jenis == "gzip" and (not arsip.get("ok") or not arsip.get("entri")):
        # `.gz` berisi SATU file (bukan tar) memang tidak punya daftar isi.
        # Itu bukan "tidak terbaca" — isinya dibongkar dan dipindai langsung.
        isi, catatan = _ekstrak_arsip(path, jenis, [])
        _catat_ekstraksi(catatan, hasil)
        if isi or catatan:
            _pindai_anak(isi, "arsip", konteks, hasil)
            return
    if not arsip.get("ok"):
        hasil["threat_findings"]["arsip_unchecked_reason"] = arsip.get("error")
        hasil["temuan"].append(temuan(
            "ARSIP_TIDAK_TERBACA", "SUSPICIOUS",
            f"Arsip tidak bisa dibuka pemindai ({arsip.get('error')}). Isinya belum "
            f"diperiksa — jangan buka isinya sebelum yakin sumbernya."))
        return
    sinyal = ai.sinyal_arsip(arsip, konteks.get("pesan") or "")
    for s in sinyal:
        # Sinyal arsip (program menyamar di antara dokumen, zip bomb, path
        # traversal, terkunci sandi) sudah cukup membuktikan niat — sama dengan
        # perilaku lama. Pembongkaran di bawah hanya MENAMBAH temuan.
        hasil["temuan"].append(temuan("ARSIP_BERBAHAYA", "CRITICAL", s))
    konteks["log"](f"    -> arsip: {len(arsip.get('entri') or [])} entri, {len(sinyal)} sinyal")

    isi, catatan = _ekstrak_arsip(path, jenis, _kandidat_sandi(konteks.get("pesan")))
    _catat_ekstraksi(catatan, hasil)
    _pindai_anak(isi, "arsip", konteks, hasil)


# ─── PDF ──────────────────────────────────────────────────────────────────

_KUNCI_PDF = ("/JavaScript", "/JS", "/Launch", "/OpenAction", "/AA", "/EmbeddedFile",
              "/SubmitForm", "/RichMedia", "/XFA", "/URI")


def _periksa_pdf(path, konteks, hasil):
    pdf = _impor("pdf_link_extractor").periksa_pdf(path)
    hasil["url"].extend(pdf.get("url", []))
    if not pdf.get("ok"):
        alasan = pdf.get("error", "sebab tidak diketahui")
        hasil["temuan"].append(temuan(
            "PDF_TIDAK_TERBACA", "SUSPICIOUS",
            f"PDF tidak bisa dibuka pemindai ({alasan}). Ini bukan berarti aman — "
            f"isinya belum pernah diperiksa."))
    elif pdf.get("peringatan"):
        hasil["catatan"].append(f"Catatan teknis pemindaian PDF: {pdf['peringatan']}.")
    konteks["log"](f"    -> PDF: {len(pdf.get('url', []))} link")
    _periksa_pdf_aktif(path, konteks, hasil)


def _periksa_pdf_aktif(path, konteks, hasil):
    """
    Isi AKTIF PDF: skrip, aksi otomatis, peluncur program, file tersisip.

    Dibaca lewat PyMuPDF per objek (termasuk objek di dalam object stream yang
    terkompresi — tempat favorit menyembunyikan JavaScript dari pemindai yang
    hanya mencari teks mentah). Nama PDF bisa di-escape (`/J#61vaScript`),
    jadi escape `#xx` dibuka dulu sebelum dicocokkan.
    """
    try:
        import pymupdf as fitz  # nama resmi; `fitz` sudah deprecated
    except ImportError:
        try:
            import fitz
        except ImportError:
            hasil["catatan"].append("Isi aktif PDF tidak diperiksa (PyMuPDF tidak terpasang).")
            return
    try:
        doc = fitz.open(path)
    except Exception:
        return  # sudah dilaporkan PDF_TIDAK_TERBACA oleh pemeriksa link
    with doc:
        if doc.needs_pass:
            hasil["temuan"].append(temuan(
                "PDF_TERKUNCI", "SUSPICIOUS",
                "PDF ini terkunci kata sandi sehingga isinya tidak bisa diperiksa."))
            return
        ada = set()
        for x in range(1, min(doc.xref_length(), 50_000)):
            try:
                o = doc.xref_object(x, compressed=False)
            except Exception:
                continue
            o = re.sub(r"#([0-9A-Fa-f]{2})", lambda m: chr(int(m.group(1), 16)), o)
            for k in _KUNCI_PDF:
                if re.search(re.escape(k) + r"(?![A-Za-z])", o):
                    ada.add(k)
        t = hasil["temuan"]
        if "/Launch" in ada:
            t.append(temuan("PDF_JALANKAN_PROGRAM", "CRITICAL",
                            "PDF ini berisi perintah untuk MENJALANKAN program saat dibuka. "
                            "Dokumen biasa tidak pernah melakukan ini."))
        if {"/JavaScript", "/JS"} & ada:
            t.append(temuan("PDF_JAVASCRIPT", "HIGH",
                            "PDF ini berisi program (JavaScript) yang bisa berjalan saat dibuka."))
        if {"/OpenAction", "/AA"} & ada and {"/JavaScript", "/JS", "/Launch", "/URI"} & ada:
            t.append(temuan("PDF_AKSI_OTOMATIS", "HIGH",
                            "PDF ini otomatis menjalankan skrip atau membuka link begitu dibuka."))
        if "/SubmitForm" in ada:
            t.append(temuan("PDF_FORM_KIRIM", "SUSPICIOUS",
                            "PDF ini berisi formulir yang mengirim isian Anda ke internet."))
        if {"/RichMedia", "/XFA"} & ada:
            t.append(temuan("PDF_KONTEN_AKTIF", "SUSPICIOUS",
                            "PDF ini memuat konten interaktif (Flash/XFA) yang jarang dipakai "
                            "dokumen biasa."))
        tersisip = []
        try:
            for i in range(doc.embfile_count()):
                info = doc.embfile_info(i)
                data = doc.embfile_get(i)
                if len(data) <= 20 * 1024 * 1024:
                    tersisip.append((info.get("filename") or info.get("name") or f"tersisip{i}", data))
        except Exception:
            pass
        if tersisip:
            t.append(temuan("PDF_FILE_TERSISIP", "SUSPICIOUS",
                            f"PDF ini menyembunyikan {len(tersisip)} file di dalamnya."))
            _pindai_anak(tersisip, "PDF", konteks, hasil)


# ─── Office ───────────────────────────────────────────────────────────────

_EKSTENSI_PROGRAM_TERSISIP = rb"\.(exe|scr|com|pif|bat|cmd|js|jse|vbs|vbe|wsf|hta|ps1|lnk|jar|apk|msi|dll)\b"


def _program_di_dalam_ole(data: bytes) -> bool:
    """Objek OLE 'Package' (Ole10Native) yang membawa program, atau biner PE."""
    if b"This program cannot be run in DOS mode" in data:
        return True
    return (b"O\x00l\x00e\x001\x000\x00N\x00a\x00t\x00i\x00v\x00e" in data or b"Ole10Native" in data) \
        and re.search(_EKSTENSI_PROGRAM_TERSISIP, data, re.I) is not None


def _periksa_office(path, konteks, hasil):
    if hasil["jenis"] == "office_lama":
        return _periksa_ole(path, konteks, hasil)
    oi = _impor("office_inspector")
    klaim = hasil["info_jenis"].get("ekstensi_klaim")
    office = oi.periksa_office(path, ext_paksa=klaim if klaim in oi.OFFICE_ZIP else ".docx")
    hasil["threat_findings"]["office"] = {k: v for k, v in office.items() if k != "entri"}
    if not office.get("ok"):
        hasil["threat_findings"]["office_unchecked_reason"] = office.get("error")
        hasil["temuan"].append(temuan(
            "OFFICE_TIDAK_TERBACA", "SUSPICIOUS",
            f"Dokumen tidak bisa diperiksa pemindai ({office.get('error')}). "
            f"Jangan aktifkan konten/makro."))
        return
    makro = office.get("makro") or {}
    if makro.get("ada") and not makro.get("dimatikan"):
        hasil["temuan"].append(temuan(
            "OFFICE_MAKRO_AKTIF", "CRITICAL",
            "Dokumen berisi makro (program) yang berjalan saat Anda menekan "
            "'Enable Content'. Jangan aktifkan."))
    for s in oi.sinyal_office(office, konteks.get("pesan") or ""):
        hasil["catatan"].append(s)
    hasil["url"].extend(office.get("url") or [])
    _periksa_office_lanjut(path, konteks, hasil)


def _periksa_office_lanjut(path, konteks, hasil):
    """Template jarak jauh, objek OLE jarak jauh, DDE, dan file tersisip."""
    t = hasil["temuan"]
    tersisip = []
    try:
        with zipfile.ZipFile(path) as z:
            for info in z.infolist()[:500]:
                n = info.filename
                if info.file_size > 20 * 1024 * 1024:
                    continue
                if n.endswith(".rels"):
                    data = z.read(info)
                    for rel in re.findall(rb"<Relationship\b[^>]*>", data):
                        luar = b'TargetMode="External"' in rel
                        target = re.search(rb'Target="([^"]+)"', rel)
                        if luar and b"attachedTemplate" in rel:
                            t.append(temuan("OFFICE_TEMPLATE_JARAK_JAUH", "HIGH",
                                            "Dokumen ini mengunduh 'template' dari internet saat "
                                            "dibuka — cara memasukkan makro tanpa terlihat."))
                        elif luar and b"oleObject" in rel:
                            t.append(temuan("OFFICE_OBJEK_JARAK_JAUH", "HIGH",
                                            "Dokumen ini memuat objek dari internet saat dibuka "
                                            "(teknik eksploit Office yang dikenal)."))
                        if luar and target and target.group(1).lower().startswith((b"http://", b"https://")):
                            hasil["url"].append(target.group(1).decode("utf-8", "replace"))
                elif n in ("word/document.xml", "word/settings.xml") or n.startswith("xl/externalLinks/"):
                    data = z.read(info)
                    if re.search(rb"DDEAUTO|\bDDE\b\s|ddeService", data):
                        t.append(temuan("OFFICE_DDE", "HIGH",
                                        "Dokumen ini berisi perintah DDE yang bisa menjalankan "
                                        "program saat dokumen dibuka."))
                elif "/embeddings/" in n:
                    data = z.read(info)
                    if n.lower().endswith(".bin") and _program_di_dalam_ole(data):
                        t.append(temuan("OFFICE_PROGRAM_TERSISIP", "CRITICAL",
                                        f"Dokumen ini menyembunyikan program di dalamnya "
                                        f"(`{os.path.basename(n)}`). Jangan klik ikon apa pun di "
                                        f"dalam dokumen."))
                    elif not n.lower().endswith(".bin"):
                        tersisip.append((os.path.basename(n), data))
    except zipfile.BadZipFile:
        return
    # Kode yang sama bisa muncul dari beberapa relationship; satu cukup.
    unik, seen = [], set()
    for x in t:
        if x["kode"] not in seen or not x["kode"].startswith("OFFICE_"):
            unik.append(x)
            seen.add(x["kode"])
    hasil["temuan"][:] = unik
    _pindai_anak(tersisip, "dokumen", konteks, hasil)


def _periksa_ole(path, konteks, hasil):
    """
    Office format lama (.doc/.xls/.ppt, OLE2). Dulu dilaporkan "tidak bisa
    diperiksa". Keberadaan makro bisa dipastikan dari NAMA STREAM di direktori
    OLE (`_VBA_PROJECT`, UTF-16) tanpa parser penuh.
    """
    with open(path, "rb") as f:
        data = f.read(32 * 1024 * 1024)
    ada_makro = "_VBA_PROJECT".encode("utf-16-le") in data or b"_VBA_PROJECT" in data
    auto = re.search(rb"AutoOpen|Auto_Open|Document_Open|Workbook_Open|AutoExec|Document_Close",
                     data) is not None
    t = hasil["temuan"]
    if ada_makro:
        t.append(temuan(
            "OFFICE_MAKRO_AUTO" if auto else "OFFICE_MAKRO_LAMA",
            "CRITICAL" if auto else "HIGH",
            "Dokumen format lama ini berisi makro (program)"
            + (" yang otomatis berjalan saat dokumen dibuka" if auto else "")
            + ". Jangan klik 'Enable Content'."))
    if _program_di_dalam_ole(data):
        t.append(temuan("OFFICE_PROGRAM_TERSISIP", "CRITICAL",
                        "Dokumen ini menyembunyikan program di dalamnya. Jangan klik ikon apa pun "
                        "di dalam dokumen."))
    konteks["log"](f"    -> Office lama: makro={'ya' if ada_makro else 'tidak'}")


# ─── Skrip ────────────────────────────────────────────────────────────────

_POLA_SKRIP = [
    (re.compile(r"(?:IEX|Invoke-Expression)\b.{0,200}(?:DownloadString|DownloadFile|Invoke-WebRequest|\biwr\b|Net\.WebClient)"
                r"|(?:DownloadString|Net\.WebClient|Invoke-WebRequest).{0,200}(?:IEX|Invoke-Expression)", re.I | re.S),
     "SKRIP_UNDUH_JALANKAN", "CRITICAL",
     "Skrip ini mengunduh program dari internet lalu langsung menjalankannya."),
    (re.compile(r"(?:curl|wget)\b[^\n|]{0,300}\|\s*(?:ba|z)?sh\b", re.I),
     "SKRIP_UNDUH_JALANKAN", "CRITICAL",
     "Skrip ini mengunduh program dari internet lalu langsung menjalankannya."),
    (re.compile(r"vssadmin\s+delete\s+shadows|wbadmin\s+delete|cipher\s+/w|format\s+[a-z]:\s*/|"
                r"del\s+/[fsq]\s+/[fsq]\s+/[fsq]\s+[a-z]:\\|rm\s+-rf\s+/(?:\s|$)", re.I),
     "SKRIP_PERUSAK", "CRITICAL",
     "Skrip ini menghapus data atau cadangan sistem (pola ransomware/perusak)."),
    (re.compile(r"-e(?:nc(?:odedcommand)?)?\s+[A-Za-z0-9+/=]{40,}", re.I),
     "SKRIP_PERINTAH_TERSAMAR", "HIGH",
     "Skrip ini menjalankan perintah PowerShell yang sengaja disamarkan."),
    (re.compile(r"certutil(?:\.exe)?\s+[^\n]{0,80}-(?:decode|urlcache)|mshta(?:\.exe)?\s+[\"']?(?:https?:|javascript:|vbscript:)"
                r"|regsvr32[^\n]{0,80}/i:\s*https?:|rundll32[^\n]{0,80}javascript:|bitsadmin[^\n]{0,80}/transfer", re.I),
     "SKRIP_ALAT_SISTEM_DISALAHGUNAKAN", "HIGH",
     "Skrip ini memakai alat bawaan Windows untuk mengunduh/menjalankan program secara diam-diam."),
    # `\b`, bukan `\s*\(`: VBScript memanggil tanpa kurung (`s.Run "cmd"`).
    (re.compile(r"WScript\.Shell[\s\S]{0,300}\.(?:Run|Exec)\b|Shell\.Application[\s\S]{0,300}ShellExecute", re.I),
     "SKRIP_JALANKAN_PERINTAH", "HIGH",
     "Skrip ini menjalankan perintah sistem di komputer Anda."),
]
_URL_SKRIP = re.compile(r"https?://[^\s\"'<>`)]+", re.I)


def _periksa_skrip(path, konteks, hasil):
    with open(path, "rb") as f:
        data = f.read(1024 * 1024)
    # .lnk menyimpan argumen perintah dalam UTF-16; baca keduanya.
    teks = data.decode("latin-1") + "\n" + data.decode("utf-16-le", errors="ignore")
    sudah = set()
    for pola, kode, tingkat, penjelasan in _POLA_SKRIP:
        if kode not in sudah and pola.search(teks):
            hasil["temuan"].append(temuan(kode, tingkat, penjelasan))
            sudah.add(kode)
    hasil["url"].extend(dict.fromkeys(_URL_SKRIP.findall(teks)))


def _periksa_html(path, konteks, hasil):
    h = _impor("html_inspector").periksa_html(path, jenis=hasil["jenis"])
    hasil["temuan"].extend(h["temuan"])
    hasil["url"].extend(h["url"])
    konteks["log"](f"    -> HTML: {len(h['temuan'])} temuan, {len(h['url'])} link")


def _periksa_apk(path, konteks, hasil):
    apk = _impor("apk_inspector").periksa_apk(path, konteks.get("nama_klaim") or os.path.basename(path))
    hasil["threat_findings"]["apk"] = {k: apk[k] for k in ("ok", "paket", "label", "izin", "error")}
    hasil["temuan"].extend(apk["temuan"])
    konteks["log"](f"    -> APK: paket={apk.get('paket')} | {len(apk.get('izin') or [])} izin | "
                   f"{len(apk['temuan'])} temuan")


def _periksa_gambar(path, konteks, hasil):
    """QR di dalam gambar -> link-nya dicek seperti link biasa (docs §5.7)."""
    q = _impor("qr_inspector").periksa_gambar(path)
    if q["url"]:
        hasil["url"].extend(q["url"])
        hasil["catatan"].append(
            f"Gambar ini berisi QR code yang mengarah ke: {', '.join(q['url'][:3])}")
    konteks["log"](f"    -> gambar: {len(q['qr'])} QR, {len(q['url'])} link"
                   + (f" ({q['error']})" if q.get("error") else ""))


PEMERIKSA: Dict[str, Callable] = {
    "gambar": _periksa_gambar,
    "apk": _periksa_apk,
    "pdf": _periksa_pdf,
    "zip": _periksa_arsip, "rar": _periksa_arsip, "7z": _periksa_arsip,
    "tar": _periksa_arsip, "gzip": _periksa_arsip,
    "office": _periksa_office, "office_lama": _periksa_office,
    "html": _periksa_html, "svg": _periksa_html,
    "skrip": _periksa_skrip,
}


# ─── Reputasi (VirusTotal) ─────────────────────────────────────────────────

def _cek_virustotal(path, sha256, info, konteks, hasil):
    vt = konteks["vt"]
    r = vt["hash"](sha256)
    hasil["threat_findings"]["virustotal_checked"] = bool(r.get("checked"))
    if not r.get("checked"):
        hasil["threat_findings"]["virustotal_unchecked_reason"] = r.get("error")
        konteks["log"](f"    [!] VirusTotal TIDAK memeriksa hash ini ({r.get('status')}) — {r.get('error')}")
        return
    if r.get("found"):
        hasil["threat_findings"]["virustotal"] = r
        if r.get("positives", 0) > 0:
            hasil["temuan"].append(temuan(
                "VT_TERDETEKSI", "CRITICAL",
                f"{r['positives']} mesin antivirus di VirusTotal menandai file ini berbahaya.",
                nama=r.get("top_malware_names")))
        return

    # Belum pernah dilihat VirusTotal. Unggah HANYA kalau program — dokumen
    # user bisa berisi data pribadi, dan unggahan VT terbaca pengguna VT lain.
    if not info.get("program"):
        hasil["catatan"].append(
            "File ini belum pernah dilihat VirusTotal (dokumen tidak diunggah demi privasi).")
        return
    if os.path.getsize(path) > BATAS_UNGGAH_VT:
        # API publik VirusTotal menolak unggahan > 32 MB. Hash-nya sudah dicek
        # di atas; isi program besar tetap diperiksa pembongkar lokal (APK dll.).
        hasil["catatan"].append(
            "Program ini lebih besar dari 32 MB sehingga tidak diunggah ke VirusTotal; "
            "yang dicek hanya sidik jarinya (hash) dan isinya dibongkar di server SENTINEL.")
        return
    konteks["log"]("    -> Program baru, mengunggah ke VirusTotal...")
    up = vt["upload"](path)
    hasil["threat_findings"]["virustotal"] = up
    if up.get("pending") and up.get("analysis_id"):
        # Tanda terima, BUKAN vonis. Hasilnya dicek ulang di latar belakang
        # dan dikirim sebagai alert susulan kalau ternyata berbahaya.
        hasil["vt_tertunda"] = {"analysis_id": up["analysis_id"]}
        hasil["catatan"].append(
            "Program ini baru pertama kali dilihat VirusTotal. Hasil pindai VirusTotal "
            "BELUM tersedia — bukan berarti bersih.")
        konteks["log"]("    -> Terunggah; hasil VirusTotal belum ada (bukan vonis bersih). "
                       "Dicek ulang di latar belakang.")
    elif not up.get("checked"):
        hasil["catatan"].append(
            f"Unggahan ke VirusTotal gagal ({up.get('error')}); tidak ada vonis VirusTotal.")


def _batas_clamav() -> int:
    """Harus sama dengan StreamMaxLength clamd di server (CLAMD_BATAS_MB, bawaan 40)."""
    try:
        return int(float(os.getenv("CLAMD_BATAS_MB", "40")) * 1024 * 1024)
    except ValueError:
        return 40 * 1024 * 1024


def _cek_clamav(path, konteks, hasil):
    """Tahap 2: mesin antivirus lokal untuk SEMUA jenis file (docs §5.8)."""
    batas = _batas_clamav()
    if os.path.getsize(path) > batas:
        # Terbukti pada clamd 1.4.3 sungguhan: di atas StreamMaxLength koneksi
        # diputus di tengah jalan. Mengirim 150 MB hanya untuk diputus adalah
        # pemborosan — catat sebagai "tidak dipindai", pemeriksa lain tetap jalan.
        hasil["threat_findings"]["clamav_checked"] = False
        hasil["threat_findings"]["clamav_unchecked_reason"] = (
            f"file terlalu besar untuk ClamAV (> {batas // (1024 * 1024)} MB, "
            f"lihat StreamMaxLength/CLAMD_BATAS_MB)")
        return
    r = konteks["clamav"](path)
    hasil["threat_findings"]["clamav_checked"] = bool(r.get("checked"))
    if r.get("checked") and r.get("found"):
        hasil["temuan"].append(temuan(
            "CLAMAV_TERDETEKSI", "CRITICAL",
            f"Antivirus mendeteksi file ini sebagai malware ({r.get('nama')}).",
            nama=r.get("nama")))
        konteks["log"](f"    -> ClamAV: TERDETEKSI {r.get('nama')}")
    elif r.get("checked"):
        konteks["log"]("    -> ClamAV: bersih")
    else:
        # Tidak dipindai ≠ bersih. Dicatat sekali (di file teratas), tidak
        # menjadi temuan: ini keterbatasan server, bukan sifat file.
        hasil["threat_findings"]["clamav_unchecked_reason"] = r.get("error")
        if konteks["kedalaman"] == 0:
            konteks["log"](f"    [!] ClamAV tidak memindai: {r.get('error')}")


def _cek_malwarebazaar(sha256, konteks, hasil):
    r = konteks["mb"](sha256)
    hasil["threat_findings"]["malwarebazaar_checked"] = bool(r.get("checked"))
    if r.get("checked") and r.get("found"):
        label = r.get("signature") or ", ".join(r.get("tags") or []) or "malware"
        hasil["temuan"].append(temuan(
            "MB_TERDETEKSI", "CRITICAL",
            f"File ini tercatat sebagai malware di database MalwareBazaar ({label}).",
            signature=r.get("signature"), tags=r.get("tags")))
    elif not r.get("checked"):
        hasil["threat_findings"]["malwarebazaar_unchecked_reason"] = r.get("error")


def _clamav_bawaan():
    return _impor("clamav_client").pindai_berkas


def _mb_bawaan():
    return _impor("malwarebazaar_client").cek_hash_mb


def _vt_bawaan():
    vc = _impor("vt_client")
    return {"hash": vc.check_file_hash_vt, "upload": vc.upload_and_scan_file_vt}


# ─── Titik masuk ──────────────────────────────────────────────────────────

def pindai_file(path: str, pesan: str = "", *, log: Callable[[str], None] = print,
                vt: Optional[Dict[str, Callable]] = None, kedalaman: int = 0,
                nama_klaim: Optional[str] = None, clamav: Optional[Callable] = None,
                mb: Optional[Callable] = None) -> Dict[str, Any]:
    """
    Pindai satu file. Mengembalikan:
      jenis, info_jenis, sha256, temuan[], catatan[], url[], threat_findings{},
      vt_tertunda (atau None), durasi{}
    """
    hasil: Dict[str, Any] = {
        "jenis": "tidak_dikenal", "info_jenis": {}, "sha256": None,
        "temuan": [], "catatan": [], "url": [], "threat_findings": {},
        "vt_tertunda": None, "durasi": {},
    }
    sw = _Stopwatch(log)
    # Nama asli dari pengirim (tanpa awalan `<timestamp>_<acak>_` karantina):
    # dipakai pemeriksa APK untuk mengenali nama umpan ("Undangan", "Tilang").
    if nama_klaim is None:
        nama_klaim = os.path.basename(path or "").split("_", 2)[-1]
    konteks = {"log": log, "pesan": pesan, "vt": vt or _vt_bawaan(), "nama_klaim": nama_klaim,
               "kedalaman": kedalaman, "clamav": clamav or _clamav_bawaan(),
               "mb": mb or _mb_bawaan()}
    try:
        with sw.tahap("kenali-jenis"):
            info = _ft.kenali_jenis(path)
            hasil["info_jenis"], hasil["jenis"] = info, info["jenis"]
            hasil["sha256"] = sha256_file(path)
            hasil["threat_findings"]["sha256"] = hasil["sha256"]
            hasil["threat_findings"]["jenis_file"] = info
        log(f"    -> jenis file (dari isi): {info['jenis']}"
            f" | nama mengaku: {info['ekstensi_klaim'] or '(tanpa ekstensi)'}")

        if info.get("menyamar"):
            hasil["temuan"].append(temuan(
                "FILE_MENYAMAR", "CRITICAL",
                f"File ini sebenarnya {info['jenis'].upper()} (program) tapi dinamai "
                f"seperti dokumen/media ({info['ekstensi_klaim']}). Penyamaran seperti ini "
                f"hampir selalu dipakai untuk menipu."))
        elif info.get("program"):
            # Keputusan pemilik proyek (2026-09-26): program/skrip dari chat
            # minimal SUSPICIOUS — kecuali APK, yang dinilai dari isinya
            # (pemeriksa APK) dan diberi pengingat ringan kalau bersih.
            if info["jenis"] != "apk":
                hasil["temuan"].append(temuan(
                    "PROGRAM_DARI_CHAT", "SUSPICIOUS",
                    f"File ini adalah program ({info['jenis'].upper()}) yang bisa "
                    f"dijalankan. Program dari chat adalah cara umum menyebarkan virus — "
                    f"jangan jalankan kecuali Anda yakin sumbernya."))

        with sw.tahap("clamav"):
            try:
                _cek_clamav(path, konteks, hasil)
            except Exception as e:
                hasil["threat_findings"]["clamav_unchecked_reason"] = type(e).__name__

        pemeriksa = PEMERIKSA.get(info["jenis"])
        if pemeriksa:
            with sw.tahap(f"periksa-{info['jenis']}"):
                try:
                    pemeriksa(path, konteks, hasil)
                except Exception as e:  # pemeriksa rusak ≠ file aman
                    hasil["temuan"].append(temuan(
                        "PEMERIKSA_GAGAL", "SUSPICIOUS",
                        f"Pemeriksaan isi {info['jenis']} gagal ({type(e).__name__}); "
                        f"file belum diperiksa."))

        # File di dalam arsip: hanya PROGRAM yang dicek reputasinya — dokumen di
        # dalam arsip tidak sepadan dengan kuota VirusTotal yang sangat terbatas.
        cek = info["jenis"] in JENIS_CEK_REPUTASI and (kedalaman == 0 or info.get("program"))
        if cek:
            with sw.tahap("malwarebazaar"):
                try:
                    _cek_malwarebazaar(hasil["sha256"], konteks, hasil)
                except Exception as e:
                    hasil["threat_findings"]["malwarebazaar_unchecked_reason"] = type(e).__name__
            with sw.tahap("virustotal"):
                try:
                    _cek_virustotal(path, hasil["sha256"], info, konteks, hasil)
                except Exception as e:
                    hasil["catatan"].append(f"Cek VirusTotal gagal ({type(e).__name__}).")
    except Exception as e:
        hasil["temuan"].append(temuan(
            "PEMINDAI_GAGAL", "SUSPICIOUS",
            f"File tidak bisa dipindai ({type(e).__name__}). Belum diperiksa — "
            f"jangan dibuka sebelum yakin sumbernya."))
    hasil["url"] = list(dict.fromkeys(hasil["url"]))
    hasil["durasi"] = sw.durasi
    return hasil
