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
  - TIDAK PERNAH melempar: satu pemeriksa yang rusak tidak boleh membuat
    seluruh file lolos tanpa laporan.
"""
import hashlib
import os
import time
from typing import Any, Callable, Dict, List, Optional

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


# ─── Pemeriksa per jenis ──────────────────────────────────────────────────
# Diimpor saat dipakai: kegagalan impor satu pemeriksa (library opsional
# hilang) tidak boleh mematikan pemeriksa lain.

def _periksa_pdf(path, konteks, hasil):
    try:
        from scripts.pdf_link_extractor import periksa_pdf
    except ImportError:
        from pdf_link_extractor import periksa_pdf
    pdf = periksa_pdf(path)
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


def _periksa_arsip(path, konteks, hasil):
    try:
        from scripts.archive_inspector import periksa_arsip, sinyal_arsip
    except ImportError:
        from archive_inspector import periksa_arsip, sinyal_arsip
    arsip = periksa_arsip(path)
    hasil["threat_findings"]["arsip"] = arsip
    if not arsip.get("ok"):
        hasil["threat_findings"]["arsip_unchecked_reason"] = arsip.get("error")
        hasil["temuan"].append(temuan(
            "ARSIP_TIDAK_TERBACA", "SUSPICIOUS",
            f"Arsip tidak bisa dibuka pemindai ({arsip.get('error')}). Isinya belum "
            f"diperiksa — jangan buka isinya sebelum yakin sumbernya."))
        return
    sinyal = sinyal_arsip(arsip, konteks.get("pesan") or "")
    for s in sinyal:
        # Sinyal arsip (program menyamar di antara dokumen, zip bomb, path
        # traversal) sudah cukup membuktikan niat — sama dengan perilaku lama.
        hasil["temuan"].append(temuan("ARSIP_BERBAHAYA", "CRITICAL", s))
    konteks["log"](f"    -> arsip: {len(arsip.get('entri') or [])} entri, {len(sinyal)} sinyal")


def _periksa_office(path, konteks, hasil):
    try:
        from scripts.office_inspector import periksa_office, sinyal_office
    except ImportError:
        from office_inspector import periksa_office, sinyal_office
    office = periksa_office(path)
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
    for s in sinyal_office(office, konteks.get("pesan") or ""):
        hasil["catatan"].append(s)
    hasil["url"].extend(office.get("url") or [])


def _periksa_apk(path, konteks, hasil):
    try:
        from scripts.apk_inspector import periksa_apk
    except ImportError:
        from apk_inspector import periksa_apk
    apk = periksa_apk(path, konteks.get("nama_klaim") or os.path.basename(path))
    hasil["threat_findings"]["apk"] = {k: apk[k] for k in ("ok", "paket", "label", "izin", "error")}
    hasil["temuan"].extend(apk["temuan"])
    konteks["log"](f"    -> APK: paket={apk.get('paket')} | {len(apk.get('izin') or [])} izin | "
                   f"{len(apk['temuan'])} temuan")


PEMERIKSA: Dict[str, Callable] = {
    "apk": _periksa_apk,
    "pdf": _periksa_pdf,
    "zip": _periksa_arsip, "rar": _periksa_arsip, "7z": _periksa_arsip,
    "tar": _periksa_arsip, "gzip": _periksa_arsip,
    "office": _periksa_office, "office_lama": _periksa_office,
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


def _vt_bawaan():
    try:
        from scripts.vt_client import check_file_hash_vt, upload_and_scan_file_vt
    except ImportError:
        from vt_client import check_file_hash_vt, upload_and_scan_file_vt
    return {"hash": check_file_hash_vt, "upload": upload_and_scan_file_vt}


# ─── Titik masuk ──────────────────────────────────────────────────────────

def pindai_file(path: str, pesan: str = "", *, log: Callable[[str], None] = print,
                vt: Optional[Dict[str, Callable]] = None) -> Dict[str, Any]:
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
    nama_klaim = os.path.basename(path or "").split("_", 2)[-1]
    konteks = {"log": log, "pesan": pesan, "vt": vt or _vt_bawaan(), "nama_klaim": nama_klaim}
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

        if info["jenis"] in JENIS_CEK_REPUTASI:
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
    hasil["durasi"] = sw.durasi
    return hasil
