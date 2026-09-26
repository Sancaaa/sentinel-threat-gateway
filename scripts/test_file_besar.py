"""
Uji file besar + pembersihan jawaban Hermes.

Kasus nyata (2026-09-26): APK 44 MB (`app-arm64-v8a-release.apk`) tidak pernah
dibongkar karena batas unduh 32 MB, dan balasan Hermes ke user memuat paragraf
"berpikir" berbahasa Inggris serta baris `STATUS:` teknis.

Jalankan: python -m pytest scripts/test_file_besar.py -q
"""
import io
import os
import sys
import zipfile
from pathlib import Path
from unittest.mock import Mock

import pytest

ROOT = Path(__file__).resolve().parents[1]
for p in (ROOT, ROOT / "scripts"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from scripts import archive_inspector, file_scanner, fixture_apk as F  # noqa: E402
from test_file_scanner import vt_tiruan  # noqa: E402

MB = 1024 * 1024


def apk_besar(mb=44, pencuri=True) -> bytes:
    """APK sintetis ±`mb` MB: aset acak STORED (tidak terkompresi) sebagai pemberat."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        izin = ["android.permission.RECEIVE_SMS", "android.permission.INTERNET"] if pencuri else []
        z.writestr("AndroidManifest.xml", F.manifest(izin=izin))
        z.writestr("classes.dex", b"dex\n035\x00 https://api.telegram.org/bot/x" if pencuri else b"dex\n035\x00")
        z.writestr(zipfile.ZipInfo("assets/flutter_assets/data.bin"), os.urandom(mb * MB),
                   compress_type=zipfile.ZIP_STORED)
    return buf.getvalue()


def tulis(tmp_path, nama, data):
    p = tmp_path / nama
    p.write_bytes(data)
    return str(p)


def kode(h):
    return {t["kode"]: t["tingkat"] for t in h["temuan"]}


# ─── APK besar dibongkar, tidak diunggah ────────────────────────────────

def test_apk_44mb_dibongkar_dan_pencuri_otp_terdeteksi(tmp_path):
    vt = vt_tiruan()
    h = file_scanner.pindai_file(tulis(tmp_path, "app-arm64-v8a-release.apk", apk_besar(44)),
                                 vt=vt, log=lambda *_: None)
    assert kode(h)["APK_PENCURI_OTP"] == "CRITICAL"
    vt["hash"].assert_called_once()        # hash: ukuran tidak berpengaruh
    vt["upload"].assert_not_called()       # upload publik VT maks 32 MB
    assert any("32 MB" in c for c in h["catatan"])


def test_program_kecil_tetap_diunggah(tmp_path):
    vt = vt_tiruan()
    file_scanner.pindai_file(tulis(tmp_path, "a.exe", b"MZ" + b"\0" * 1000), vt=vt, log=lambda *_: None)
    vt["upload"].assert_called_once()


# ─── Arsip besar: daftar isi tetap dibaca ───────────────────────────────

def test_arsip_60mb_tetap_dibaca_daftar_isinya(tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("Undangan.apk", b"PK")
        z.writestr(zipfile.ZipInfo("video.bin"), os.urandom(60 * MB), compress_type=zipfile.ZIP_STORED)
    h = archive_inspector.periksa_arsip(tulis(tmp_path, "besar.zip", buf.getvalue()))
    assert h["ok"], h.get("error")
    assert "Undangan.apk" in [e["nama"] for e in h["entri"]]


def test_arsip_di_atas_batas_baca_tetap_ditolak(tmp_path, monkeypatch):
    monkeypatch.setattr(archive_inspector, "BATAS_BERKAS_ARSIP", 1 * MB)
    h = archive_inspector.periksa_arsip(tulis(tmp_path, "a.zip", os.urandom(2 * MB)))
    assert not h["ok"] and "lebih besar" in h["error"]


# ─── ClamAV: file di atas batas tidak dikirim ───────────────────────────

def test_clamav_tidak_dikirimi_file_di_atas_batas(tmp_path, monkeypatch):
    clamav = Mock(return_value={"status": "SUCCESS", "checked": True, "found": False})
    monkeypatch.setenv("CLAMD_BATAS_MB", "1")
    h = file_scanner.pindai_file(tulis(tmp_path, "a.pdf", b"%PDF-1.4\n" + os.urandom(2 * MB)),
                                 vt=vt_tiruan(), clamav=clamav, log=lambda *_: None)
    clamav.assert_not_called()
    assert h["threat_findings"]["clamav_checked"] is False
    assert "terlalu besar" in h["threat_findings"]["clamav_unchecked_reason"]


def test_clamav_file_di_bawah_batas_tetap_dikirim(tmp_path, monkeypatch):
    clamav = Mock(return_value={"status": "SUCCESS", "checked": True, "found": False})
    monkeypatch.setenv("CLAMD_BATAS_MB", "40")
    file_scanner.pindai_file(tulis(tmp_path, "a.pdf", b"%PDF-1.4\n%%EOF"), vt=vt_tiruan(),
                             clamav=clamav, log=lambda *_: None)
    clamav.assert_called_once()


# ─── Jawaban Hermes dibersihkan sebelum dikirim ─────────────────────────

# Balasan NYATA dari server (2026-09-26), apa adanya.
BALASAN_NYATA = """The OSINT confirms a well-documented pattern: APK files sent via WhatsApp/chat are a common malware vector (fake courier, fake bank, fake traffic ticket). But I have no hash and no URL to verify this specific file. Let me note the key facts.

The report gives me:
- An APK named `app-arm64-v8a-release.apk` (44 MB) — a generic build name, not a branded app name
- Sent by "Dara" (a person's name, via chat)
- The file was **never scanned** (exceeds 32 MB limit)
- No URL signals, no hash

I cannot do a VT hash lookup (no hash), no URL to check. The OSINT is generic but confirms the modus operandi. Let me write my conclusion.

---

*🔍 LAPORAN PENYELIDIKAN — SENTINEL THREAT GATEWAY*
_Scan ID: STN-077A41FE_

*Ringkasan situasi:*
Anda menerima file bernama `app-arm64-v8a-release.apk` (44 MB) dari seseorang bernama *Dara* lewat chat.

*Saran untuk Anda:*
• *JANGAN instal* file ini.

STATUS: SUSPICIOUS — APK 44 MB tak terverifikasi dikirim lewat chat pribadi dengan nama file generik; isi belum diperiksa dan pola pengirimannya cocok dengan modus penipuan APK yang marak, namun belum ada bukti kuat untuk menyatakan pasti berbahaya."""


def _jawaban_llm(teks):
    msg = Mock(content=teks, tool_calls=None)
    return Mock(choices=[Mock(message=msg)])


def test_hermes_tidak_membocorkan_proses_berpikir(monkeypatch):
    from scripts import ai_hermes
    monkeypatch.setattr(ai_hermes, "PANITIA_API_KEY", "p")
    monkeypatch.setattr(ai_hermes, "_call_llm", Mock(return_value=_jawaban_llm(BALASAN_NYATA)))
    r = ai_hermes.run_hermes_agent({"x": 1})
    alert = r["alert"]
    assert alert.startswith("*🔍 LAPORAN PENYELIDIKAN"), alert[:80]
    assert "OSINT confirms" not in alert and "Let me" not in alert
    assert "STATUS:" not in alert
    assert "JANGAN instal" in alert                      # isi laporan utuh
    assert r["status"] == "SUSPICIOUS"                   # status tetap terbaca


@pytest.mark.parametrize("teks,harap", [
    ("*🚨 BAHAYA*\nJangan klik.\n\nSTATUS: MALICIOUS | phishing", "*🚨 BAHAYA*\nJangan klik."),
    ("Link ini aman dibuka.\nSTATUS: SAFE", "Link ini aman dibuka."),        # tanpa preamble
    ("**STATUS:** SUSPICIOUS - x", ""),                                       # hanya status
    # Paragraf berpikir yang memakai bullet • tidak boleh dikira awal laporan.
    ("Key facts:\n• APK 44 MB\n• no hash\n\n*⚠️ PERINGATAN*\nJangan instal.\nSTATUS: SUSPICIOUS",
     "*⚠️ PERINGATAN*\nJangan instal."),
])
def test_bersihkan_teks_alert(teks, harap):
    from scripts import ai_hermes
    assert ai_hermes._bersihkan_teks_alert(teks) == harap


def test_jawaban_kosong_setelah_dibersihkan_pakai_ringkasan_pemindai(monkeypatch):
    from scripts import ai_hermes
    monkeypatch.setattr(ai_hermes, "PANITIA_API_KEY", "p")
    monkeypatch.setattr(ai_hermes, "_call_llm", Mock(return_value=_jawaban_llm("STATUS: SUSPICIOUS | x")))
    r = ai_hermes.run_hermes_agent({"x": 1})
    assert r["alert"] is None and r["status"] == "SUSPICIOUS"   # main.py memakai ringkasan pemindai


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
