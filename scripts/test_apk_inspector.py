"""
Uji pembongkar APK (docs/RENCANA_PEMINDAI_FILE.md §5.1).

Semua APK di sini SINTETIS (scripts/fixture_apk.py): manifest biner AXML asli
berisi DEKLARASI izin/komponen, tanpa kode yang bisa dijalankan. Parser juga
sudah divalidasi manual terhadap APK asli F-Droid (28 izin, 25 activity).

Jalankan: python -m pytest scripts/test_apk_inspector.py -q
"""
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
for p in (ROOT, ROOT / "scripts"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from scripts import apk_inspector as A  # noqa: E402
from scripts import fixture_apk as F  # noqa: E402

SMS = ["android.permission.RECEIVE_SMS", "android.permission.READ_SMS", "android.permission.INTERNET"]
TELEGRAM_DEX = b"dex\n035\x00 https://api.telegram.org/bot/sendMessage"
TOKEN_DEX = b"dex\n035\x00 " + b"1234567890:AA" + b"x" * 33


def periksa(tmp_path, data, nama="app.apk"):
    p = tmp_path / nama
    p.write_bytes(data)
    return A.periksa_apk(str(p), nama)


def kode(h):
    return {t["kode"]: t["tingkat"] for t in h["temuan"]}


# ─── Parser AXML ────────────────────────────────────────────────────────

@pytest.mark.parametrize("utf8", [False, True])
def test_parser_utf16_dan_utf8(utf8):
    r = A.parse_axml(F.manifest(package="com.contoh.x", izin=SMS, utf8=utf8))
    assert r["akar"]["attrs"]["package"] == "com.contoh.x"
    assert [u["attrs"]["name"] for u in A._semua(r["akar"], "uses-permission")] == SMS


def test_parser_nama_atribut_diobfuscate_tetap_terbaca():
    r = A.parse_axml(F.manifest(izin=SMS, nama_atribut_kosong=True))
    assert [u["attrs"]["name"] for u in A._semua(r["akar"], "uses-permission")] == SMS


@pytest.mark.parametrize("rusak", [
    b"", b"\x00" * 7, b"\x03\x00\x08\x00\xff\xff\xff\x7f",
    F.manifest()[:40], F.manifest()[:8] + b"\x01\x00\x1c\x00" + b"\xff" * 40,
])
def test_parser_menolak_struktur_rusak_tanpa_crash(rusak):
    with pytest.raises(A.AxmlRusak):
        A.parse_axml(rusak)


def test_parser_tahan_input_raksasa_palsu():
    # Jumlah string yang diklaim sangat besar tidak boleh membuat parser
    # mengalokasikan memori/berputar lama.
    m = bytearray(F.manifest())
    m[8 + 8:8 + 12] = (10 ** 8).to_bytes(4, "little")
    t0 = time.monotonic()
    with pytest.raises(A.AxmlRusak):
        A.parse_axml(bytes(m))
    assert time.monotonic() - t0 < 1


# ─── Pola bahaya ────────────────────────────────────────────────────────

def test_pencuri_otp_sms_plus_telegram_critical(tmp_path):
    h = periksa(tmp_path, F.apk(F.manifest(izin=SMS), dex=TELEGRAM_DEX))
    k = kode(h)
    assert k["APK_IZIN_SMS"] == "HIGH" and k["APK_KIRIM_KE_TELEGRAM"] == "HIGH"
    assert k["APK_PENCURI_OTP"] == "CRITICAL"


def test_token_bot_telegram_terdeteksi(tmp_path):
    h = periksa(tmp_path, F.apk(dex=TOKEN_DEX))
    assert kode(h)["APK_KIRIM_KE_TELEGRAM"] == "HIGH"


def test_pencuri_sms_tersembunyi_critical(tmp_path):
    h = periksa(tmp_path, F.apk(F.manifest(izin=SMS, aktivitas=[("Main", False)],
                                           penerima=[("SmsRx", None)])))
    k = kode(h)
    assert k["APK_TANPA_IKON"] == "HIGH" and k["APK_PENCURI_OTP"] == "CRITICAL"


def test_trojan_bank_aksesibilitas_plus_overlay_critical(tmp_path):
    m = F.manifest(izin=["android.permission.SYSTEM_ALERT_WINDOW"],
                   layanan=[("Acc", A.IZIN_AKSESIBILITAS)])
    k = kode(periksa(tmp_path, F.apk(m)))
    assert k["APK_AKSESIBILITAS"] == "HIGH" and k["APK_TROJAN_BANK"] == "CRITICAL"


@pytest.mark.parametrize("izin_atau_komponen,kode_harap,tingkat", [
    ({"layanan": [("N", A.IZIN_NOTIFIKASI)]}, "APK_BACA_NOTIFIKASI", "HIGH"),
    ({"penerima": [("Adm", A.IZIN_ADMIN)]}, "APK_ADMIN_PERANGKAT", "HIGH"),
    # Sendirian SUSPICIOUS: aplikasi sah (F-Droid) memakainya — lihat komentar di modul.
    ({"izin": [A.IZIN_PASANG]}, "APK_PASANG_APLIKASI", "SUSPICIOUS"),
    ({"izin": [A.IZIN_OVERLAY]}, "APK_OVERLAY", "SUSPICIOUS"),
])
def test_pola_tunggal(tmp_path, izin_atau_komponen, kode_harap, tingkat):
    assert kode(periksa(tmp_path, F.apk(F.manifest(**izin_atau_komponen))))[kode_harap] == tingkat


def test_packer_dan_sertifikat_debug(tmp_path):
    k = kode(periksa(tmp_path, F.apk(lib=["lib/arm64-v8a/libjiagu.so"], sertifikat_debug=True)))
    assert k["APK_DIENKRIPSI"] == "SUSPICIOUS" and k["APK_SERTIFIKAT_DEBUG"] == "SUSPICIOUS"


def test_nama_umpan_menaikkan_temuan(tmp_path):
    k = kode(periksa(tmp_path, F.apk(sertifikat_debug=True), nama="Surat Tilang.apk"))
    assert k["APK_MENIRU_INSTANSI"] == "HIGH"


def test_nama_umpan_saja_tidak_cukup(tmp_path):
    # Nama "Undangan" pada APK tanpa tanda bahaya bukan bukti — cukup pengingat.
    assert set(kode(periksa(tmp_path, F.apk(), nama="Undangan.apk"))) == {"APK_PENGINGAT"}


def test_apk_bersih_hanya_pengingat_ringan(tmp_path):
    h = periksa(tmp_path, F.apk(F.manifest(izin=["android.permission.INTERNET"])))
    assert h["ok"] and kode(h) == {"APK_PENGINGAT": "INFO"}
    assert "berbahaya" not in h["temuan"][0]["penjelasan"].lower()


def test_manifest_rusak_izin_tetap_ditemukan(tmp_path):
    # Header AXML dirusak, tapi string izin masih ada di dalamnya: izin
    # berbahaya tidak boleh tersembunyi hanya karena strukturnya rusak.
    m = bytearray(F.manifest(izin=SMS))
    m[0:2] = b"\x00\x00"
    k = kode(periksa(tmp_path, F.apk(bytes(m), dex=TELEGRAM_DEX)))
    assert k["APK_IZIN_SMS"] == "HIGH" and k["APK_MANIFEST_RUSAK"] == "SUSPICIOUS"
    assert k["APK_PENCURI_OTP"] == "CRITICAL"


def test_apk_bukan_zip_tidak_terbaca_bukan_aman(tmp_path):
    h = periksa(tmp_path, b"bukan zip sama sekali")
    assert not h["ok"] and kode(h)["APK_TIDAK_TERBACA"] == "SUSPICIOUS"


def test_manifest_hilang_tidak_terbaca_bukan_aman(tmp_path):
    k = kode(periksa(tmp_path, F.apk(manifest_bytes=b"")))
    assert k["APK_TIDAK_TERBACA"] == "SUSPICIOUS"


# ─── Integrasi pipeline Core ────────────────────────────────────────────

from test_status_contract import core, OWNER, MESSAGE_ID  # noqa: E402,F401
from scripts import file_scanner  # noqa: E402
from test_file_scanner import vt_tiruan, _file_karantina  # noqa: E402


@pytest.fixture
def tanpa_vt(monkeypatch):
    monkeypatch.setattr(file_scanner, "_vt_bawaan", lambda: vt_tiruan(
        hash_result={"status": "SKIPPED", "checked": False, "error": "uji"}))


def test_pipeline_pencuri_otp_alert_cadangan_bila_hermes_gagal(core, tanpa_vt):
    # CRITICAL pun kini diselidiki Hermes; Hermes gagal -> alert cadangan
    # dari pemindai. Yang diuji di sini: isi alert cadangan itu.
    core.run_hermes_agent.return_value["alert"] = ""
    p = _file_karantina(core, "1_ab_Undangan Pernikahan.apk", F.apk(F.manifest(izin=SMS), dex=TELEGRAM_DEX))
    t0 = time.monotonic()
    core.process_threat_pipeline(OWNER, "whatsapp", p, [], "X", "", MESSAGE_ID)
    assert time.monotonic() - t0 < 5
    core.run_hermes_agent.assert_called_once()
    teks = core.send_alert_to_user.call_args.args[2]
    assert "BAHAYA" in teks and "PENCURI OTP" in teks and "Undangan Pernikahan.apk" in teks


def test_pipeline_apk_bersih_kirim_pengingat_tanpa_hermes(core, tanpa_vt):
    p = _file_karantina(core, "1_ab_Kalkulator.apk", F.apk())
    core.process_threat_pipeline(OWNER, "whatsapp", p, [], "X", "", MESSAGE_ID)
    core.run_hermes_agent.assert_not_called()
    assert core.send_alert_to_user.call_count == 1
    teks = core.send_alert_to_user.call_args.args[2]
    assert "PENGINGAT" in teks and "Play Store" in teks and "BAHAYA" not in teks


def test_pipeline_apk_berganti_nama_pdf_critical(core, tanpa_vt):
    p = _file_karantina(core, "1_ab_Invoice.pdf", F.apk())
    core.process_threat_pipeline(OWNER, "whatsapp", p, [], "X", "", MESSAGE_ID)
    teks = core.send_alert_to_user.call_args.args[2]
    assert "BAHAYA" in teks and "APK" in teks


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
