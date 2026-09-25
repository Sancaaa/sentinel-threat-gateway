"""
Uji: klien VirusTotal melaporkan kegagalan, bukan melempar ke pipeline.

Kenapa uji ini ada: `check_file_hash_vt` dan `upload_and_scan_file_vt` dulu
memanggil `raise_for_status()` mentah. Di `main.py` keduanya dipanggil TANPA
try/except, di dalam try milik pipeline — jadi satu 401 dari VirusTotal
membatalkan SELURUH analisis: URL tidak dipindai, Hermes tidak dipanggil, dan
client tidak menerima apa pun. Kegagalan satu tool menjadi kegagalan total.

Yang sama berbahayanya: `vt_result.get("found")` bernilai falsy untuk
"tidak ditemukan" DAN untuk "gagal diperiksa". Tanpa pembedaan, kegagalan API
akan memicu upload — membakar kuota justru ketika API-nya sedang bermasalah.

Jalankan: python scripts/test_vt_states.py
"""

import os
import sys
import json
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dotenv import load_dotenv
load_dotenv()

import requests
from scripts import vt_client, hermes_tools


class ResponsTiruan:
    def __init__(self, status_code, body="{}"):
        self.status_code = status_code
        self._body = body
        self.text = body

    def json(self):
        return json.loads(self._body)


def _tanpa_key():
    """Kosongkan env supaya kunci sungguhan tidak terpakai."""
    return patch.dict(os.environ, {"VIRUSTOTAL_API_KEY": ""})


def test_key_hilang_tidak_melempar():
    with _tanpa_key():
        r = vt_client.check_file_hash_vt("a" * 64)
        u = vt_client.upload_and_scan_file_vt("main.py")
    assert r["status"] == "SKIPPED" and r["checked"] is False, r
    assert u["status"] == "SKIPPED" and u["checked"] is False, u
    print("  [ok] tanpa kunci -> SKIPPED, bukan ValueError")


def test_http_401_tidak_melempar():
    """
    401 dulu MELEMPAR HTTPError ke pipeline. Sekarang harus jadi hasil biasa.
    """
    with patch.object(requests, "get", lambda *a, **k: ResponsTiruan(401)):
        r = vt_client.check_file_hash_vt("a" * 64, api_key="kunci-palsu")
    assert r["status"] == "ERROR", r
    assert r["checked"] is False
    assert r["http_status"] == 401
    assert "VIRUSTOTAL_API_KEY" in r["error"], r["error"]
    print("  [ok] HTTP 401 -> ERROR dengan sebab yang bisa ditindaklanjuti")


def test_http_429_kuota():
    with patch.object(requests, "get", lambda *a, **k: ResponsTiruan(429)):
        r = vt_client.check_file_hash_vt("a" * 64, api_key="k")
    assert r["status"] == "ERROR" and r["http_status"] == 429
    assert "Kuota" in r["error"], r["error"]
    print("  [ok] HTTP 429 -> dilaporkan sebagai kuota habis")


def test_koneksi_gagal_tidak_melempar():
    with patch.object(requests, "get",
                      side_effect=requests.exceptions.ConnectionError("refused")):
        r = vt_client.check_file_hash_vt("a" * 64, api_key="k")
    assert r["status"] == "ERROR" and r["checked"] is False
    print("  [ok] koneksi gagal -> ERROR, pipeline tidak ikut mati")


def test_tiga_keadaan_berbeda():
    """
    'tidak diperiksa' vs 'belum pernah diindeks' vs 'ditemukan' harus tiga
    hasil yang tidak bisa tertukar.
    """
    with patch.object(requests, "get", lambda *a, **k: ResponsTiruan(404)):
        belum = vt_client.check_file_hash_vt("a" * 64, api_key="k")
    assert belum["found"] is False and belum["checked"] is True, belum

    with patch.object(requests, "get", lambda *a, **k: ResponsTiruan(200, json.dumps({
        "data": {"attributes": {"last_analysis_stats": {"malicious": 3, "undetected": 60},
                                "last_analysis_results": {}, "type_description": "PE32"}}}))):
        ada = vt_client.check_file_hash_vt("a" * 64, api_key="k")
    assert ada["found"] is True and ada["positives"] == 3, ada

    with patch.object(requests, "get", lambda *a, **k: ResponsTiruan(500)):
        gagal = vt_client.check_file_hash_vt("a" * 64, api_key="k")
    assert "found" not in gagal, f"ERROR tidak boleh punya kunci 'found': {gagal}"
    assert gagal["checked"] is False

    # Inti perbaikannya: ketiganya falsy kalau dibaca `.get("found")`, jadi
    # pemanggil WAJIB memakai `checked` untuk membedakannya.
    assert not belum.get("found") and not gagal.get("found")
    print("  [ok] belum-diindeks / ditemukan / gagal -> tiga hasil berbeda")


def test_tool_agent_membedakan_gagal_dari_kosong():
    """Agent tidak boleh membaca kegagalan API sebagai 'file baru, aman'."""
    with patch.object(requests, "get", lambda *a, **k: ResponsTiruan(500)):
        with patch.dict(os.environ, {"VIRUSTOTAL_API_KEY": "kunci-uji"}):
            r = hermes_tools.tool_vt_hash_lookup("a" * 64)
    assert r["ok"] is False, r
    assert r["checked"] is False
    assert "TIDAK memeriksa" in r["error"], r["error"]
    print("  [ok] tool agent: gagal diperiksa -> ok=False")

    with patch.object(requests, "get", lambda *a, **k: ResponsTiruan(404)):
        with patch.dict(os.environ, {"VIRUSTOTAL_API_KEY": "kunci-uji"}):
            r2 = hermes_tools.tool_vt_hash_lookup("a" * 64)
    assert r2["ok"] is True and r2["found"] is False, r2
    print("  [ok] tool agent: belum diindeks -> ok=True, found=False")


def test_key_tidak_bocor_di_error():
    """Header tidak memuat kunci di URL, tapi error tetap harus dibersihkan."""
    with patch.object(requests, "get",
                      side_effect=requests.exceptions.HTTPError("401 for url: https://x")):
        r = vt_client.check_file_hash_vt("a" * 64, api_key="AIzaRAHASIA123")
    assert "AIzaRAHASIA123" not in json.dumps(r), r
    print("  [ok] kunci tidak bocor di pesan error")


def test_upload_sukses_bukan_bukti_bahaya():
    """
    'Berhasil diunggah' != 'berbahaya'.

    BUG NYATA yang ditemukan uji arsip: main.py memakai
    `upload_result["status"] == "SUCCESS"` sebagai bukti bahaya. Status itu
    hanya berarti berkasnya DITERIMA VirusTotal — ia tidak memuat satu pun
    hasil analisis.

    Akibatnya sudah terlihat langsung: arsip FOTO LIBURAN yang belum pernah
    dilihat VirusTotal menjadi CRITICAL. Bukan karena ada apa pun di
    dalamnya, tapi karena unggahannya berhasil.

    Uji ini mengunci bentuk data yang membuat main.py bisa membedakannya:
    `status` untuk keberhasilan unggah, `checked` untuk keberhasilan analisis.
    """
    # Unggahan berhasil, tapi analisisnya BELUM bisa dibaca (kasus paling
    # sering: VT butuh waktu). Ini yang dulu jadi CRITICAL palsu.
    with patch.object(requests, "post", lambda *a, **k: ResponsTiruan(200, json.dumps({
            "data": {"id": "abc", "type": "analysis"}}))):
        with patch.dict(os.environ, {"VIRUSTOTAL_API_KEY": "kunci-uji"}):
            r = vt_client.upload_and_scan_file_vt(__file__)

    assert r["status"] == "SUCCESS", r

    # ⚠️  Bentuk data ini jebakan, dan harus dikunci di uji supaya tidak
    # dilupakan.
    #
    # Respons unggah VirusTotal berisi `{"id": ..., "type": "analysis"}` —
    # yaitu TANDA TERIMA, bukan hasil pindai. Tapi vt_client menandainya
    # `checked: True` (karena responsnya 200), dan TIDAK ada kunci
    # `positives` sama sekali.
    #
    # Jadi `upload_result.get("positives", 0) > 0` bernilai False, dan berkas
    # yang belum dianalisis akan tampak "bersih di semua mesin". Yang benar:
    # `checked=True` + `positives` TIDAK ADA = analisisnya belum terbaca,
    # dan tidak boleh ada vonis apa pun.
    assert "positives" not in r, (
        f"unggahan sukses tidak memuat hasil pindai, jadi 'positives' "
        f"tidak boleh ada: {r}")
    print("  [ok] unggah berhasil -> SUCCESS, tanpa hasil pindai (tanpa 'positives')")

    # Inti bug yang ditemukan uji arsip: memakai `status == "SUCCESS"` sebagai
    # bukti bahaya membuat foto liburan jadi CRITICAL. Yang boleh jadi vonis
    # hanyalah `positives` — dan kuncinya di sini TIDAK ADA.
    assert r.get("positives", 0) == 0, "harus terbaca 0 kalau tidak ada hasil"
    assert r["status"] == "SUCCESS" and "positives" not in r, (
        "kalau SUCCESS dianggap bahaya, setiap kiriman baru jadi CRITICAL")

    # Kegagalan unggah juga tidak boleh jadi vonis.
    with patch.object(requests, "post", lambda *a, **k: ResponsTiruan(500)):
        with patch.dict(os.environ, {"VIRUSTOTAL_API_KEY": "kunci-uji"}):
            g = vt_client.upload_and_scan_file_vt(__file__)
    assert g["checked"] is False and g["status"] == "ERROR", g
    print("  [ok] unggah gagal -> checked=False, bukan vonis")

def test_all():
    print("=" * 60)
    print("UJI KEADAAN KLIEN VIRUSTOTAL")
    print("=" * 60)
    test_key_hilang_tidak_melempar()
    test_http_401_tidak_melempar()
    test_http_429_kuota()
    test_koneksi_gagal_tidak_melempar()
    test_tiga_keadaan_berbeda()
    test_tool_agent_membedakan_gagal_dari_kosong()
    test_upload_sukses_bukan_bukti_bahaya()
    test_key_tidak_bocor_di_error()
    print("=" * 60)
    print("SEMUA UJI LULUS")
    print("=" * 60)


if __name__ == "__main__":
    test_all()
