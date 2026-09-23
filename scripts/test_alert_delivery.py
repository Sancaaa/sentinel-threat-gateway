"""
Uji: kegagalan pengiriman alert harus terdeteksi, bukan ditelan.

Kenapa uji ini ada: versi lama `send_alert_to_user` tidak memeriksa status code
sama sekali. Selama socket TCP tidak error, pengiriman dianggap berhasil —
termasuk saat gateway membalas 401 (API key salah) atau 503 (bot utama belum
terhubung). Akibatnya analisis berjalan penuh, log terlihat sukses, dan tidak
ada pesan yang sampai ke client.

Untuk lomba, ini kegagalan yang paling terlihat oleh juri dan sebelumnya tidak
bisa dibedakan dari sukses. Uji ini memaku perilakunya.

Jalankan: python scripts/test_alert_delivery.py
"""

import os
import sys
import json
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import requests
import main


class ResponsTiruan:
    def __init__(self, status_code, body="{}"):
        self.status_code = status_code
        self._body = body
        self.text = body

    def json(self):
        return json.loads(self._body)


def _kirim(platform, respons):
    with patch.object(requests, "post", lambda *a, **k: respons):
        return main.send_alert_to_user("628123", platform, "pesan uji")


def test_whatsapp_sukses():
    r = _kirim("whatsapp", ResponsTiruan(200, '{"status":"success"}'))
    assert r["ok"] is True, r
    assert r["kategori"] == "terkirim"
    print("  [ok] WA 200 -> terkirim")


def test_whatsapp_key_salah():
    """401 = API key gateway tidak cocok. Harus terdeteksi, bukan dianggap sukses."""
    r = _kirim("whatsapp", ResponsTiruan(401, '{"error":"Unauthorized: Invalid API Key"}'))
    assert r["ok"] is False, "401 tidak boleh dianggap sukses"
    assert r["status_code"] == 401
    assert "API key" in r["error"], r["error"]
    print("  [ok] WA 401 (key salah) -> terdeteksi")


def test_whatsapp_bot_belum_connect():
    """503 = bot utama belum tersambung ke WhatsApp; alert tidak mungkin sampai."""
    r = _kirim("whatsapp", ResponsTiruan(503, '{"error":"Gateway belum terhubung ke WhatsApp"}'))
    assert r["ok"] is False, "503 tidak boleh dianggap sukses"
    assert r["status_code"] == 503
    assert "belum terhubung" in r["error"], r["error"]
    print("  [ok] WA 503 (bot belum connect) -> terdeteksi")


def test_whatsapp_500():
    r = _kirim("whatsapp", ResponsTiruan(500, '{"error":"boom"}'))
    assert r["ok"] is False and r["status_code"] == 500
    print("  [ok] WA 500 -> terdeteksi")


def test_gateway_mati():
    """Gateway tidak jalan -> kategori jaringan (penyebab tersering)."""
    with patch.object(requests, "post",
                      side_effect=requests.exceptions.ConnectionError("refused")):
        r = main.send_alert_to_user("628123", "whatsapp", "x")
    assert r["ok"] is False
    assert r["kategori"] == "jaringan", r
    assert r["status_code"] is None
    print("  [ok] gateway mati -> kategori jaringan")


def test_telegram_ok_false_dengan_http_200():
    """
    Telegram mengembalikan 200 + {"ok": false} untuk kegagalan logis.
    Status code saja tidak cukup — badan respons wajib dibaca.
    """
    r = _kirim("telegram", ResponsTiruan(200, '{"ok":false,"description":"chat not found"}'))
    assert r["ok"] is False, "200 + ok:false harus dianggap GAGAL"
    assert "chat not found" in r["error"], r["error"]
    print("  [ok] Telegram 200 + ok:false -> terdeteksi")


def test_telegram_sukses():
    r = _kirim("telegram", ResponsTiruan(200, '{"ok":true,"result":{}}'))
    assert r["ok"] is True, r
    print("  [ok] Telegram sukses -> terkirim")


def test_platform_tidak_dikenal():
    r = main.send_alert_to_user("628123", "signal", "x")
    assert r["ok"] is False
    assert r["kategori"] == "konfigurasi"
    print("  [ok] platform tak dikenal -> terdeteksi")


def test_tidak_pernah_melempar():
    """Apa pun yang terjadi, fungsi ini tidak boleh melempar ke pipeline."""
    for exc in (requests.exceptions.Timeout("t"),
                requests.exceptions.ConnectionError("c"),
                requests.exceptions.SSLError("s"),
                ValueError("v")):
        with patch.object(requests, "post", side_effect=exc):
            r = main.send_alert_to_user("628123", "whatsapp", "x")
        assert r["ok"] is False, f"{exc} -> {r}"
    print("  [ok] exception apa pun -> dikembalikan sebagai hasil, bukan dilempar")


def test_all():
    print("=" * 60)
    print("UJI PENGIRIMAN ALERT")
    print("=" * 60)
    test_whatsapp_sukses()
    test_whatsapp_key_salah()
    test_whatsapp_bot_belum_connect()
    test_whatsapp_500()
    test_gateway_mati()
    test_telegram_ok_false_dengan_http_200()
    test_telegram_sukses()
    test_platform_tidak_dikenal()
    test_tidak_pernah_melempar()
    print("=" * 60)
    print("SEMUA UJI LULUS")
    print("=" * 60)


if __name__ == "__main__":
    test_all()
