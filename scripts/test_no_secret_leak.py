"""
Uji: API key tidak boleh bocor ke pesan error / trace / LLM.

Kenapa uji ini ada: pesan error dari library HTTP TIDAK netral. `requests`
menyertakan URL lengkap di dalam teks exception-nya, jadi kunci yang dikirim
sebagai query string (`?key=...`) akan ikut tercetak — dan di SENTINEL pesan itu
mengalir ke tiga tempat: dikembalikan sebagai {"error": ...}, dikirim ke LLM
sebagai output tool, dan disimpan di `agent_trace`.

Kebocoran seperti ini tidak terlihat di log dan tidak membuat apa pun gagal.
Satu-satunya cara menangkapnya adalah uji yang sengaja membuat API gagal lalu
memeriksa apakah kuncinya muncul di hasil.

Jalankan: python scripts/test_no_secret_leak.py
"""

import os
import sys
import json
import requests

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dotenv import load_dotenv
load_dotenv()

from scripts import safebrowsing_client
from scripts.hermes_tools import call_tool

# Kunci palsu yang berbentuk sama dengan aslinya. Uji TIDAK memakai kunci
# sungguhan: kalau uji ini gagal, kunci palsu itu yang tercetak di log uji,
# bukan kunci asli.
FAKE_KEY = "AIzaSyFAKEKEYFAKEKEYFAKEKEYFAKEKEY123"


def _response_403(url):
    """Tiruan respons 403 seperti yang dikembalikan Google."""
    r = requests.Response()
    r.status_code = 403
    r.url = url
    r.reason = "Forbidden"
    r._content = b'{"error": {"code": 403}}'
    return r


def test_key_tidak_di_url():
    """Kunci harus lewat header, tidak pernah masuk query string URL."""
    captured = {}

    def fake_post(url, **kwargs):
        captured["url"] = url
        captured["headers"] = kwargs.get("headers", {})
        return _response_403(url)

    old = requests.post
    requests.post = fake_post
    try:
        safebrowsing_client.check_url_safebrowsing("https://contoh.test", api_key=FAKE_KEY)
    finally:
        requests.post = old

    assert FAKE_KEY not in captured["url"], (
        f"Kunci ada di URL: {captured['url']}"
    )
    assert "?" not in captured["url"], (
        f"URL tidak boleh punya query string sama sekali: {captured['url']}"
    )
    assert captured["headers"].get("X-Goog-Api-Key") == FAKE_KEY, (
        f"Kunci harus dikirim lewat header X-Goog-Api-Key, dapat: {captured['headers']}"
    )
    print("  [ok] kunci lewat header, URL bersih tanpa query string")


def test_key_tidak_di_pesan_error():
    """Kegagalan HTTP tidak boleh menghasilkan pesan error berisi kunci."""
    def fake_post(url, **kwargs):
        r = _response_403(url)
        # Tiruan perilaku `requests`: raise_for_status menyusun pesan dari URL.
        r.raise_for_status = lambda: (_ for _ in ()).throw(
            requests.exceptions.HTTPError(
                f"403 Client Error: Forbidden for url: {url}", response=r
            )
        )
        return r

    old = requests.post
    requests.post = fake_post
    try:
        hasil = safebrowsing_client.check_url_safebrowsing("https://contoh.test", api_key=FAKE_KEY)
    finally:
        requests.post = old

    blob = json.dumps(hasil, ensure_ascii=False)
    assert FAKE_KEY not in blob, f"Kunci bocor di hasil: {blob}"
    assert hasil.get("status") == "ERROR"
    # Status HTTP harus tetap dilaporkan meski pesannya dibersihkan.
    assert hasil.get("http_status") == 403, f"http_status hilang: {hasil}"
    print("  [ok] pesan error bersih, http_status tetap terbaca")


def test_key_tidak_sampai_ke_llm():
    """Rantai penuh: hasil tool yang dikirim ke LLM tidak boleh memuat kunci."""
    def fake_post(url, **kwargs):
        r = _response_403(url)
        r.raise_for_status = lambda: (_ for _ in ()).throw(
            requests.exceptions.HTTPError(
                f"403 Client Error: Forbidden for url: {url}", response=r
            )
        )
        return r

    old_post, old_key = requests.post, safebrowsing_client.os.getenv("GOOGLE_SAFEBROWSING_API_KEY")
    requests.post = fake_post
    safebrowsing_client.os.environ["GOOGLE_SAFEBROWSING_API_KEY"] = FAKE_KEY
    try:
        hasil = call_tool("safe_browsing", {"url": "https://contoh.test"})
    finally:
        requests.post = old_post
        if old_key is None:
            safebrowsing_client.os.environ.pop("GOOGLE_SAFEBROWSING_API_KEY", None)
        else:
            safebrowsing_client.os.environ["GOOGLE_SAFEBROWSING_API_KEY"] = old_key

    # Inilah payload yang benar-benar di-json.dumps() ke LLM.
    payload = json.dumps(hasil, ensure_ascii=False)
    assert FAKE_KEY not in payload, f"Kunci terkirim ke LLM: {payload}"
    print("  [ok] payload ke LLM bersih")


def test_tidak_melempar_saat_api_key_kosong():
    """
    Tanpa kunci -> SKIPPED, bukan exception.

    Catatan: mengoper `api_key=""` saja TIDAK cukup — fungsinya memakai
    `api_key or os.getenv(...)`, sehingga string kosong jatuh ke environment
    dan tetap memakai kunci sungguhan. Environment harus dikosongkan juga.
    """
    old = safebrowsing_client.os.environ.pop("GOOGLE_SAFEBROWSING_API_KEY", None)
    try:
        hasil = safebrowsing_client.check_url_safebrowsing("https://contoh.test", api_key="")
    finally:
        if old is not None:
            safebrowsing_client.os.environ["GOOGLE_SAFEBROWSING_API_KEY"] = old

    assert hasil.get("status") == "SKIPPED", hasil
    print("  [ok] tanpa kunci -> SKIPPED, bukan exception")


def test_skipped_dan_error_bukan_clean():
    """
    'Tidak diperiksa' tidak boleh tampil sebagai 'diperiksa dan bersih'.

    Ini kesalahan yang paling berbahaya di seluruh sistem: URL yang tidak
    pernah dicek dilaporkan aman ke client, dan tidak ada satu pun tanda di
    log bahwa ada yang gagal.
    """
    from scripts.ai_hermes import _summarize_tool_result
    from scripts import hermes_tools, safebrowsing_client

    # Simulasi kunci hilang -> check_url_safebrowsing mengembalikan SKIPPED.
    old_env = safebrowsing_client.os.environ.pop("GOOGLE_SAFEBROWSING_API_KEY", None)
    try:
        r = hermes_tools.call_tool("safe_browsing", {"url": "https://contoh.test"})
    finally:
        if old_env is not None:
            safebrowsing_client.os.environ["GOOGLE_SAFEBROWSING_API_KEY"] = old_env

    assert r["ok"] is False, f"SKIPPED harus ok=False, dapat {r}"
    assert r.get("checked") is False
    assert "TIDAK memeriksa" in r["error"], r["error"]

    ringkas = _summarize_tool_result("safe_browsing", r)
    assert "CLEAN" not in ringkas, f"SKIPPED tampil sebagai CLEAN: {ringkas!r}"

    # Kebalikannya: hasil bersih yang sungguhan tetap boleh tampil CLEAN.
    asli = {"ok": True, "checked": True,
            "safe_browsing": {"is_threat": False, "threat_type": "CLEAN"}}
    assert _summarize_tool_result("safe_browsing", asli) == "CLEAN"
    print("  [ok] SKIPPED/ERROR tidak menyamar sebagai CLEAN")


def test_all():
    print("=" * 60)
    print("UJI KEBOCORAN API KEY")
    print("=" * 60)
    test_key_tidak_di_url()
    test_key_tidak_di_pesan_error()
    test_key_tidak_sampai_ke_llm()
    test_tidak_melempar_saat_api_key_kosong()
    test_skipped_dan_error_bukan_clean()
    print("=" * 60)
    print("SEMUA UJI LULUS")
    print("=" * 60)


if __name__ == "__main__":
    test_all()
