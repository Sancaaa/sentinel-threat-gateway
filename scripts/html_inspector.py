"""
Pemeriksa lampiran HTML/SVG (docs/RENCANA_PEMINDAI_FILE.md §5.3).

==================== KENAPA INI HARUS ADA ====================

Halaman login palsu sering dikirim sebagai LAMPIRAN `.html`, bukan sebagai
link. Tidak ada domain yang bisa diblokir Safe Browsing, tidak ada URL yang
bisa dicek heuristik — halamannya dibuka langsung dari HP korban, dan kata
sandi yang diketik dikirim ke penipu (sering lewat bot Telegram).

Dulu lampiran HTML tidak diperiksa sama sekali. Di sini isinya dibaca TANPA
dijalankan: form yang meminta kata sandi/PIN/OTP dan ke mana form itu dikirim,
skrip yang disamarkan, redirect otomatis, penyelundupan file lewat JavaScript
(HTML smuggling), dan SVG berisi skrip.
"""
import re
from typing import Any, Dict, List

BATAS_BACA = 5 * 1024 * 1024

# Merek yang paling sering ditiru halaman phishing di Indonesia.
MEREK = ("bca", "bri", "bni", "mandiri", "btn", "cimb", "permata", "danamon", "jenius",
         "dana", "ovo", "gopay", "shopeepay", "linkaja", "whatsapp", "facebook",
         "instagram", "google", "gmail", "microsoft", "outlook", "office 365", "apple",
         "icloud", "bpjs", "djp", "pajak", "pln", "telkomsel", "indihome", "tokopedia",
         "shopee", "lazada", "jne", "j&t", "pos indonesia", "polri", "kemenkes")

_KREDENSIAL = re.compile(r"pass(word)?|sandi|\bpin\b|otp|cvv|kartu|card|mpin|kode.?verifikasi",
                         re.I)
_TELEGRAM = re.compile(r"api\.telegram\.org|\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b")
_TERSAMAR = [
    (re.compile(r"\beval\s*\(", re.I), "eval()"),
    (re.compile(r"\batob\s*\(", re.I), "atob()"),
    (re.compile(r"\bunescape\s*\(", re.I), "unescape()"),
    (re.compile(r"String\.fromCharCode\s*\((?:\s*\d+\s*,){20,}", re.I), "fromCharCode panjang"),
    (re.compile(r"document\.write\s*\(\s*[\"'][^\"']{400,}", re.I), "document.write panjang"),
    (re.compile(r"[A-Za-z0-9+/]{2000,}={0,2}"), "blok base64 sangat panjang"),
]
_SELUNDUP = re.compile(r"new\s+Blob\s*\(|msSaveOrOpenBlob|createObjectURL", re.I)
_UNDUH = re.compile(r"\.download\s*=|download\s*=\s*[\"']", re.I)
_REDIRECT_JS = re.compile(r"(?:window\.|document\.)?location(?:\.href)?\s*=\s*[\"'](https?://[^\"']+)",
                          re.I)
_META_REFRESH_URL = re.compile(r"url\s*=\s*['\"]?\s*(https?://[^'\"\s>]+)", re.I)


def _t(kode, tingkat, penjelasan):
    return {"kode": kode, "tingkat": tingkat, "penjelasan": penjelasan}


def periksa_html(path: str, jenis: str = "html") -> Dict[str, Any]:
    """Kembalikan {"ok", "temuan": [...], "url": [...], "error"}. TIDAK PERNAH melempar."""
    hasil: Dict[str, Any] = {"ok": False, "temuan": [], "url": [], "error": ""}
    try:
        with open(path, "rb") as f:
            mentah = f.read(BATAS_BACA)
        teks = mentah.decode("utf-8", errors="replace")
        from bs4 import BeautifulSoup
        sup = BeautifulSoup(teks, "html.parser")
    except Exception as e:
        hasil["error"] = f"{type(e).__name__}"
        hasil["temuan"].append(_t("HTML_TIDAK_TERBACA", "SUSPICIOUS",
                                  "Halaman HTML tidak bisa dibaca pemindai — jangan dibuka."))
        return hasil
    hasil["ok"] = True
    t, url = hasil["temuan"], hasil["url"]
    skrip = "\n".join(s.get_text() or "" for s in sup.find_all("script"))
    semua_teks = teks  # untuk pola yang bisa muncul di atribut on*=

    # --- SVG berskrip ---
    if jenis == "svg" or sup.find("svg"):
        if sup.find("script") or re.search(r"\son\w+\s*=", teks, re.I):
            t.append(_t("SVG_BERSKRIP", "HIGH",
                        "Gambar SVG ini berisi program (skrip) yang berjalan saat dibuka — "
                        "gambar biasa tidak pernah membutuhkannya."))

    # --- Form kredensial ---
    judul = (sup.title.get_text() if sup.title else "")
    teks_tampil = (judul + " " + sup.get_text(" ", strip=True)[:20000]).lower()
    merek = next((m for m in MEREK if re.search(rf"\b{re.escape(m)}\b", teks_tampil)), None)
    form_kredensial, kirim_luar = False, []
    for form in sup.find_all("form"):
        masukan = form.find_all(["input", "textarea"])
        minta = any((i.get("type") or "").lower() == "password" or any(
            _KREDENSIAL.search(str(i.get(a) or "")) for a in ("name", "id", "placeholder"))
            for i in masukan)
        if not minta:
            continue
        form_kredensial = True
        aksi = (form.get("action") or "").strip()
        if aksi.lower().startswith(("http://", "https://")):
            kirim_luar.append(aksi)
            url.append(aksi)
    # Form kredensial tanpa <form> (input lepas + tombol JS) juga pola umum.
    if not form_kredensial:
        form_kredensial = any((i.get("type") or "").lower() == "password"
                              for i in sup.find_all("input"))

    telegram = bool(_TELEGRAM.search(semua_teks))
    if form_kredensial:
        if telegram:
            t.append(_t("HTML_KIRIM_KE_TELEGRAM", "CRITICAL",
                        "Halaman ini meminta kata sandi/PIN lalu mengirimnya ke bot Telegram "
                        "— ini halaman pencuri data."))
        if merek:
            t.append(_t("HTML_PHISHING_MEREK", "CRITICAL",
                        f"Halaman ini meniru '{merek.upper()}' dan meminta kata sandi/PIN/OTP. "
                        f"Bank dan layanan resmi tidak pernah mengirim halaman login lewat chat."))
        if kirim_luar:
            t.append(_t("HTML_FORM_KREDENSIAL_KE_LUAR", "HIGH",
                        "Halaman ini meminta kata sandi/PIN dan mengirimkannya ke server lain."))
        if not (telegram or merek or kirim_luar):
            t.append(_t("HTML_FORM_KREDENSIAL", "HIGH",
                        "Halaman ini meminta kata sandi/PIN. Halaman login yang dikirim sebagai "
                        "lampiran chat hampir selalu palsu."))
    elif telegram:
        t.append(_t("HTML_KIRIM_KE_TELEGRAM", "HIGH",
                    "Halaman ini berisi alamat bot Telegram — pola umum pengiriman data korban."))

    # --- Skrip tersamar ---
    tanda = [nama for pola, nama in _TERSAMAR if pola.search(skrip or semua_teks)]
    if len(tanda) >= 2 or "blok base64 sangat panjang" in tanda:
        t.append(_t("HTML_SKRIP_TERSAMAR", "HIGH",
                    f"Halaman berisi program yang sengaja disamarkan ({', '.join(tanda[:3])}) "
                    f"supaya isinya tidak terbaca."))

    # --- HTML smuggling: file berbahaya dirakit di browser ---
    if _SELUNDUP.search(semua_teks) and _UNDUH.search(semua_teks):
        t.append(_t("HTML_SELUNDUP_FILE", "HIGH",
                    "Halaman ini merakit dan mengunduh file secara otomatis saat dibuka — "
                    "cara menyelundupkan virus melewati pemeriksaan."))

    # --- Redirect otomatis ---
    tujuan = []
    for meta in sup.find_all("meta"):
        if (meta.get("http-equiv") or "").lower() == "refresh":
            m = _META_REFRESH_URL.search(meta.get("content") or "")
            if m:
                tujuan.append(m.group(1))
    tujuan += _REDIRECT_JS.findall(skrip)
    if tujuan:
        url.extend(tujuan)
        t.append(_t("HTML_REDIRECT_OTOMATIS", "SUSPICIOUS",
                    "Halaman ini langsung membawa Anda ke situs lain saat dibuka."))

    # Link biasa ikut dicek (dibatasi di pipeline).
    for a in sup.find_all("a", href=True):
        if a["href"].lower().startswith(("http://", "https://")):
            url.append(a["href"])
    hasil["url"] = list(dict.fromkeys(url))
    return hasil
