#!/usr/bin/env python3
"""
Verifikasi deploy SENTINEL di server.

Kenapa skrip ini ada: log startup uvicorn IDENTIK antara kode lama dan kode
baru ("Application startup complete" selalu sama). Jadi "server hidup" tidak
membuktikan apa pun soal versi kode. Satu-satunya cara memastikan adalah
memeriksa penanda yang hanya ada di kode baru, plus memastikan dependensi baru
terpasang.

Jalankan DI SERVER, dari direktori sentinel-threat-gateway:

    python scripts/verify_deploy.py

Keluar dengan kode 1 kalau ada yang gagal, supaya bisa dipakai di skrip deploy.
"""

import os
import sys
import importlib

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Muat .env dulu — TANPA ini, semua pemeriksaan API key akan melaporkan
# "tidak diset" padahal .env ada dan benar. `main.py` memanggil load_dotenv()
# saat import; skrip mandiri seperti ini tidak, jadi harus eksplisit.
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    print("  [!] python-dotenv tidak terpasang — pemeriksaan API key dilewati")

# Windows: terminal default memakai cp1252 dan akan MELEMPAR UnicodeEncodeError
# saat mencetak emoji di log. Di Linux (server) ini tidak terjadi — jadi jangan
# salah tafsir kegagalan di sini sebagai bug kode yang akan muncul di server.
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

HASIL = []


def cek(nama, ok, detail=""):
    HASIL.append((nama, ok, detail))
    tanda = "OK  " if ok else "GAGAL"
    print(f"  [{tanda}] {nama}" + (f" — {detail}" if detail else ""))


def lewati(nama, detail=""):
    """
    Mencatat pemeriksaan yang SENGAJA tidak dijalankan. Bukan lulus, bukan
    gagal — dan tidak memblokir deploy.

    Bedanya penting: "dilewati" berarti kita tidak tahu jawabannya. Menghitung
    ini sebagai lulus akan membuat log berbohong, dan itu persis jenis
    kekecewaan yang bikin server menjalankan kode lama tanpa ketahuan.
    """
    HASIL.append((nama, None, detail))
    print(f"  [SKIP ] {nama}" + (f" — {detail}" if detail else ""))


def _di_ci():
    """
    True kalau berjalan di runner CI. GitHub Actions menyetel CI=true.

    Dipakai HANYA untuk memutuskan apakah pembatasan kunci GSB itu wajar.
    Di server/lokal, kunci yang ditolak 403 tetap harus dianggap masalah.
    """
    return os.environ.get("CI", "").lower() in ("1", "true", "yes")


def _gsb(url, modul):
    """
    Membungkus satu pemeriksaan Safe Browsing. Selalu mengembalikan dict —
    tidak pernah melempar, supaya satu kegagalan jaringan tidak menghentikan
    sisa verifikasi.

    `modul` diteruskan sebagai argumen, bukan diambil dari global: modulnya
    diimpor di dalam main(), jadi referensi global akan NameError.
    """
    try:
        return modul.check_url_safebrowsing(url)
    except Exception as e:
        return {"status": "ERROR", "error": f"{type(e).__name__}: {e}"}


def main():
    print("=" * 68)
    print("VERIFIKASI DEPLOY SENTINEL")
    print("=" * 68)

    # --- 1. Dependensi baru -------------------------------------------------
    print("\n1. Dependensi tool agent")
    for modul, paket in [("ddgs", "ddgs"), ("dns.resolver", "dnspython"),
                         ("whois", "python-whois")]:
        try:
            m = importlib.import_module(modul)
            versi = getattr(m, "__version__", "")
            cek(f"import {modul}", True, versi)
        except ImportError:
            cek(f"import {modul}", False,
                f"BELUM TERPASANG — jalankan: pip install -r requirements.txt")

    # --- 2. Penanda kode baru ----------------------------------------------
    # Penanda ini HANYA ada di kode setelah perbaikan. Kalau salah satu hilang,
    # server masih menjalankan kode lama.
    print("\n2. Penanda kode (versi terbaru)")
    try:
        from scripts import ai_hermes, hermes_tools, vt_client, safebrowsing_client
    except Exception as e:
        cek("import modul scripts", False, f"{type(e).__name__}: {e}")
        return selesai()

    cek("ai_hermes.run_hermes_agent (mode agent)", hasattr(ai_hermes, "run_hermes_agent"))
    cek("ai_hermes.AGENT_SYSTEM_PROMPT", hasattr(ai_hermes, "AGENT_SYSTEM_PROMPT"))
    cek("ai_hermes.perform_osint_search_detail (rantai penyedia)",
        hasattr(ai_hermes, "perform_osint_search_detail"))
    cek("ai_hermes._osint_via_ddgs (deteksi 202)",
        hasattr(ai_hermes, "_osint_via_ddgs"))

    tool_names = [s["function"]["name"] for s in hermes_tools.get_tool_schemas()]
    cek("7 tool agent terdaftar", len(tool_names) == 7, ", ".join(tool_names))
    for t in ("whois_lookup", "dns_lookup"):
        cek(f"tool {t} tersedia", t in tool_names)

    # Penanda versi di main.py — inilah yang muncul di log, jadi pastikan
    # nilainya bisa dibaca dari sini juga. Kalau tidak ada, `main.py` di server
    # masih versi lama.
    try:
        import main as modul_main
        cek("main.py punya penanda versi (_KODE_VERSI)",
            bool(getattr(modul_main, "_KODE_VERSI", "")),
            getattr(modul_main, "_KODE_VERSI", "TIDAK ADA — main.py masih versi lama"))
    except Exception as e:
        cek("import main", False, f"{type(e).__name__}: {e}")

    # --- 3. Perilaku, bukan sekadar keberadaan ------------------------------
    print("\n3. Perilaku kode")
    try:
        r = hermes_tools.call_tool("dns_lookup", {"domain": "google.com"})
        cek("dns_lookup google.com", r.get("ok") is True and r.get("punya_mx") is True,
            f"MX={bool(r.get('mx'))}")
    except Exception as e:
        cek("dns_lookup google.com", False, f"{type(e).__name__}: {e}")

    try:
        r = hermes_tools.call_tool("whois_lookup", {"domain": "google.com"})
        cek("whois_lookup google.com", r.get("ok") is True,
            f"umur={r.get('umur_hari')} hari")
    except Exception as e:
        cek("whois_lookup google.com", False, f"{type(e).__name__}: {e}")

    # --- KENAPA osint_search DILEWATI SAAT GAGAL ---
    #
    # Diukur: osint_search gagal ~40% di laptop pengembangan dan ~20% bahkan
    # dengan percobaan ulang 3x. Penyebabnya BUKAN kode: DNS jaringan lokal
    # mengembalikan IP yang salah untuk duckduckgo.com (resolver lokal memberi
    # 202.3.218.137, resolver publik memberi 172.67.190.60/Cloudflare). Tidak
    # ada perubahan kode yang bisa memperbaiki DNS yang di-hijack.
    #
    # Runner GitHub juga memakai IP datacenter, dan DuckDuckGo memang membalas
    # 202 kosong untuk scraper dari IP datacenter — persis masalah yang membuat
    # `ddgs` dipilih sejak awal. Jadi menjadikan ini GAGAL berarti CI merah
    # terus karena sebab di luar kode.
    #
    # TAPI tidak semua kegagalan sama:
    #   - jaringan/DNS/timeout  -> SKIP. Bukan salah kode, tidak bisa diuji
    #                              dari sini. Diuji penuh di server.
    #   - jatuh ke 'scraping-html' -> tetap GAGAL. Ini berarti `ddgs` ADA tapi
    #                              gagal, dan sistem memakai jalur rapuh yang
    #                              balas HTTP 202. Itu regresi nyata.
    #   - tidak ada hasil sama sekali (penyedia None, bukan exception) -> tetap
    #                              GAGAL: itu bug logika, bukan jaringan.
    try:
        r = hermes_tools.call_tool("osint_search", {"query": "phishing domain test"})
        if r.get("ok"):
            penyedia = r.get("penyedia")
            cek("osint_search memakai ddgs", penyedia == "ddgs",
                f"penyedia={penyedia}" + ("" if penyedia == "ddgs"
                                          else " — JATUH KE CADANGAN RAPUH"))
        else:
            pesan_error = str(r.get("error", ""))
            # Tanda-tanda kegagalan jaringan/DNS, bukan bug logika.
            JARINGAN = ("TimeoutError", "ConnectError", "ConnectTimeout",
                        "ReadTimeout", "socket", "os error 10051",
                        "unreachable network", "getaddrinfo",
                        "Temporary failure in name resolution",
                        "Max retries exceeded", "SSLError", "ConnectionError")
            if any(t in pesan_error for t in JARINGAN):
                lewati("osint_search (jaringan/DNS, tidak dapat diuji dari sini)",
                       f"{pesan_error[:100]} — server memakai IP datacenter dan "
                       "DNS-nya bersih; jalankan skrip ini DI SERVER untuk "
                       "mengujinya")
            else:
                cek("osint_search", False,
                    f"semua penyedia gagal: {pesan_error[:120]}")
    except Exception as e:
        pesan_error = f"{type(e).__name__}: {e}"
        JARINGAN = ("TimeoutError", "ConnectError", "ConnectTimeout",
                    "ReadTimeout", "socket", "os error 10051",
                    "unreachable network", "getaddrinfo",
                    "Temporary failure in name resolution",
                    "Max retries exceeded", "SSLError", "ConnectionError")
        if any(t in pesan_error for t in JARINGAN):
            lewati("osint_search (jaringan/DNS, tidak dapat diuji dari sini)",
                   f"{pesan_error[:100]} — diuji penuh di server")
        else:
            cek("osint_search", False, pesan_error)

    # Safe Browsing: harus benar-benar memeriksa, bukan SKIPPED/ERROR.
    #
    # Dua kasus diuji karena keduanya membuktikan hal berbeda:
    #   google.com     -> membuktikan requestnya diterima (kunci valid, bukan 403)
    #   URL uji Google -> membuktikan JALUR DETEKSINYA hidup, bukan sekadar
    #                     "selalu balas bersih". Tanpa ini, kunci yang salah
    #                     pasang pun akan terlihat "berhasil".
    # --- KENAPA SAFE BROWSING DILEWATI DI CI ---
    #
    # Kunci GSB produksi sengaja DIBATASI di Google Cloud Console (HTTP
    # referrer / IP). Pembatasan itu praktik keamanan yang benar: kunci yang
    # bocor jadi tidak bisa dipakai orang lain. Konsekuensinya, kunci yang
    # sama sah-sah saja ditolak 403 dari IP runner GitHub.
    #
    # Menjadikan ini kegagalan CI berarti memaksa menurunkan keamanan kunci
    # demi test — pertukaran yang salah arah. Jadi di CI uji ini DILEWATI,
    # tapi dilaporkan sebagai SKIP, bukan OK: kita jujur bahwa bagian ini
    # belum teruji, bukan mengaku sudah.
    #
    # Di server dan di laptop (kunci tidak dibatasi di sana) uji ini
    # dijalankan penuh — di situlah kunci GSB memang perlu terbukti hidup,
    # karena tanpa kunci yang jalan agent TIDAK akan pernah mencapai
    # status MALICIOUS.
    # Di CI: SELALU dilewati, tidak peduli kuncinya ada atau tidak. Kuncinya
    # dibatasi ke IP/referrer dan IP runner GitHub tidak bisa di-whitelist,
    # jadi mengujinya dari sini tidak akan pernah bisa berhasil.
    key_gsb = os.environ.get("GOOGLE_SAFEBROWSING_API_KEY", "")
    if _di_ci():
        lewati("safe_browsing (tidak dapat diuji dari CI — kunci dibatasi ke IP)",
               "Agent bergantung pada kunci ini untuk mencapai MALICIOUS — "
               "jalankan skrip ini DI SERVER untuk mengujinya")
    elif not key_gsb:
        cek("safe_browsing (GOOGLE_SAFEBROWSING_API_KEY kosong)", False,
            "agent TIDAK akan pernah bisa mencapai status MALICIOUS")
    else:
        r = _gsb("https://www.google.com", safebrowsing_client)

        # Bedakan sebab kegagalan. Menyebut semuanya "kunci tidak valid"
        # menyesatkan: HTTP 403 dari Google paling sering berarti kunci belum
        # diaktifkan untuk Safe Browsing API, kuota hariannya habis, atau
        # kuncinya dibatasi — BUKAN kuncinya salah. Dan 403 memang tidak
        # menyertakan badan penjelasan.
        if "is_threat" in r:
            cek("safe_browsing memeriksa (kunci diterima)", True,
                f"{r.get('threat_type')}")

            r2 = _gsb("http://testsafebrowsing.appspot.com/s/malware.html", safebrowsing_client)
            cek("safe_browsing mendeteksi URL uji Google",
                r2.get("is_threat") is True,
                r2.get("threat_type") or r2.get("error", "TIDAK terdeteksi"))
        else:
            # `http_status` hanya terisi kalau requestnya benar-benar sampai ke
            # Google dan ditolak. Kalau kosong, kegagalannya di sisi kita
            # (jaringan atau kunci tidak terbaca) — dan `status` berisi
            # "ERROR", yang BUKAN kode HTTP. Keduanya mudah tertukar.
            status = r.get("http_status")
            pesan = r.get("error", "")
            if status == 403:
                sebab = ("Kunci DITOLAK Google (403). Kalau kunci ini memang "
                         "dibatasi ke IP/referrer tertentu, ini WAJAR di luar "
                         "jaringan yang diizinkan. Kalau tidak, cek: 'Safe "
                         "Browsing API' enabled, dan kuota harian belum habis.")
            elif status == 429:
                sebab = "Kuota harian Safe Browsing habis (429). Bukan kunci salah."
            elif status == 400:
                sebab = "Permintaan ditolak (400) — biasanya kunci API tidak valid."
            elif status is None:
                sebab = (f"Tidak sampai ke Google: {pesan[:120]} — periksa "
                         "jaringan, atau kunci tidak terbaca")
            else:
                sebab = f"Tidak terduga: {pesan[:120]}"
            cek("safe_browsing memeriksa (kunci diterima)", False,
                f"HTTP {status}: {sebab}")

            cek("safe_browsing mendeteksi URL uji Google", False,
                "dilewati karena kunci belum diterima")

    # Klien VT tidak boleh melempar saat key hilang.
    try:
        simpan = os.environ.pop("VIRUSTOTAL_API_KEY", None)
        try:
            r = vt_client.check_file_hash_vt("a" * 64)
        finally:
            if simpan is not None:
                os.environ["VIRUSTOTAL_API_KEY"] = simpan
        cek("vt_client tidak melempar tanpa key",
            r.get("status") == "SKIPPED" and r.get("checked") is False,
            r.get("status"))
    except Exception as e:
        cek("vt_client tidak melempar tanpa key", False,
            f"MASIH MELEMPAR: {type(e).__name__}: {e}")

    return selesai()


def selesai():
    # `ok is None` berarti DILEWATI — bukan lulus, bukan gagal. Ketiganya
    # dihitung terpisah supaya ringkasannya tidak pernah membulatkan
    # "tidak diuji" menjadi "berhasil".
    gagal = [h for h in HASIL if h[1] is False]
    dilewati = [h for h in HASIL if h[1] is None]
    lulus = [h for h in HASIL if h[1] is True]

    print("\n" + "=" * 68)
    if gagal:
        print(f"HASIL: {len(gagal)} GAGAL, {len(dilewati)} dilewati, "
              f"{len(lulus)} lulus")
        print("=" * 68)
        print("\nYang perlu diperbaiki:")
        for nama, _, detail in gagal:
            print(f"  - {nama}: {detail}")
        print("\nKalau penanda kode yang gagal, server masih menjalankan kode lama.")
        print("Jalankan: git pull && pip install -r requirements.txt && pm2 restart sentinel-fastapi")
    else:
        print(f"HASIL: {len(lulus)} LULUS, {len(dilewati)} dilewati, 0 gagal")
        print("=" * 68)
        if dilewati:
            print("\nDilewati (belum teruji di sini):")
            for nama, _, detail in dilewati:
                print(f"  - {nama}: {detail}")
        print("\nLangkah berikutnya: kirim link mencurigakan dari HP, lalu cek log")
        print("dan pastikan muncul '[Lapis 5] Hermes agent menyelidiki...'")
    return 1 if gagal else 0


if __name__ == "__main__":
    sys.exit(main())
