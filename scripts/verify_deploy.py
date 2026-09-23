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

    # OSINT: yang penting adalah PENYEDIANYA, bukan berhasil/tidaknya.
    # Kalau jatuh ke 'scraping-html', artinya `ddgs` ada tapi gagal, dan sistem
    # memakai jalur rapuh yang balas HTTP 202 dari IP datacenter. Kalau `ddgs`
    # benar-benar tidak terpasang, pemeriksaan di bagian 1 sudah menangkapnya.
    try:
        r = hermes_tools.call_tool("osint_search", {"query": "phishing domain test"})
        if r.get("ok"):
            penyedia = r.get("penyedia")
            cek("osint_search memakai ddgs", penyedia == "ddgs",
                f"penyedia={penyedia}" + ("" if penyedia == "ddgs"
                                          else " — JATUH KE CADANGAN RAPUH"))
        else:
            cek("osint_search", False, f"semua penyedia gagal: {r.get('error', '')[:120]}")
    except Exception as e:
        cek("osint_search", False, f"{type(e).__name__}: {e}")

    # Safe Browsing: harus benar-benar memeriksa, bukan SKIPPED/ERROR.
    #
    # Dua kasus diuji karena keduanya membuktikan hal berbeda:
    #   google.com   -> membuktikan requestnya diterima (kunci valid, bukan 403)
    #   URL uji Google -> membuktikan JALUR DETEKSINYA hidup, bukan sekadar
    #                     "selalu balas bersih". Tanpa ini, kunci yang salah
    #                     pasang pun akan terlihat "berhasil".
    if not os.environ.get("GOOGLE_SAFEBROWSING_API_KEY"):
        cek("safe_browsing (GOOGLE_SAFEBROWSING_API_KEY kosong)", False,
            "agent TIDAK akan pernah bisa mencapai status MALICIOUS")
    else:
        try:
            r = safebrowsing_client.check_url_safebrowsing("https://www.google.com")
            cek("safe_browsing memeriksa (kunci diterima)", "is_threat" in r,
                r.get("threat_type") or r.get("error", "")[:90])
        except Exception as e:
            cek("safe_browsing memeriksa", False, f"{type(e).__name__}: {e}")

        # URL uji resmi Google: SELALU dilaporkan berbahaya oleh GSB.
        try:
            r = safebrowsing_client.check_url_safebrowsing(
                "http://testsafebrowsing.appspot.com/s/malware.html")
            cek("safe_browsing mendeteksi URL uji Google",
                r.get("is_threat") is True, r.get("threat_type", ""))
        except Exception as e:
            cek("safe_browsing mendeteksi URL uji Google", False,
                f"{type(e).__name__}: {e}")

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
    gagal = [h for h in HASIL if not h[1]]
    print("\n" + "=" * 68)
    if gagal:
        print(f"HASIL: {len(gagal)} dari {len(HASIL)} pemeriksaan GAGAL")
        print("=" * 68)
        print("\nYang perlu diperbaiki:")
        for nama, _, detail in gagal:
            print(f"  - {nama}: {detail}")
        print("\nKalau penanda kode yang gagal, server masih menjalankan kode lama.")
        print("Jalankan: git pull && pip install -r requirements.txt && pm2 restart sentinel-fastapi")
    else:
        print(f"HASIL: SEMUA {len(HASIL)} PEMERIKSAAN LULUS — deploy sudah benar")
        print("=" * 68)
        print("\nLangkah berikutnya: kirim link mencurigakan dari HP, lalu cek log")
        print("dan pastikan muncul '[Lapis 5] Hermes agent menyelidiki...'")
    return 1 if gagal else 0


if __name__ == "__main__":
    sys.exit(main())
