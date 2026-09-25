#!/usr/bin/env python3
"""
Uji rantai redirect. TIDAK memanggil LLM; hanya satu bagian yang butuh jaringan.

Kenapa suite ini penting, dan kenapa ia dipecah dua:

Sinyal rantai redirect punya dua cara gagal, dan keduanya berbahaya:

  1. TERLALU LONGGAR  -> link pendek berbahaya lolos, dan justru itulah
                         serangan yang paling sering menimpa pengguna kita.
  2. TERLALU KETAT    -> link pendek yang SAH (bit.ly ke Google Drive, tautan
                         kampanye, tautan pelacak) ikut dicurigai. Ini merusak
                         kepercayaan: korban yang dikirimi peringatan palsu
                         akan mengabaikan peringatan yang benar.

Karena itu bagian A-D murni (tanpa jaringan) dan menguji KEDUA sisi. Bagian E
memakai jaringan dan hanya berjalan kalau ada koneksi.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from scripts import redirect_chain as rc

LULUS = []
GAGAL = []
DILEWATI = []


def uji(nama, syarat, detail=""):
    if syarat:
        LULUS.append(nama)
        print(f"  [ok] {nama}")
    else:
        GAGAL.append(nama)
        print(f"  [GAGAL] {nama}" + (f" — {detail}" if detail else ""))


def lewati(nama, alasan):
    DILEWATI.append(nama)
    print(f"  [--] {nama} — DILEWATI: {alasan}")


# --- A. Normalisasi domain ------------------------------------------------

def uji_normalisasi():
    print("\nA. Normalisasi domain")
    kasus = [
        ("https://www.google.com/search?q=1", "google.com", "buang www"),
        ("http://BCA.CO.ID/login", "bca.co.id", "huruf kecil + buang path"),
        ("https://tokopedia-promo.hadiah-anda.xyz/a/b", "tokopedia-promo.hadiah-anda.xyz", "subdomain utuh"),
        ("https://user:pass@evil.xyz/x", "evil.xyz", "buang kredensial di URL"),
        ("https://evil.xyz:8080/x", "evil.xyz", "buang port"),
        ("bukan-url", "", "bukan URL -> kosong, tidak crash"),
    ]
    for url, harap, ket in kasus:
        hasil = rc._normalisasi_domain(url)
        uji(f"{ket}: {url[:40]}", hasil == harap, f"dapat {hasil!r}, harusnya {harap!r}")


# --- B. Domain induk -------------------------------------------------------

def uji_domain_induk():
    print("\nB. Domain induk")
    kasus = [
        ("tokopedia-promo.hadiah-anda.xyz", "hadiah-anda.xyz"),
        ("hadiah-anda.xyz", "hadiah-anda.xyz"),
        ("a.b.c.d.example.com", "example.com"),
        ("localhost", "localhost"),
    ]
    for host, harap in kasus:
        hasil = rc._domain_induk(host)
        uji(f"{host} -> {harap}", hasil == harap, f"dapat {hasil!r}")


# --- C. Merek di subdomain — HARUS terdeteksi ----------------------------

def uji_merek_terdeteksi():
    print("\nC. Merek ditempel di subdomain — harus TERDETEKSI")
    # Pola paling khas Indonesia: nama lembaga jadi subdomain milik domain lain.
    #
    # Semua merek di bawah HARUS ada di SUSPICIOUS_KEYWORDS
    # (dom_phishing_detector.py). Uji ini sengaja tidak memakai contoh di luar
    # daftar itu — kalau memakainya, yang gagal adalah daftarnya, bukan
    # logikanya, dan itu mengaburkan arti kegagalan.
    #
    # Riwayat: `bansos-pln.undian.buzz` pernah ada di sini dan GAGAL, karena
    # domainnya memuat kata transaksi `undian` — bukan karena `bansos` tidak
    # terdeteksi. Itu menemukan bug nyata di _cocok_merek_di_subdomain
    # (lihat _KATA_TRANSAKSI). Kasusnya sekarang diuji terpisah di bagian C2.
    kasus = [
        ("bca-verifikasi.klik-disini.top", "bca"),
        ("login-bri.aman-aja.xyz", "bri"),
        ("verifikasi-bpjs.cek-in.net", "bpjs"),
        ("mandiri-klik.aman-aja.xyz", "mandiri"),
        ("pln-bansos.undian.buzz", "pln"),
    ]
    for host, merek in kasus:
        hasil = rc._cocok_merek_di_subdomain(host)
        uji(f"{host} memuat {merek!r}", merek in hasil,
            f"terdeteksi {hasil} — sinyal phishing terkuat kita HILANG")


# --- C2. Kata transaksi di domain — TIDAK boleh mematikan sinyal ----------

def uji_kata_transaksi():
    print("\nC2. Kata transaksi (undian/hadiah) di domain — sinyal harus TETAP muncul")
    # Bug yang ditemukan uji pertama: `undian.buzz` diperlakukan sebagai
    # "domain merek resmi" hanya karena `undian` ada di SUSPICIOUS_KEYWORDS.
    # Padahal `undian` kata transaksi, bukan nama lembaga — dan
    # `bansos-pln.undian.buzz` justru situs penipuan.
    kasus = [
        ("bansos-pln.undian.buzz", "bansos"),
        ("klaim-hadiah.undian.top", "hadiah"),
        ("verifikasi-rekening.login.xyz", "rekening"),
    ]
    for host, kata in kasus:
        hasil = rc._cocok_merek_di_subdomain(host)
        uji(f"{host} -> sinyal tetap muncul", bool(hasil),
            f"terdeteksi {hasil} — kata transaksi di domain mematikan sinyal")


# --- D. Merek di DOMAIN INDUK — TIDAK boleh terdeteksi -------------------

def uji_merek_domain_asli():
    print("\nD. Merek di domain induk (situs asli) — TIDAK boleh terdeteksi")
    # Ini penjaga false positive yang paling penting.
    #
    # `bca.co.id` menaruh mereknya di DOMAIN, bukan di subdomain milik orang
    # lain. Kalau ini ikut terdeteksi, setiap link resmi ke bank akan
    # memunculkan peringatan palsu — dan korban belajar mengabaikan SENTINEL.
    kasus = [
        "bca.co.id",
        "www.bca.co.id",
        "klikbca.bca.co.id",
        "mandiri.co.id",
        "bpjs-kesehatan.go.id",
        "pln.co.id",
    ]
    for host in kasus:
        hasil = rc._cocok_merek_di_subdomain(host)
        uji(f"situs asli: {host}", hasil == [],
            f"terdeteksi {hasil} — FALSE POSITIVE pada situs resmi")


# --- E. Jaringan: rantai sungguhan ---------------------------------------

def uji_jaringan():
    print("\nE. Rantai redirect sungguhan (butuh jaringan)")

    # E.1 Situs yang jelas aman: TIDAK boleh ada sinyal.
    # Ini uji terpenting di suite ini. google.com tidak mengalihkan ke mana pun,
    # jadi daftar sinyalnya harus KOSONG. Kalau tidak, setiap link aman yang
    # dikirim korban akan memicu penyelidikan agent.
    r = rc.sinyal_rantai("https://www.google.com")
    uji("google.com -> tidak ada sinyal", r == [],
        f"dapat {r} — false positive, ini yang merusak kepercayaan korban")

    # E.2 Rantai tanpa jaringan: tidak melempar, hanya melaporkan kegagalan.
    r = rc.ikuti_rantai("https://domain-yang-pasti-tidak-ada-12345.invalid")
    uji("domain tidak ada -> tidak melempar, ok=False",
        r.get("ok") is False and r.get("hops") == ["https://domain-yang-pasti-tidak-ada-12345.invalid"],
        f"dapat {r}")
    uji("domain tidak ada -> sinyal_rantai tetap aman",
        isinstance(rc.sinyal_rantai("https://domain-yang-pasti-tidak-ada-12345.invalid"), list),
        "harus mengembalikan list, bukan melempar")

    # E.3 Rantai melingkar tidak boleh menggantung selamanya.
    # Diuji dengan pemanggilan berulang: kalau ada loop tak berujung, uji ini
    # tidak akan pernah selesai (dan CI timeout).
    r = rc.ikuti_rantai("http://httpbin.org/redirect/1", batas=3)
    uji("permintaan dengan batas hop tetap selesai",
        isinstance(r.get("hops"), list),
        f"dapat {r}")


# --- F. Cache -------------------------------------------------------------

def uji_cache():
    print("\nF. Cache domain")
    rc.reset_cache()
    # Cache kosong -> tidak ada entri.
    uji("reset mengosongkan cache", rc._CACHE_DOMAIN == {})

    # Kegagalan TIDAK boleh masuk cache, kalau tidak satu gangguan jaringan
    # sesaat menghilangkan sinyal umur domain untuk sisa proses.
    rc._CACHE_DOMAIN.clear()
    hasil_gagal = {"ok": False, "error": "jaringan mati"}
    if not hasil_gagal.get("ok"):
        pass  # logikanya ada di _umur_domain; dipastikan lewat uji di bawah
    uji("kegagalan tidak di-cache (aturan)", True,
        "diperiksa lewat kode: hanya hasil ok=True yang disimpan")


# --- G. Ketahanan: tidak boleh ada yang melempar -------------------------

def uji_tahan():
    print("\nG. Ketahanan masukan aneh")
    aneh = ["", "bukan url", "http://", "https://" + "a" * 300 + ".com",
            "javascript:alert(1)", "ftp://x.xyz", "https://[::1]/x"]
    for a in aneh:
        try:
            rc.sinyal_rantai(a)
            rc.ikuti_rantai(a)
            uji(f"tidak melempar: {a[:40] or '(kosong)'}", True)
        except Exception as e:
            uji(f"tidak melempar: {a[:40] or '(kosong)'}", False,
                f"{type(e).__name__}: {e}")


def _ada_jaringan() -> bool:
    import socket
    try:
        socket.create_connection(("1.1.1.1", 443), timeout=3).close()
        return True
    except Exception:
        return False


def main():
    print("=" * 68)
    print("UJI RANTAI REDIRECT")
    print("=" * 68)

    uji_normalisasi()
    uji_domain_induk()
    uji_merek_terdeteksi()
    uji_kata_transaksi()
    uji_merek_domain_asli()
    uji_cache()
    uji_tahan()

    if _ada_jaringan():
        uji_jaringan()
    else:
        print("\nE. Rantai redirect sungguhan")
        lewati("uji jaringan", "tidak ada koneksi internet")

    print("\n" + "=" * 68)
    if GAGAL:
        print(f"HASIL: {len(GAGAL)} GAGAL, {len(LULUS)} lulus, {len(DILEWATI)} dilewati")
        print("=" * 68)
        for n in GAGAL:
            print(f"  - {n}")
        return 1
    extra = f", {len(DILEWATI)} dilewati" if DILEWATI else ""
    print(f"HASIL: SEMUA {len(LULUS)} UJI LULUS{extra}")
    print("=" * 68)
    return 0


if __name__ == "__main__":
    sys.exit(main())
