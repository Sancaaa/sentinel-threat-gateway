#!/usr/bin/env python3
"""
Penganalisis rantai redirect untuk SENTINEL Threat Gateway.

Kenapa modul ini ada
--------------------

Serangan paling umum ke pengguna non-teknis (orang tua, guru, murid) berbentuk
link pendek yang menyembunyikan tujuan sebenarnya:

    bit.ly/aB3  ->  s.id/xyz  ->  tokopedia-promo.hadiah-anda.xyz
       aman           aman           baru 3 hari, TLD murah

Korban mengklik yang pertama. Kalau SENTINEL hanya menilai URL yang terlihat,
ia tidak pernah melihat domain sebenarnya — dan justru domain itulah yang
membawa seluruh buktinya.

Modul ini mengikuti rantainya dan mengumpulkan SINYAL. Ia SENGAJA tidak
memvonis: tidak ada satu pun field `is_malicious` di sini. Semua hasilnya
dikembalikan sebagai sinyal lemah, dan keputusan akhirnya ada di Hermes
(lihat `_weak_signals` di main.py). Itu mematuhi batas kewenangan yang sudah
ditetapkan: agent hanya boleh menaikkan status ke SUSPICIOUS.

Keputusan desain: hanya HOP PERTAMA dan TERAKHIR yang dinilai
------------------------------------------------------------

Hop di tengah hampir selalu perantara redirector (bit.ly -> s.id) yang tidak
memberi bukti apa pun, tapi tiap hop berarti satu panggilan heuristik + DNS.
Menilai semuanya membuat demo menggantung tanpa manfaat yang sepadan.

Yang penting bagi korban ada di dua ujung: apa yang ia klik, dan di mana ia
mendarat.
"""

import datetime
import socket
from typing import Any, Dict, List
from urllib.parse import urlparse

import requests

# Batas lompatan. Rantai lebih panjang dari ini hampir selalu obfuscation —
# dan itu sendiri sudah jadi sinyal.
BATAS_HOP = 5

# Timeout per permintaan. Sama dengan analyze_url_heuristics supaya anggaran
# waktu pipeline tidak berubah.
TIMEOUT_DETIK = 4

# Rantai lebih panjang dari ini mencurigakan. Dua-tiga lompatan itu normal
# (link pendek, pelacak kampanye); di atas itu tidak ada alasan wajar.
HOP_MENCURIGAKAN = 3

# TLD murah yang paling sering dipakai kampanye phishing. Melengkapi daftar di
# dom_phishing_detector, bukan menggantikannya.
TLD_MURAH = [
    ".xyz", ".top", ".cfd", ".icu", ".click", ".live", ".buzz",
    ".rest", ".monster", ".quest", ".bar", ".sbs", ".cyou",
]

# Kata yang BUKAN nama lembaga, melainkan kata transaksi/ajakan.
#
# ⚠️  Kenapa daftar ini harus ada.
#
# `SUSPICIOUS_KEYWORDS` di dom_phishing_detector mencampur dua jenis kata:
#
#   MEREK      : bca, bri, mandiri, bni, bpjs, pln, telkomsel
#   TRANSAKSI  : login, verifikasi, rekening, hadiah, undian, bansos
#
# Keduanya berguna saat mencari kata mencurigakan di URL. Tapi untuk
# "apakah merek ditempel di subdomain", hanya MEREK yang bisa dipakai.
#
# Alasannya: menemukan merek di label DOMAIN berarti ini situs resmi merek itu
# (`bca.co.id`). Tapi menemukan kata transaksi di label domain tidak berarti
# apa-apa:
#
#   bansos-pln.undian.buzz   -> domain "undian.buzz"
#   hadiah.klaim-menang.xyz  -> domain "klaim-menang.xyz"
#
# Keduanya justru situs penipuan. Versi pertama fungsi ini menolak keduanya
# sebagai "situs merek asli" hanya karena kata `undian` ada di domain — jadi
# sinyal paling kuat kita hilang tepat pada kasus yang paling khas.
#
# Uji menemukan ini. Jangan gabungkan kedua jenis kata itu kembali.
_KATA_TRANSAKSI = {
    "login", "verifikasi", "rekening", "hadiah", "undian", "bansos",
}

# Sufiks dua label yang lazim di Indonesia, tempat merek boleh berada.
#
# Daftar ini menentukan batas antara "merek di domain" (asli) dan "merek di
# subdomain" (palsu). Salah di sini berarti peringatan palsu pada situs resmi,
# jadi lebih baik TERLALU SEDIKIT daripada terlalu banyak: sufiks yang tidak
# ada di sini membuat mereknya dinilai berada di subdomain, dan itu memicu
# peringatan palsu.
#
# Cakupan: institusi Indonesia (co.id, go.id, ac.id, or.id, web.id, sch.id,
# my.id, desa.id, ponpes.id, net.id, biz.id) + internasional yang sering
# dipakai lembaga resmi (com.au, co.uk, com.my, com.sg, ac.uk).
_SUFIKS_DUA_LABEL = {
    "co.id", "go.id", "ac.id", "or.id", "web.id", "sch.id", "my.id",
    "desa.id", "ponpes.id", "net.id", "biz.id",
    "com.au", "co.uk", "com.my", "com.sg", "ac.uk",
}

# User-Agent biasa. Beberapa redirector (dan hampir semua halaman phishing)
# menolak permintaan yang jelas berasal dari skrip.
_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0 Safari/537.36"
)


# Cache umur domain PER PROSES.
#
# whois adalah panggilan jaringan, dan satu pesan bisa memuat beberapa URL dari
# domain yang sama. Tanpa cache, lima link dari domain yang sama berarti lima
# panggilan whois — lambat, dan berisiko dibatasi registry.
#
# Nilainya adalah hasil yang sudah dinormalisasi, BUKAN objek whois mentah.
_CACHE_DOMAIN: Dict[str, Dict[str, Any]] = {}


def _normalisasi_domain(url: str) -> str:
    """Ambil host tanpa www. Mengembalikan '' kalau URL tidak bisa diurai."""
    try:
        host = urlparse(url).netloc.lower()
        # Buang port dan kredensial bila ada.
        host = host.split("@")[-1].split(":")[0]
        return host[4:] if host.startswith("www.") else host
    except Exception:
        return ""


def _domain_induk(host: str) -> str:
    """
    Ambil domain induk dari host.

    `tokopedia-promo.hadiah-anda.xyz` -> `hadiah-anda.xyz`

    Sengaja TIDAK memakai daftar public-suffix penuh: untuk keperluan sinyal
    phishing, dua label terakhir sudah cukup dan tidak butuh dependensi
    tambahan. Keterbatasan yang disadari: untuk domain seperti `co.id` atau
    `ac.uk` hasilnya kurang tepat. Itu tidak fatal di sini karena hasilnya
    hanya dipakai untuk whois dan pencocokan merek — bukan untuk keputusan.
    """
    bagian = [b for b in host.split(".") if b]
    if len(bagian) < 2:
        return host
    return ".".join(bagian[-2:])


def _public_suffix(host: str) -> str:
    """
    Bagian "induk sebenarnya" dari sebuah host, tempat merek HANYA boleh berada
    kalau situs itu asli.

    Untuk `bca.co.id` hasilnya `co.id`, sehingga `bca` dianggap berada di
    domain (asli). Untuk `tokopedia-promo.hadiah-anda.xyz` hasilnya `xyz`,
    sehingga `tokopedia` jelas berada di subdomain (palsu).

    ⚠️  Ini DAFTAR TERBATAS, bukan Public Suffix List penuh.

    Versi pertama fungsi ini memakai "dua label terakhir" sebagai perkiraan, dan
    uji langsung menemukan akibatnya: `bca.co.id` dianggap berdomain `co.id`,
    sehingga `bca` dinilai berada di SUBDOMAIN — dan setiap link resmi ke bank
    menghasilkan peringatan palsu. Itu cara tercepat membuat korban berhenti
    mempercayai SENTINEL.

    Jadi sekarang daftar sufiks Indonesia yang lazim ditulis eksplisit. Kalau
    ada sufiks baru yang sering muncul, TAMBAHKAN DI SINI — jangan kembali ke
    pendekatan "dua label terakhir".
    """
    bagian = [b for b in host.lower().split(".") if b]
    if len(bagian) < 2:
        return host.lower()

    dua_terakhir = ".".join(bagian[-2:])
    if dua_terakhir in _SUFIKS_DUA_LABEL:
        return dua_terakhir
    return bagian[-1]


def _cocok_merek_di_subdomain(host: str) -> List[str]:
    """
    Cari merek terkenal yang ditempel di SUBDOMAIN, bukan di domain.

    Ini pola phishing yang sangat khas Indonesia:

        tokopedia-promo.hadiah-anda.xyz     <- "tokopedia" di subdomain
        bca-verifikasi.klik-disini.top      <- "bca" di subdomain
        login-bri.aman-aja.xyz              <- "bri" di subdomain

    Domain asli tidak pernah begitu: `bca.co.id` menaruh mereknya sebagai
    label PERTAMA dari domain, bukan sebagai subdomain milik orang lain. Jadi
    menemukan merek di subdomain sambil domain induknya bukan milik merek itu
    adalah bukti kuat.
    """
    # Impor di dalam fungsi, dan dengan fallback dua bentuk.
    #
    # `from scripts.x import y` benar saat modul ini diimpor dari main.py
    # (root proyek ada di sys.path), tapi GAGAL saat berkas ini dijalankan
    # langsung (`python scripts/redirect_chain.py`) — dan itu cara paling
    # mudah menguji modul ini. Kegagalannya sempat menyembunyikan sinyal umur
    # domain tanpa terlihat, karena semuanya dibungkus try/except.
    try:
        from scripts.dom_phishing_detector import SUSPICIOUS_KEYWORDS
    except ModuleNotFoundError:
        from dom_phishing_detector import SUSPICIOUS_KEYWORDS

    h = host.lower()
    suffix = _public_suffix(h)

    # Pisahkan bagian yang boleh memuat merek (domain) dari subdomain.
    #
    # `tokopedia-promo.hadiah-anda.xyz` -> domain "hadiah-anda.xyz",
    #                                      subdomain "tokopedia-promo"
    sisa = h[: -(len(suffix) + 1)] if h.endswith("." + suffix) else h
    label_sisa = [b for b in sisa.split(".") if b]
    if not label_sisa:
        return []

    # Label terakhir dari sisa = domain, sisanya = subdomain.
    domain = label_sisa[-1]
    subdomain = label_sisa[:-1]

    # Hanya kata MEREK yang boleh mematikan sinyal ini — lihat _KATA_TRANSAKSI.
    #
    # Menemukan merek di label domain berarti ini situs resmi merek itu
    # (`bca.co.id`). Menemukan kata seperti `undian` di label domain tidak
    # membuktikan apa pun, dan memperlakukannya sama membuat `undian.buzz`
    # lolos sebagai "situs undian resmi".
    if any(k in domain for k in SUSPICIOUS_KEYWORDS if k not in _KATA_TRANSAKSI):
        return []

    # Kalau tidak ada subdomain sama sekali, tidak ada yang bisa ditempel.
    if not subdomain:
        return []

    ditemukan = []
    for label in subdomain:
        for k in SUSPICIOUS_KEYWORDS:
            # Cocokkan sebagai potongan label: "tokopedia-promo" memuat
            # "tokopedia"; "promo" sendirian tidak.
            if k in label:
                ditemukan.append(k)
    return sorted(set(ditemukan))


def _resolusi_gagal(host: str) -> bool:
    """
    Benar kalau host TIDAK bisa diresolusi sama sekali.

    Domain phishing sering sudah diambil alih otoritas sehingga tidak punya
    DNS sama sekali. Tapi ini juga bisa berarti jaringan kita yang bermasalah,
    jadi uji pemanggil wajib memeriksa askesuksesan permintaan HTTP lebih dulu
    (lihat `analisis_rantai`): kalau HTTP-nya berhasil, DNS jelas bekerja.
    """
    try:
        socket.getaddrinfo(host, None)
        return False
    except Exception:
        return True


def _umur_domain(host: str) -> Dict[str, Any]:
    """
    Umur domain lewat whois, dengan cache per proses.

    Memakai ulang `tool_whois_lookup` dari hermes_tools — bukan menulis baru —
    supaya penanganan kasus sulit yang sudah ada di sana ikut terbawa:
    python-whois yang mengembalikan LIST tanggal, registry .xyz/.top yang
    sering tidak membalas, dan tanggal di masa depan.

    TIDAK PERNAH melempar. Kegagalan dikembalikan sebagai dict dengan
    `ok: False`, dan pemanggil cukup melewati sinyalnya — bukan menggagalkan
    analisis.
    """
    induk = _domain_induk(host)
    if not induk or "." not in induk:
        return {"ok": False, "error": "domain induk tidak valid"}

    if induk in _CACHE_DOMAIN:
        hasil = dict(_CACHE_DOMAIN[induk])
        hasil["dari_cache"] = True
        return hasil

    try:
        # Fallback yang sama seperti di _cocok_merek_di_subdomain: modul ini
        # harus bisa dijalankan langsung untuk diuji.
        try:
            from scripts.hermes_tools import tool_whois_lookup
        except ModuleNotFoundError:
            from hermes_tools import tool_whois_lookup

        hasil = tool_whois_lookup(induk)
    except Exception as e:
        hasil = {"ok": False, "error": f"{type(e).__name__}: {str(e)[:150]}"}

    # Hanya cache hasil yang BERHASIL. Kalau kegagalan ikut di-cache, satu
    # gangguan jaringan sesaat akan membuat domain itu dianggap "tidak
    # diketahui" selama sisa proses — dan sinyal umur domain hilang untuk
    # semua URL berikutnya dari domain yang sama.
    if hasil.get("ok"):
        _CACHE_DOMAIN[induk] = dict(hasil)

    return hasil


def ikuti_rantai(url: str, batas: int = BATAS_HOP) -> Dict[str, Any]:
    """
    Ikuti rantai redirect dan kembalikan seluruh hop yang dilalui.

    Mengembalikan dict dengan `hops` (daftar URL, termasuk URL awal) dan flag
    `dipotong` kalau rantainya lebih panjang dari batas. Tidak pernah melempar.
    """
    hops = [url]
    try:
        # `allow_redirects=False` + loop manual, BUKAN `allow_redirects=True`.
        #
        # Dengan True, requests mengikuti rantai sendiri dan hanya memberi URL
        # akhir — hop di tengah hilang, dan kita tidak bisa membedakan "tidak
        # ada redirect" dari "redirect panjang yang dipotong diam-diam".
        sekarang = url
        for _ in range(batas):
            r = requests.get(
                sekarang,
                timeout=TIMEOUT_DETIK,
                allow_redirects=False,
                headers={"User-Agent": _UA},
                stream=True,  # jangan unduh body; kita hanya butuh header
            )

            # Tutup koneksi segera. Tanpa ini, koneksi menggantung sampai GC
            # dan beberapa URL berturut-turut bisa menghabiskan socket.
            try:
                r.close()
            except Exception:
                pass

            if r.status_code not in (301, 302, 303, 307, 308):
                break

            lokasi = r.headers.get("Location")
            if not lokasi:
                break

            # Location bisa relatif. Gabungkan terhadap URL saat ini.
            from urllib.parse import urljoin

            berikutnya = urljoin(sekarang, lokasi.strip())
            if berikutnya in hops:
                # Rantai melingkar. Berhenti — ini sendiri sinyal, dan tanpa
                # pemeriksaan ini loop-nya tidak pernah selesai.
                hops.append(berikutnya)
                break

            hops.append(berikutnya)
            sekarang = berikutnya

        return {
            "ok": True,
            "hops": hops,
            "jumlah_hop": len(hops) - 1,
            # Terpotong kalau kita berhenti karena batas, bukan karena rantai
            # selesai: hop terakhir masih berupa redirect.
            "dipotong": len(hops) - 1 >= batas,
            "final": hops[-1],
        }
    except Exception as e:
        # Kegagalan jaringan BUKAN kegagalan analisis. Kembalikan URL awal
        # sebagai satu-satunya hop supaya pemanggil tetap bisa menilai URL itu.
        return {
            "ok": False,
            "error": f"{type(e).__name__}: {str(e)[:150]}",
            "hops": [url],
            "jumlah_hop": 0,
            "dipotong": False,
            "final": url,
        }


def sinyal_rantai(url: str) -> List[str]:
    """
    Kumpulkan sinyal dari rantai redirect sebuah URL.

    Mengembalikan daftar kalimat siap-tampil (Bahasa Indonesia). Daftar KOSONG
    berarti tidak ada yang mencurigakan. Tidak pernah melempar.

    Fungsi ini SENGAJA tidak mengembalikan vonis apa pun — hanya sinyal.
    """
    return analisis_rantai(url)["sinyal"]


def analisis_rantai(url: str) -> Dict[str, Any]:
    """
    Sinyal rantai redirect BESERTA fakta yang dipakai untuk menilainya:

        {"sinyal": [...], "diperiksa": bool, "jumlah_hop": int,
         "domain_akhir": str, "umur_hari": int | None}

    Fakta dipakai main.py untuk menjelaskan ke user APA yang sudah dicek
    ("langsung menuju X", "domain terdaftar 12 tahun"), bukan hanya yang
    janggal. `umur_hari` None berarti umur tidak diketahui — BUKAN domain lama.
    Tidak pernah melempar.
    """
    sinyal: List[str] = []
    fakta: Dict[str, Any] = {"sinyal": sinyal, "diperiksa": False, "jumlah_hop": 0,
                             "domain_akhir": "", "umur_hari": None}
    try:
        rantai = ikuti_rantai(url)
        hops = rantai.get("hops") or [url]

        # --- Hanya ujung-ujungnya yang dinilai (keputusan desain modul ini) ---
        ujung_pertama = hops[0]
        ujung_akhir = hops[-1]
        host_pertama = _normalisasi_domain(ujung_pertama)
        host_akhir = _normalisasi_domain(ujung_akhir)
        fakta.update(diperiksa=bool(rantai.get("ok")),
                     jumlah_hop=rantai.get("jumlah_hop", 0), domain_akhir=host_akhir)

        # --- Sinyal 1: panjang rantai ---
        if rantai.get("jumlah_hop", 0) > HOP_MENCURIGAKAN:
            sinyal.append(
                f"Link melewati {rantai['jumlah_hop']} pengalihan sebelum "
                f"sampai tujuan — jumlahnya tidak wajar"
            )
        if rantai.get("dipotong"):
            sinyal.append(
                f"Rantai pengalihan lebih dari {BATAS_HOP} lompatan dan "
                f"sengaja dipotong — pola ini dipakai untuk menyembunyikan tujuan"
            )

        # --- Sinyal 2: pindah domain ---
        #
        # Link pendek (bit.ly, s.id) memang selalu pindah domain, dan itu
        # wajar. Jadi sinyal ini hanya berbobot kalau dikombinasikan dengan
        # sinyal lain — karena itu kalimatnya menyebut fakta, bukan tuduhan.
        if host_pertama and host_akhir and host_pertama != host_akhir:
            sinyal.append(
                f"Tujuan sebenarnya berbeda dari link yang terlihat "
                f"({host_pertama} -> {host_akhir})"
            )

        # --- Sinyal 3 & 4: dinilai pada domain TUJUAN AKHIR ---
        #
        # Di sinilah buktinya biasanya berada. Domain perantara (bit.ly) tidak
        # pernah memberi petunjuk apa pun.
        if host_akhir:
            for tld in TLD_MURAH:
                if host_akhir.endswith(tld):
                    sinyal.append(
                        f"Domain tujuan memakai akhiran {tld} yang murah dan "
                        f"sering dipakai kampanye penipuan"
                    )
                    break

            merek = _cocok_merek_di_subdomain(host_akhir)
            if merek:
                sinyal.append(
                    f"Nama lembaga ({', '.join(merek)}) ditempel di subdomain "
                    f"milik domain lain — cara khas memalsukan halaman resmi"
                )

            # --- Sinyal 5: umur domain ---
            #
            # Hanya diperiksa kalau HTTP-nya berhasil. Kalau permintaan gagal
            # karena jaringan KITA yang bermasalah, DNS juga akan gagal dan
            # kita akan salah menyimpulkan "domain tidak ada".
            if rantai.get("ok"):
                umur = _umur_domain(host_akhir)
                # Tanggal di masa depan = data registry rusak; jangan dipakai.
                if umur.get("ok") and isinstance(umur.get("umur_hari"), int) \
                        and umur["umur_hari"] >= 0:
                    fakta["umur_hari"] = umur["umur_hari"]
                if umur.get("ok") and umur.get("domain_baru"):
                    sinyal.append(
                        f"Domain tujuan baru didaftarkan "
                        f"({umur.get('umur_hari')} hari lalu)"
                    )

        return fakta
    except Exception as e:
        # Analisis sinyal TIDAK BOLEH menggagalkan pipeline. Kalau ada yang
        # tidak terduga, lewati saja sinyalnya.
        print(f"    [!] Analisis rantai redirect dilewati: {type(e).__name__}: {e}")
        return fakta


def reset_cache() -> None:
    """Kosongkan cache domain. Dipakai uji supaya tiap kasus berdiri sendiri."""
    _CACHE_DOMAIN.clear()


if __name__ == "__main__":
    import sys

    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    for u in sys.argv[1:]:
        print(f"\n=== {u} ===")
        r = ikuti_rantai(u)
        print(f"  hop: {r.get('jumlah_hop')} | dipotong: {r.get('dipotong')}")
        for i, h in enumerate(r.get("hops", [])):
            tanda = "awal" if i == 0 else ("akhir" if i == len(r["hops"]) - 1 else "tengah")
            print(f"    [{i}] ({tanda}) {h}")
        s = sinyal_rantai(u)
        if s:
            print("  SINYAL:")
            for x in s:
                print(f"    - {x}")
        else:
            print("  (tidak ada sinyal)")
