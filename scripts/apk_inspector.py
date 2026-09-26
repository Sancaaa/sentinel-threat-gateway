"""
Pembongkar APK: membaca isi aplikasi Android TANPA menjalankannya.

==================== KENAPA INI HARUS ADA ====================

Dulu APK hanya dicek hash-nya ke VirusTotal — artinya hanya malware yang SUDAH
terkenal yang tertangkap. Modus paling umum di Indonesia ("Undangan
Pernikahan.apk", "Surat Tilang.apk", "Cek Resi.apk") justru APK baru yang dibuat
ulang tiap kampanye: hash-nya belum pernah dilihat siapa pun.

APK adalah ZIP. Di dalamnya ada `AndroidManifest.xml` (biner, format AXML) yang
menyatakan IZIN dan KOMPONEN aplikasi, dan `classes*.dex` berisi kode. Keduanya
bisa dibaca tanpa menjalankan apa pun, dalam hitungan detik, tanpa kuota:

  - Pencuri OTP klasik: izin baca/terima SMS + kirim ke bot Telegram.
  - Trojan perbankan: Accessibility Service (membaca & mengendalikan layar)
    + overlay (tampilan login palsu di atas aplikasi bank).
  - Bersembunyi: tidak punya ikon di launcher setelah diinstal.

==================== KENAPA PARSER AXML DITULIS SENDIRI ====================

androguard 4.x menarik frida, matplotlib, ipython, dll. — terlalu berat untuk
server. Yang lebih penting: penulis malware SENGAJA merusak manifest (ukuran
chunk palsu, offset string di luar batas) supaya parser umum crash dan
aplikasinya lolos. Parser di sini membatasi setiap pembacaan, dan kalau
strukturnya rusak, izin tetap dicari langsung dari string mentahnya.
Manifest yang tidak bisa dibaca sama sekali dilaporkan sebagai temuan
("tidak bisa diperiksa"), bukan sebagai APK bersih.

Batas yang jujur: APK yang kodenya dienkripsi (packer) atau yang mengunduh kode
jahatnya setelah terinstal tidak bisa dinilai lengkap dari luar. Packer yang
dikenal dilaporkan sebagai temuan tersendiri.
"""
import re
import struct
import zipfile
from typing import Any, Dict, List, Optional

# ─── Parser AXML ──────────────────────────────────────────────────────────

_RES_STRING_POOL = 0x0001
_RES_XML = 0x0003
_RES_XML_START_NS = 0x0100
_RES_XML_END_NS = 0x0101
_RES_XML_START_ELEMENT = 0x0102
_RES_XML_END_ELEMENT = 0x0103
_RES_XML_RESOURCE_MAP = 0x0180
_TIDAK_ADA = 0xFFFFFFFF

# ID resource atribut android:* — dipakai kalau nama atribut dikosongkan
# (teknik obfuscation: nama di string pool dihapus, hanya ID yang tersisa).
_ATRIBUT_ANDROID = {
    0x01010001: "label", 0x01010002: "icon", 0x01010003: "name",
    0x01010006: "permission", 0x01010010: "exported", 0x0101000E: "enabled",
}


class AxmlRusak(Exception):
    pass


def _u16(b, o):
    if o + 2 > len(b):
        raise AxmlRusak(f"baca u16 di luar batas ({o})")
    return struct.unpack_from("<H", b, o)[0]


def _u32(b, o):
    if o + 4 > len(b):
        raise AxmlRusak(f"baca u32 di luar batas ({o})")
    return struct.unpack_from("<I", b, o)[0]


def _baca_string_pool(b: bytes, awal: int, ukuran: int) -> List[str]:
    jumlah = _u32(b, awal + 8)
    flags = _u32(b, awal + 16)
    mulai_str = _u32(b, awal + 20)
    if jumlah > 200_000:
        raise AxmlRusak("jumlah string tidak masuk akal")
    utf8 = bool(flags & 0x100)
    hasil = []
    for i in range(jumlah):
        off = awal + mulai_str + _u32(b, awal + 28 + 4 * i)
        try:
            if utf8:
                n = b[off]
                off += 2 if n & 0x80 else 1           # panjang karakter
                nb = b[off]
                if nb & 0x80:
                    nb = ((nb & 0x7F) << 8) | b[off + 1]
                    off += 2
                else:
                    off += 1
                hasil.append(b[off:off + nb].decode("utf-8", errors="replace"))
            else:
                n = _u16(b, off)
                off += 2
                if n & 0x8000:
                    n = ((n & 0x7FFF) << 16) | _u16(b, off)
                    off += 2
                hasil.append(b[off:off + 2 * n].decode("utf-16-le", errors="replace"))
        except (IndexError, AxmlRusak):
            hasil.append("")  # satu string rusak tidak menggugurkan sisanya
    return hasil


def parse_axml(b: bytes) -> Dict[str, Any]:
    """
    Kembalikan pohon elemen: {"tag", "attrs": {nama: nilai}, "anak": [...]}
    Melempar AxmlRusak kalau strukturnya tidak bisa dibaca.
    """
    if len(b) < 8 or _u16(b, 0) != _RES_XML:
        raise AxmlRusak("bukan AXML")
    strings: List[str] = []
    res_ids: List[int] = []
    akar = {"tag": "#dokumen", "attrs": {}, "anak": []}
    tumpukan = [akar]
    off = _u16(b, 2)
    langkah = 0
    while off + 8 <= len(b):
        langkah += 1
        if langkah > 500_000:
            raise AxmlRusak("terlalu banyak chunk")
        jenis, kepala, ukuran = _u16(b, off), _u16(b, off + 2), _u32(b, off + 4)
        if ukuran < 8 or off + ukuran > len(b):
            raise AxmlRusak(f"ukuran chunk tidak sah di {off}")
        if jenis == _RES_STRING_POOL:
            strings = _baca_string_pool(b, off, ukuran)
        elif jenis == _RES_XML_RESOURCE_MAP:
            res_ids = [_u32(b, off + kepala + 4 * i) for i in range((ukuran - kepala) // 4)]
        elif jenis == _RES_XML_START_ELEMENT:
            ext = off + kepala
            nama_idx = _u32(b, ext + 4)
            attr_mulai, attr_ukuran, attr_jumlah = _u16(b, ext + 8), _u16(b, ext + 10), _u16(b, ext + 12)
            s = lambda i: strings[i] if i != _TIDAK_ADA and i < len(strings) else ""  # noqa: E731
            attrs = {}
            for k in range(min(attr_jumlah, 256)):
                a = ext + attr_mulai + k * attr_ukuran
                nama_i, raw_i = _u32(b, a + 4), _u32(b, a + 8)
                tipe, data = b[a + 15] if a + 15 < len(b) else 0, _u32(b, a + 16)
                nama = s(nama_i)
                if (not nama or not nama.isprintable()) and nama_i < len(res_ids):
                    nama = _ATRIBUT_ANDROID.get(res_ids[nama_i], nama)
                if raw_i != _TIDAK_ADA:
                    nilai = s(raw_i)
                elif tipe == 0x03:
                    nilai = s(data)
                elif tipe == 0x12:
                    nilai = "true" if data else "false"
                elif tipe == 0x01:
                    nilai = f"@0x{data:08x}"
                else:
                    nilai = str(data)
                attrs[nama] = nilai
            el = {"tag": s(nama_idx), "attrs": attrs, "anak": []}
            tumpukan[-1]["anak"].append(el)
            if len(tumpukan) < 64:
                tumpukan.append(el)
        elif jenis == _RES_XML_END_ELEMENT:
            if len(tumpukan) > 1:
                tumpukan.pop()
        off += ukuran
    if not akar["anak"]:
        raise AxmlRusak("tidak ada elemen")
    return {"akar": akar["anak"][0], "strings": strings}


def _semua(el, tag):
    for a in el["anak"]:
        if a["tag"] == tag:
            yield a
        yield from _semua(a, tag)


# ─── Pola bahaya ──────────────────────────────────────────────────────────

IZIN_SMS = {"android.permission.READ_SMS", "android.permission.RECEIVE_SMS",
            "android.permission.SEND_SMS"}
IZIN_OVERLAY = "android.permission.SYSTEM_ALERT_WINDOW"
IZIN_PASANG = "android.permission.REQUEST_INSTALL_PACKAGES"
IZIN_AKSESIBILITAS = "android.permission.BIND_ACCESSIBILITY_SERVICE"
IZIN_ADMIN = "android.permission.BIND_DEVICE_ADMIN"
IZIN_NOTIFIKASI = "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE"

_POLA_TELEGRAM = re.compile(rb"api\.telegram\.org|\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b")
_POLA_IZIN = re.compile(r"android\.permission\.[A-Z_]{3,60}")
_PACKER = (b"libjiagu", b"libsecexe", b"libDexHelper", b"libprotectClass", b"com.secneo",
           b"libshella", b"libtup.so", b"ijiami")

# Nama umpan yang dipakai kampanye APK penipuan di Indonesia.
_KATA_UMPAN = ("undangan", "tilang", "resi", "kurir", "paket", "jnt", "j&t", "jne",
               "pos indonesia", "bpjs", "pajak", "djp", "pln", "tagihan", "lihat foto",
               "surat", "bank", "bca", "bri", "bni", "mandiri", "dana", "ovo", "gopay",
               "shopee", "kredit", "pinjaman", "bansos", "polri", "kejaksaan")

BATAS_BACA_ENTRI = 50 * 1024 * 1024
BATAS_BACA_TOTAL = 120 * 1024 * 1024


def _t(kode, tingkat, penjelasan):
    return {"kode": kode, "tingkat": tingkat, "penjelasan": penjelasan}


def periksa_apk(path: str, nama_klaim: str = "") -> Dict[str, Any]:
    """
    Kembalikan {"ok", "paket", "label", "izin", "temuan": [...], "error"}.
    TIDAK PERNAH melempar. APK tanpa tanda bahaya mendapat satu temuan INFO
    (pengingat ringan — keputusan pemilik proyek 2026-09-26).
    """
    hasil: Dict[str, Any] = {"ok": False, "paket": None, "label": None, "izin": [],
                             "temuan": [], "error": ""}
    try:
        z = zipfile.ZipFile(path)
    except Exception as e:
        hasil["error"] = f"bukan arsip APK yang sah ({type(e).__name__})"
        hasil["temuan"].append(_t("APK_TIDAK_TERBACA", "SUSPICIOUS",
                                  "Aplikasi (APK) ini rusak atau sengaja dibuat tidak bisa "
                                  "dibaca pemindai. Isinya belum diperiksa — jangan instal."))
        return hasil

    with z:
        daftar = {i.filename: i for i in z.infolist()}

        def baca(nama):
            info = daftar.get(nama)
            if not info or info.file_size > BATAS_BACA_ENTRI:
                return b""
            try:
                return z.read(info)
            except Exception:
                return b""

        # --- Manifest ---
        manifest = baca("AndroidManifest.xml")
        izin, pohon = set(), None
        try:
            pohon = parse_axml(manifest)
        except AxmlRusak as e:
            hasil["error"] = f"manifest tidak bisa diurai ({e})"
        # Cadangan: izin dicari langsung dari string mentah, supaya manifest yang
        # SENGAJA dirusak tetap tidak menyembunyikan izin berbahayanya.
        mentah = manifest.decode("utf-16-le", errors="ignore") + manifest.decode("latin-1")
        izin.update(_POLA_IZIN.findall(mentah))

        berkomponen = False
        ada_peluncur = True
        layanan_aksesibilitas = layanan_notifikasi = penerima_admin = False
        if pohon:
            akar = pohon["akar"]
            hasil["paket"] = akar["attrs"].get("package")
            for up in list(_semua(akar, "uses-permission")) + list(_semua(akar, "uses-permission-sdk-23")):
                if up["attrs"].get("name"):
                    izin.add(up["attrs"]["name"])
            for app in _semua(akar, "application"):
                lbl = app["attrs"].get("label")
                if lbl and not lbl.startswith("@"):
                    hasil["label"] = lbl
            aktivitas = list(_semua(akar, "activity")) + list(_semua(akar, "activity-alias"))
            layanan = list(_semua(akar, "service"))
            penerima = list(_semua(akar, "receiver"))
            berkomponen = bool(aktivitas or layanan or penerima)
            ada_peluncur = any(
                any(c["attrs"].get("name") == "android.intent.category.LAUNCHER"
                    for f in _semua(a, "intent-filter") for c in _semua(f, "category"))
                for a in aktivitas)
            layanan_aksesibilitas = any(s["attrs"].get("permission") == IZIN_AKSESIBILITAS for s in layanan)
            layanan_notifikasi = any(s["attrs"].get("permission") == IZIN_NOTIFIKASI for s in layanan)
            penerima_admin = any(r["attrs"].get("permission") == IZIN_ADMIN for r in penerima)
        elif not izin:
            hasil["temuan"].append(_t(
                "APK_TIDAK_TERBACA", "SUSPICIOUS",
                "Isi aplikasi (manifest) tidak bisa dibaca — sering sengaja dirusak supaya "
                "lolos pemindai. Isinya belum diperiksa, jangan instal."))
            hasil["ok"] = False
            return hasil
        hasil["izin"] = sorted(izin)
        hasil["ok"] = True

        # --- Kode & sumber daya: jejak pengiriman data ke Telegram, packer ---
        total, telegram, packer = 0, False, False
        for nama, info in daftar.items():
            if not (nama.endswith(".dex") or nama == "resources.arsc"
                    or nama.startswith("assets/") or nama.startswith("lib/")):
                continue
            if nama.startswith("lib/"):
                packer = packer or any(p in nama.encode() for p in _PACKER)
                continue
            if total >= BATAS_BACA_TOTAL:
                break
            data = baca(nama)
            total += len(data)
            telegram = telegram or bool(_POLA_TELEGRAM.search(data))
            packer = packer or any(p in data for p in _PACKER)

        sertifikat_debug = any(
            b"Android Debug" in baca(n) for n in daftar
            if n.upper().startswith("META-INF/") and n.upper().endswith((".RSA", ".DSA", ".EC")))

    # --- Temuan ---
    t = hasil["temuan"]
    sms = sorted(izin & IZIN_SMS)
    if sms:
        t.append(_t("APK_IZIN_SMS", "HIGH",
                    "Aplikasi minta izin membaca/menerima SMS — bisa mencuri kode OTP bank "
                    "dan e-wallet Anda."))
    if telegram:
        t.append(_t("APK_KIRIM_KE_TELEGRAM", "HIGH",
                    "Kode aplikasi berisi alamat bot Telegram — pola umum aplikasi yang "
                    "mengirim data korban ke penipu."))
    if layanan_aksesibilitas:
        t.append(_t("APK_AKSESIBILITAS", "HIGH",
                    "Aplikasi meminta akses Aksesibilitas — bisa membaca layar dan "
                    "mengendalikan HP Anda, termasuk aplikasi bank."))
    if layanan_notifikasi:
        t.append(_t("APK_BACA_NOTIFIKASI", "HIGH",
                    "Aplikasi bisa membaca semua notifikasi — termasuk kode OTP."))
    if penerima_admin:
        t.append(_t("APK_ADMIN_PERANGKAT", "HIGH",
                    "Aplikasi minta hak admin perangkat — bisa mengunci HP dan sulit dihapus."))
    if IZIN_OVERLAY in izin:
        # SUSPICIOUS, bukan HIGH: aplikasi sah (bubble chat, perekam layar) juga
        # memakainya. Naik ke CRITICAL lewat kombinasi trojan perbankan di bawah.
        t.append(_t("APK_OVERLAY", "SUSPICIOUS",
                    "Aplikasi bisa tampil di atas aplikasi lain — dipakai untuk tampilan "
                    "login bank palsu."))
    if IZIN_PASANG in izin:
        # SUSPICIOUS, bukan HIGH: terbukti pada APK asli F-Droid (toko aplikasi
        # sah) — izin ini adalah fungsi utamanya. Sendirian bukan bukti jahat.
        t.append(_t("APK_PASANG_APLIKASI", "SUSPICIOUS",
                    "Aplikasi bisa memasang aplikasi lain — dipakai untuk mengunduh "
                    "malware tambahan."))
    if berkomponen and not ada_peluncur:
        t.append(_t("APK_TANPA_IKON", "HIGH",
                    "Aplikasi tidak punya ikon di layar utama — setelah diinstal ia "
                    "bersembunyi dan berjalan diam-diam."))
    if packer:
        t.append(_t("APK_DIENKRIPSI", "SUSPICIOUS",
                    "Kode aplikasi dienkripsi/disamarkan sehingga isinya tidak bisa diperiksa "
                    "penuh."))
    if sertifikat_debug:
        t.append(_t("APK_SERTIFIKAT_DEBUG", "SUSPICIOUS",
                    "Aplikasi ditandatangani sertifikat uji (debug), bukan milik pengembang "
                    "resmi. Aplikasi resmi tidak pernah dirilis seperti ini."))
    if hasil["error"] and pohon is None:
        t.append(_t("APK_MANIFEST_RUSAK", "SUSPICIOUS",
                    "Struktur aplikasi sengaja dibuat tidak standar (sering dipakai untuk "
                    "mengelabui pemindai)."))

    kode = {x["kode"] for x in t}
    # Kombinasi yang polanya sudah dikenal = CRITICAL.
    if "APK_IZIN_SMS" in kode and ("APK_KIRIM_KE_TELEGRAM" in kode or "APK_TANPA_IKON" in kode):
        t.append(_t("APK_PENCURI_OTP", "CRITICAL",
                    "Pola aplikasi PENCURI OTP: membaca SMS lalu mengirimnya ke penipu"
                    + (" lewat Telegram" if "APK_KIRIM_KE_TELEGRAM" in kode else
                       " sambil bersembunyi") + ". Jangan instal. Kalau sudah terinstal, "
                    "hapus sekarang dan hubungi bank Anda."))
    if "APK_AKSESIBILITAS" in kode and ({"APK_OVERLAY", "APK_IZIN_SMS", "APK_BACA_NOTIFIKASI"} & kode):
        t.append(_t("APK_TROJAN_BANK", "CRITICAL",
                    "Pola TROJAN PERBANKAN: mengendalikan layar sekaligus menampilkan login "
                    "palsu atau mencuri OTP. Jangan instal."))

    teks_nama = " ".join(filter(None, [nama_klaim, hasil["paket"], hasil["label"]])).lower()
    umpan = next((k for k in _KATA_UMPAN if k in teks_nama), None)
    if umpan and any(x["tingkat"] in ("SUSPICIOUS", "HIGH", "CRITICAL") for x in t):
        t.append(_t("APK_MENIRU_INSTANSI", "HIGH",
                    f"Aplikasi memakai nama yang meyakinkan ('{umpan}') padahal memiliki "
                    f"tanda bahaya di atas — pola penipuan yang umum."))

    if not t:
        t.append(_t("APK_PENGINGAT", "INFO",
                    "Anda menerima aplikasi (APK) dari chat. Tidak ditemukan tanda bahaya, "
                    "tapi instal hanya kalau Anda yakin sumbernya. Aplikasi resmi tersedia "
                    "di Play Store."))
    return hasil
