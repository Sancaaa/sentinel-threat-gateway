"""
Pembuat APK SINTETIS untuk uji — bukan malware, tidak bisa dijalankan.

Menghasilkan `AndroidManifest.xml` dalam format biner AXML yang sama dengan APK
sungguhan, supaya parser di apk_inspector.py diuji terhadap format aslinya,
bukan terhadap teks XML biasa. "Pola berbahaya" di sini hanya DEKLARASI izin
dan string — tidak ada kode yang bisa dieksekusi.
"""
import io
import struct
import zipfile

ANDROID_NS = "http://schemas.android.com/apk/res/android"
_RES_ID = {"name": 0x01010003, "label": 0x01010001, "permission": 0x01010006}


class _Pool:
    def __init__(self):
        self.daftar, self.indeks = [], {}

    def __call__(self, s):
        if s not in self.indeks:
            self.indeks[s] = len(self.daftar)
            self.daftar.append(s)
        return self.indeks[s]

    def chunk(self, utf8=False):
        data, offset = b"", []
        for s in self.daftar:
            offset.append(len(data))
            if utf8:
                enc = s.encode("utf-8")
                assert len(s) < 128 and len(enc) < 128
                data += bytes([len(s), len(enc)]) + enc + b"\x00"
            else:
                enc = s.encode("utf-16-le")
                data += struct.pack("<H", len(s)) + enc + b"\x00\x00"
        while len(data) % 4:
            data += b"\x00"
        kepala = 28
        mulai = kepala + 4 * len(self.daftar)
        body = b"".join(struct.pack("<I", o) for o in offset) + data
        return struct.pack("<HHIIIIII", 0x0001, kepala, kepala + len(body),
                           len(self.daftar), 0, 0x100 if utf8 else 0, mulai, 0) + body


def manifest(package="com.contoh.app", izin=(), label="Contoh", aktivitas=(("Main", True),),
             layanan=(), penerima=(), nama_atribut_kosong=False, utf8=False):
    """
    aktivitas: [(nama, punya_launcher)]; layanan/penerima: [(nama, permission|None)]
    nama_atribut_kosong: tiru obfuscation — nama atribut android:* dikosongkan,
    hanya ID resource yang tersisa.
    """
    pool = _Pool()
    # Atribut android:* diletakkan di awal pool supaya resource map sejajar.
    urutan_attr = ["name", "label", "permission"]
    for a in urutan_attr:
        pool("" if nama_atribut_kosong else a)
    if nama_atribut_kosong:  # tiga string kosong berbeda tidak mungkin; pakai spasi unik
        pool.daftar[:3] = ["​", "‌", "‍"]
        pool.indeks = {s: i for i, s in enumerate(pool.daftar)}
    idx_attr = {a: i for i, a in enumerate(urutan_attr)}
    resmap = struct.pack("<HHI", 0x0180, 8, 8 + 4 * 3) + b"".join(
        struct.pack("<I", _RES_ID[a]) for a in urutan_attr)
    ns_uri, ns_prefix = pool(ANDROID_NS), pool("android")

    elemen = []

    def mulai(tag, attrs):
        body = b""
        for nama, nilai, android in attrs:
            ni = idx_attr[nama] if android else pool(nama)
            vi = pool(nilai)
            body += struct.pack("<IIIHBBI", ns_uri if android else 0xFFFFFFFF, ni, vi,
                                8, 0, 0x03, vi)
        kepala = struct.pack("<HHIII", 0x0102, 16, 16 + 20 + len(body), 1, 0xFFFFFFFF)
        ext = struct.pack("<IIHHHHHH", 0xFFFFFFFF, pool(tag), 20, 20, len(attrs), 0, 0, 0)
        elemen.append(kepala + ext + body)

    def akhir(tag):
        elemen.append(struct.pack("<HHIIIII", 0x0103, 16, 24, 1, 0xFFFFFFFF, 0xFFFFFFFF, pool(tag)))

    mulai("manifest", [("package", package, False)])
    for p in izin:
        mulai("uses-permission", [("name", p, True)])
        akhir("uses-permission")
    mulai("application", [("label", label, True)])
    for nama, peluncur in aktivitas:
        mulai("activity", [("name", nama, True)])
        if peluncur:
            mulai("intent-filter", [])
            mulai("action", [("name", "android.intent.action.MAIN", True)])
            akhir("action")
            mulai("category", [("name", "android.intent.category.LAUNCHER", True)])
            akhir("category")
            akhir("intent-filter")
        akhir("activity")
    for tag, daftar in (("service", layanan), ("receiver", penerima)):
        for nama, perm in daftar:
            attrs = [("name", nama, True)] + ([("permission", perm, True)] if perm else [])
            mulai(tag, attrs)
            akhir(tag)
    akhir("application")
    akhir("manifest")

    ns_awal = struct.pack("<HHIIIII", 0x0100, 16, 24, 1, 0xFFFFFFFF, ns_prefix, ns_uri)
    ns_akhir = struct.pack("<HHIIIII", 0x0101, 16, 24, 1, 0xFFFFFFFF, ns_prefix, ns_uri)
    isi = pool.chunk(utf8) + resmap + ns_awal + b"".join(elemen) + ns_akhir
    return struct.pack("<HHI", 0x0003, 8, 8 + len(isi)) + isi


def apk(manifest_bytes=None, dex=b"dex\n035\x00" + b"\x00" * 64, sertifikat_debug=False,
        lib=(), tambahan=None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("AndroidManifest.xml", manifest_bytes if manifest_bytes is not None else manifest())
        z.writestr("classes.dex", dex)
        z.writestr("META-INF/CERT.RSA", b"0\x82\x03" + (b"CN=Android Debug, O=Android"
                                                         if sertifikat_debug else b"CN=Contoh Resmi"))
        for nama in lib:
            z.writestr(nama, b"\x7fELF")
        for nama, isi in (tambahan or {}).items():
            z.writestr(nama, isi)
    return buf.getvalue()
