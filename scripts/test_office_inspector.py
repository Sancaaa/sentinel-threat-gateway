#!/usr/bin/env python3
"""
Uji pemeriksa dokumen Office. Murni lokal — tidak butuh jaringan maupun API key.

Dokumen Office adalah lampiran paling WAJAR di WhatsApp, dan justru itu yang
membuatnya efektif: "Daftar Nilai Siswa.xlsx" tidak pernah dicurigai siapa pun.
Karena itu uji ini punya dua sisi yang sama pentingnya seperti uji arsip:

  1. TERLALU LONGGAR  -> dokumen bermakro lolos, dan makro adalah satu-satunya
                         cara sebuah dokumen bisa menjalankan program.
  2. TERLALU KETAT    -> dokumen biasa, termasuk `.docm` resmi dari kantor
                         atau sekolah, ikut dicurigai.

Bagian C khusus untuk sisi kedua: `.docm` yang makronya SUDAH diblokir bukan
ancaman, dan memperlakukannya sebagai ancaman berarti memaksa korban
mengabaikan peringatan kita.
"""

import os
import sys
import tempfile
import zipfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from scripts import office_inspector as oi

LULUS = []
GAGAL = []
DILEWATI = []

_TMP = []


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


def buat_office(nama, isi: dict) -> str:
    """Bikin dokumen Office (ZIP) di folder sementara."""
    d = tempfile.mkdtemp(prefix="sentinel_office_")
    _TMP.append(d)
    p = os.path.join(d, nama)
    with zipfile.ZipFile(p, "w", zipfile.ZIP_DEFLATED) as z:
        for n, b in isi.items():
            z.writestr(n, b)
    return p


def dokumen_word(badan=b"<w:document/>", ekstra=None):
    isi = {
        "[Content_Types].xml": b"<Types/>",
        "word/document.xml": badan,
        "word/_rels/document.xml.rels": b"<Relationships/>",
    }
    if ekstra:
        isi.update(ekstra)
    return isi


# --- A. Dokumen bermakro HARUS terdeteksi ---------------------------------

def uji_makro_terdeteksi():
    print("\nA. Dokumen bermakro — HARUS terdeteksi")

    # Vektor paling khas: tabel nilai yang ternyata bermakro. Guru dan murid
    # menerima ini setiap hari, dan `.xlsm` adalah format resmi Excel
    # bermakro — jadi keberadaan makro saja belum cukup, tapi harus dilaporkan.
    p = buat_office("Daftar Nilai Siswa.xlsm", dokumen_word(ekstra={
        "xl/vbaProject.bin": b"\xd0\xcf\x11\xe0" + b"M" * 500,
    }))
    h = oi.periksa_office(p)
    uji("xlsm bermakro -> makro terdeteksi", h.get("makro", {}).get("ada") is True,
        f"dapat {h.get('makro')}")
    s = oi.sinyal_office(h, "daftar nilai")
    uji("xlsm bermakro -> ada sinyal makro",
        any("makro" in x.lower() or "program otomatis" in x.lower() for x in s),
        f"dapat {s}")
    uji("xlsm bermakro -> menyebut tombol Enable Content",
        any("Enable Content" in x or "Aktifkan Konten" in x for x in s),
        f"korban tidak tahu apa yang harus dihindari. dapat {s}")

    # Penyamaran: makro disisipkan ke format yang TIDAK mengizinkannya.
    # Ini lebih kuat daripada `.xlsm`, karena formatnya sendiri jadi bukti.
    p = buat_office("Undangan Rapat.docx", dokumen_word(ekstra={
        "word/vbaProject.bin": b"\xd0\xcf\x11\xe0" + b"M" * 500,
    }))
    h = oi.periksa_office(p)
    s = oi.sinyal_office(h, "undangan rapat")
    uji("docx bermakro (disamarkan) -> ada sinyal", bool(s), f"dapat {s}")
    uji("docx bermakro -> disebut sebagai penyamaran",
        any("seharusnya tidak bisa memuat" in x for x in s),
        f"tidak menjelaskan bahwa formatnya jadi bukti. dapat {s}")

    # PowerPoint dengan makro.
    p = buat_office("Tagihan.pptx", dokumen_word(ekstra={
        "ppt/vbaProject.bin": b"\xd0\xcf\x11\xe0" + b"M" * 500,
    }))
    s = oi.sinyal_office(oi.periksa_office(p), "tagihan")
    uji("pptx bermakro -> ada sinyal", bool(s), f"dapat {s}")


# --- B. Link di dalam dokumen --------------------------------------------

def uji_link_terdeteksi():
    print("\nB. Link di dalam dokumen")

    # Link yang disamarkan: teksnya "lihat tagihan", tujuannya domain penipuan.
    # Link ini TIDAK akan pernah terlihat kalau dokumennya hanya dikirim ke
    # VirusTotal.
    p = buat_office("Tagihan PLN.docx", dokumen_word(ekstra={
        "word/_rels/document.xml.rels": (
            b'<Relationships>'
            b'<Relationship Id="rId1" Type="hyperlink" '
            b'Target="https://pln-tagihan.klik-disini.top/bayar" TargetMode="External"/>'
            b'<Relationship Id="rId2" Type="image" Target="media/image1.png"/>'
            b'<Relationship Id="rId3" Type="hyperlink" Target="#bookmark1"/>'
            b'</Relationships>'
        ),
    }))
    h = oi.periksa_office(p)
    uji("link eksternal terbaca", len(h.get("url", [])) == 1, f"dapat {h.get('url')}")
    uji("link internal (#bookmark) TIDAK dianggap link",
        all("bookmark" not in u for u in h.get("url", [])), f"dapat {h.get('url')}")
    uji("gambar internal TIDAK dianggap link",
        all("image1.png" not in u for u in h.get("url", [])), f"dapat {h.get('url')}")

    s = oi.sinyal_office(h, "tagihan")
    uji("link -> ada sinyal", any("tautan" in x.lower() for x in s), f"dapat {s}")
    uji("sinyal menyebut DOMAIN-nya, bukan URL mentah",
        any("klik-disini.top" in x for x in s), f"dapat {s}")

    # URL yang ditulis polos di dalam XML (bukan lewat relasi).
    p = buat_office("Catatan.docx", dokumen_word(
        badan=b'<w:document><w:t>Buka http://hadiah-gratis.xyz/klaim ya</w:t></w:document>'))
    h = oi.periksa_office(p)
    uji("URL di dalam teks XML terbaca",
        any("hadiah-gratis.xyz" in u for u in h.get("url", [])), f"dapat {h.get('url')}")

    # mailto dan file: bukan tautan web — jangan sampai dianggap link berbahaya.
    p = buat_office("Kontak.docx", dokumen_word(ekstra={
        "word/_rels/document.xml.rels": (
            b'<Relationships>'
            b'<Relationship Id="a" Type="hyperlink" Target="mailto:guru@sekolah.sch.id"/>'
            b'</Relationships>'
        ),
    }))
    h = oi.periksa_office(p)
    uji("mailto tidak dianggap link web",
        all("mailto" not in u for u in h.get("url", [])), f"dapat {h.get('url')}")


# --- C. Dokumen wajar TIDAK boleh dicurigai -------------------------------

def uji_tidak_boleh_dicurigai():
    print("\nC. Dokumen wajar — TIDAK boleh dicurigai")

    # Dokumen biasa tanpa makro dan tanpa link.
    p = buat_office("Bab 1.docx", dokumen_word(
        badan=b'<w:document><w:t>Materi pelajaran</w:t></w:document>'))
    s = oi.sinyal_office(oi.periksa_office(p), "materi")
    uji("docx biasa -> tidak ada sinyal", s == [], f"FALSE POSITIVE: {s}")

    # Tabel nilai biasa.
    p = buat_office("Nilai.xlsx", {
        "[Content_Types].xml": b"<Types/>",
        "xl/workbook.xml": b"<workbook/>",
        "xl/worksheets/sheet1.xml": b"<worksheet><v>90</v></worksheet>",
    })
    s = oi.sinyal_office(oi.periksa_office(p), "nilai")
    uji("xlsx biasa -> tidak ada sinyal", s == [], f"FALSE POSITIVE: {s}")

    # ⚠️  INI yang paling penting di bagian ini.
    #
    # `.docm` resmi dari kantor/sekolah: berformat bermakro, tapi makronya
    # sudah DIBLOKIR Microsoft (ada `vbaProject.bin.disable`). Versi pertama
    # modul ini melaporkannya sebagai "makro aktif" — dan setiap dokumen
    # resmi akan memicu peringatan palsu.
    p = buat_office("Surat Resmi.docm", dokumen_word(ekstra={
        "word/vbaProject.bin": b"\xd0\xcf\x11\xe0" + b"M" * 500,
        "word/vbaProject.bin.disable": b"",
    }))
    h = oi.periksa_office(p)
    uji("docm dengan makro DIBLOKIR -> tidak dilaporkan sebagai ancaman",
        not any("jangan pernah menekan" in x for x in oi.sinyal_office(h, "surat")),
        f"FALSE POSITIVE pada dokumen resmi: {oi.sinyal_office(h, 'surat')}")

    # Dokumen dengan banyak gambar — gambar bukan link.
    p = buat_office("Laporan.docx", dokumen_word(ekstra={
        "word/_rels/document.xml.rels": (
            b'<Relationships>'
            + b"".join(
                f'<Relationship Id="i{i}" Type="image" Target="media/image{i}.png"/>'.encode()
                for i in range(1, 9)
            )
            + b'</Relationships>'
        ),
        "word/media/image1.png": b"\x89PNG" + b"x" * 200,
    }))
    s = oi.sinyal_office(oi.periksa_office(p), "laporan")
    uji("dokumen dengan 8 gambar -> tidak ada sinyal", s == [],
        f"FALSE POSITIVE (gambar dianggap link): {s}")

    # Format Office lama: TIDAK BISA diperiksa — tapi juga bukan kecurigaan.
    p = os.path.join(_TMP[0] if _TMP else tempfile.mkdtemp(), "Surat.doc")
    with open(p, "wb") as f:
        f.write(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 500)
    h = oi.periksa_office(p)
    uji("format lama -> ok=False (jujur tidak bisa diperiksa)",
        h.get("ok") is False, f"dapat {h}")
    uji("format lama -> TIDAK dianggap mencurigakan",
        oi.sinyal_office(h) == [], "keterbatasan kita dilaporkan sebagai ancaman")
    uji("format lama -> alasan menyebut cara memperbaikinya",
        "docx" in (h.get("error") or ""), f"pesan tidak menolong: {h.get('error')}")


# --- D. Tiga keadaan ------------------------------------------------------

def uji_tiga_keadaan():
    print("\nD. Tiga keadaan: tidak bisa diperiksa BUKAN aman")

    d = tempfile.mkdtemp(prefix="sentinel_office_")
    _TMP.append(d)

    # Bukan Office sama sekali.
    p = os.path.join(d, "catatan.txt")
    with open(p, "wb") as f:
        f.write(b"halo")
    h = oi.periksa_office(p)
    uji("bukan Office -> ok=False", h.get("ok") is False, f"dapat {h}")
    uji("bukan Office -> tidak ada sinyal palsu", oi.sinyal_office(h) == [],
        "format tak dikenal diperlakukan sebagai kecurigaan")

    # Rusak.
    p = os.path.join(d, "rusak.docx")
    with open(p, "wb") as f:
        f.write(b"PK\x03\x04 ini bukan zip" + b"\x00" * 200)
    h = oi.periksa_office(p)
    uji("docx rusak -> ok=False tanpa melempar", h.get("ok") is False, f"dapat {h}")
    uji("docx rusak -> tidak ada sinyal palsu", oi.sinyal_office(h) == [],
        "dokumen rusak diperlakukan sebagai ancaman")

    # "Diperiksa, bersih" != "tidak diperiksa".
    p_bersih = buat_office("bersih.docx", dokumen_word())
    h_bersih = oi.periksa_office(p_bersih)
    h_gagal = oi.periksa_office(os.path.join(d, "rusak.docx"))
    uji("'diperiksa bersih' != 'tidak diperiksa'",
        h_bersih.get("ok") is True and h_gagal.get("ok") is False,
        "kedua keadaan tidak bisa dibedakan — bug tiga-keadaan")


# --- E. Ketahanan masukan aneh -------------------------------------------

def uji_tahan():
    print("\nE. Ketahanan masukan aneh")
    for a in ("", None, "   ", "/tidak/ada.docx", "C:\\x\\y.xlsx"):
        try:
            h = oi.periksa_office(a)
            uji(f"tidak melempar: {str(a)[:35] or '(kosong)'}", isinstance(h, dict),
                f"dapat {type(h).__name__}")
            oi.sinyal_office(h)
        except Exception as e:
            uji(f"tidak melempar: {str(a)[:35] or '(kosong)'}", False,
                f"{type(e).__name__}: {e}")

    for aneh in ({}, None, {"ok": True}, {"ok": True, "makro": None},
                 {"ok": True, "url": None}):
        try:
            r = oi.sinyal_office(aneh)
            uji(f"sinyal_office tahan: {str(aneh)[:35]}", isinstance(r, list),
                f"dapat {type(r).__name__}")
        except Exception as e:
            uji(f"sinyal_office tahan: {str(aneh)[:35]}", False,
                f"{type(e).__name__}: {e}")

    # Dokumen dengan ribuan entri (dibuat untuk memperlambat pemeriksa).
    p = buat_office("besar.docx", {
        "[Content_Types].xml": b"<Types/>",
        **{f"word/f{i}.xml": b"<x/>" for i in range(300)},
    })
    h = oi.periksa_office(p)
    uji("dokumen 300 entri -> tidak melempar dan tetap ok",
        h.get("ok") is True, f"dapat {h}")


# --- F. Kalimatnya untuk korban ------------------------------------------

def uji_bahasa_korban():
    print("\nF. Kalimat sinyal bisa dimengerti korban non-teknis")

    p = buat_office("Daftar Nilai.xlsx", dokumen_word(ekstra={
        "xl/vbaProject.bin": b"\xd0\xcf\x11\xe0" + b"M" * 500,
    }))
    s = oi.sinyal_office(oi.periksa_office(p), "daftar nilai")
    gabung = " ".join(s)

    uji("menyebut istilah yang korban kenal (Enable Content)",
        "Enable Content" in gabung or "Aktifkan Konten" in gabung,
        f"korban tidak tahu tombol apa yang harus dihindari. dapat {s}")
    uji("menjelaskan kenapa dokumen biasa tidak punya ini",
        "Dokumen biasa" in gabung or "tidak pernah" in gabung, f"dapat {s}")
    uji("tidak memakai istilah teknis yang membingungkan korban",
        not any(t in gabung.lower() for t in
                ["vba", "ole", "macro4", "sha256", "payload", "obfusc"]),
        f"ada istilah teknis: {s}")


def main():
    print("=" * 68)
    print("UJI PEMERIKSA DOKUMEN OFFICE")
    print("=" * 68)

    uji_makro_terdeteksi()
    uji_link_terdeteksi()
    uji_tidak_boleh_dicurigai()
    uji_tiga_keadaan()
    uji_tahan()
    uji_bahasa_korban()

    import shutil
    for d in _TMP:
        shutil.rmtree(d, ignore_errors=True)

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
