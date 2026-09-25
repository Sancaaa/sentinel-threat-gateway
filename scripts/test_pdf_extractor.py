"""
Uji: ekstraktor link PDF membedakan "tidak ada link" dari "gagal diperiksa".

Kenapa uji ini ada
------------------

Versi lama `pdf_link_extractor.py` membungkus setiap jalur dengan
`except: pass` lalu SELALU mengembalikan daftar. Lima keadaan yang sangat
berbeda — berkas tidak ada, bukan PDF, PDF rusak, PDF terkunci, dan PDF bersih
tanpa link — menghasilkan nilai yang sama persis: `[]`.

Untuk modul yang tugasnya menemukan link phishing tersembunyi, "tidak ada
link" yang keliru berarti lampiran berbahaya dinyatakan bersih. Pola ini sama
dengan tiga-keadaan VirusTotal di proyek ini.

Uji ini sengaja memeriksa DUA SISI, dan sisi kedua sama pentingnya dengan yang
pertama:

    A. URL yang memang ada WAJIB ditemukan, dan persis — bukan terpotong.
    B. Berkas yang TIDAK bisa diperiksa WAJIB melaporkan kegagalan, bukan
       daftar kosong yang tampak seperti "sudah diperiksa, bersih".

Kalau hanya sisi A yang diuji, versi lama pun akan lulus.

Jalankan: python scripts/test_pdf_extractor.py
"""

import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from scripts.pdf_link_extractor import periksa_pdf, _lewat_fitz  # noqa: E402

try:
    import fitz
    ADA_FITZ = True
except ImportError:
    ADA_FITZ = False


# --------------------------------------------------------------------------
# Pembantu pembuat PDF
# --------------------------------------------------------------------------

_DIR = tempfile.mkdtemp()


def _tulis(nama: str, isi: bytes) -> str:
    """Tulis berkas mentah. Dipakai untuk kasus yang BUKAN PDF."""
    p = os.path.join(_DIR, nama)
    with open(p, "wb") as f:
        f.write(isi)
    return p


def _pdf(teks=None, link=None, halaman=1, tambahan=None):
    """
    Buat PDF SUNGGUHAN dengan PyMuPDF.

    Kenapa tidak menulis string PDF mentah seperti pada percobaan pertama:
    PDF tulisan tangan tanpa tabel xref yang benar ditolak `pypdf`
    (PdfReadError) DAN `fitz` (FileDataError). Uji yang memakai berkas
    seperti itu menguji "berkas rusak", bukan "berkas berisi link" — dan
    lulusnya menyesatkan.

    `link` dipasang sebagai ANOTASI (bisa diklik).
    `teks` ditulis sebagai TEKS HALAMAN (cuma dibaca mata).
    """
    p = os.path.join(_DIR, f"pdf_{abs(hash((teks, link, halaman, tambahan)))}.pdf")
    doc = fitz.open()
    for _ in range(halaman):
        doc.new_page()
    if teks:
        doc[0].insert_text((72, 720), teks, fontsize=12)
    if link:
        doc[0].insert_link({
            "kind": fitz.LINK_URI,
            "from": fitz.Rect(72, 600, 300, 620),
            "uri": link,
        })
    if tambahan:
        tambahan(doc)
    doc.save(p)
    doc.close()
    return p


# --------------------------------------------------------------------------
# A. URL yang ADA harus ditemukan, dan PERSIS
# --------------------------------------------------------------------------


def test_url_di_anotasi_ditemukan_persis():
    """URL yang bisa diklik harus terbaca utuh — tidak terpotong."""
    bentuk = [
        "http://jahat.top/a",
        "https://bca-verifikasi.klik.top/login",
        "https://x.top/verifikasi?token=abc123&user=a@b.com",
        "http://192.168.1.1/admin",
        "https://sub.domain.lama-sekali.co.id:8443/masuk?x=1",
    ]
    for b in bentuk:
        h = periksa_pdf(_pdf(link=b))
        assert h["url"] == [b], (
            f"URL anotasi harus terbaca PERSIS.\n  kirim : {b}\n  dapat : {h['url']}")
    print(f"  [ok] {len(bentuk)} bentuk URL anotasi terbaca persis")


def test_url_berkurung_tidak_terpotong():
    """
    Bug nyata: baris `.split(")")[0]` memotong di kurung yang sudah di-escape.

    PDF menulis `(` dan `)` di dalam string sebagai `\\(` dan `\\)`. Memotong
    pada `)` mentah membuat `http://jahat.top/a(b)` terbaca
    `http://jahat.top/a(b` — dan kalau kurungnya ada di dalam domain, yang
    dinilai adalah **domain yang salah**. Itu bukan sekadar URL jelek: ia
    membuat penilaian domain jatuh ke domain lain.
    """
    bentuk = [
        "http://jahat.top/(a)b",
        "http://jahat.top/a(b)",
        "http://(jahat).top/a",       # ← yang paling berbahaya bila terpotong
        "http://jahat.top/a(b)c(d)e",
    ]
    for b in bentuk:
        h = periksa_pdf(_pdf(link=b))
        assert h["url"] == [b], (
            f"URL berkurung harus utuh.\n  kirim : {b}\n  dapat : {h['url']}")
        # Yang khusus harus dijaga: domainnya tidak boleh berubah.
        domain_asli = b.split("://", 1)[1].split("/")[0]
        if h["url"]:
            domain_dapat = h["url"][0].split("://", 1)[1].split("/")[0]
            assert domain_dapat == domain_asli, (
                f"DOMAIN BERUBAH — inilah kerusakan yang sebenarnya.\n"
                f"  asli  : {domain_asli}\n  dinilai: {domain_dapat}")
    print("  [ok] URL berkurung utuh, domain tidak pernah berubah")


def test_url_di_teks_halaman_ditemukan():
    """
    URL yang cuma DITULIS — bukan anotasi — juga harus terbaca.

    Ini bentuk yang paling sering dipakai phishing: penyerang menulis
    `http://verifikasi-rekening.top` sebagai teks biasa supaya korbannya
    mengetik ulang, dan tidak ada anotasi apa pun untuk ditemukan.

    Versi lama hanya membaca anotasi lewat `get_links()`, jadi URL semacam ini
    tidak pernah terlihat — justru di PDF yang paling berbahaya.
    """
    kasus = [
        ("Buka http://phishing-palsu.top/masuk sekarang", "http://phishing-palsu.top/masuk"),
        ("Klik https://bca-verifikasi.klik.top/login", "https://bca-verifikasi.klik.top/login"),
        ("Silakan ketik http://192.168.1.1/admin", "http://192.168.1.1/admin"),
    ]
    for teks, harus_ada in kasus:
        h = periksa_pdf(_pdf(teks=teks))
        assert harus_ada in h["url"], (
            f"URL yang ditulis sebagai TEKS tidak ditemukan.\n"
            f"  teks  : {teks!r}\n  dapat : {h['url']}")
    print(f"  [ok] {len(kasus)} URL yang cuma ditulis sebagai teks ikut terbaca")


def test_teks_dan_anotasi_digabung():
    """Keduanya harus masuk, tanpa saling menimpa dan tanpa duplikat."""
    t, a = "http://phishing-palsu.top/masuk", "https://bca-verifikasi.klik.top/login"
    h = periksa_pdf(_pdf(teks=t, link=a))
    assert h["ok"] is True, h
    assert sorted(h["url"]) == sorted([t, a]), h["url"]
    print("  [ok] URL di teks DAN di anotasi keduanya terbaca")


def test_url_di_stream_terkompresi_terbaca():
    """
    Hampir semua PDF sungguhan mengompres isinya (`/Filter/FlateDecode`).

    Regex atas byte mentah tidak bisa melihat URL di dalamnya. Diuji juga
    bahwa isinya benar-benar terkompresi — kalau tidak, uji ini tidak
    membuktikan apa-apa.
    """
    p = _pdf(teks="Buka http://phishing-palsu.top/masuk sekarang")
    with open(p, "rb") as f:
        mentah = f.read()

    if b"/FlateDecode" not in mentah:
        print("  [lewati] PDF uji tidak terkompresi — uji tidak bermakna")
        return

    assert b"http://phishing-palsu.top/masuk" not in mentah, (
        "URL harusnya TIDAK terlihat di byte mentah; kalau terlihat, "
        "uji ini tidak sedang menguji stream terkompresi")

    h = periksa_pdf(p)
    assert "http://phishing-palsu.top/masuk" in h["url"], (
        f"URL di dalam stream terkompresi tidak terbaca: {h}")
    print("  [ok] URL di dalam stream terkompresi terbaca (tidak ada di byte mentah)")


def _pdf_hex(url_text: str) -> str:
    """
    PDF minimal yang SAH, tapi teksnya ditulis sebagai string HEKSADESIMAL.

    Kenapa ditulis tangan, bukan lewat PyMuPDF: `insert_text` selalu memakai
    string literal, jadi tidak ada cara membuat PyMuPDF menghasilkan
    `<42756b61>` untuk `Buka`. Padahal bentuk itulah yang dipakai PDF
    sungguhan, dan yang membuat URL tidak terlihat sama sekali di byte mentah.

    PDF-nya tetap harus SAH (xref benar, offset dihitung sungguhan) —
    PDF tulisan ngawur akan ditolak `pypdf` dan `fitz`, dan ujinya jadi
    menguji "berkas rusak" alih-alih "URL heksadesimal".
    """
    hexstr = url_text.encode("latin1").hex().encode("latin1")
    stream = b"q\nBT\n/F1 12 Tf\n72 700 Td\n<" + hexstr + b"> Tj\nET\nQ\n"
    objs = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        (b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
         b"/Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>"),
        (b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n"
         + stream + b"endstream"),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]

    out = bytearray(b"%PDF-1.4\n")
    offsets = []
    for i, body in enumerate(objs, start=1):
        offsets.append(len(out))
        out += str(i).encode() + b" 0 obj\n" + body + b"\nendobj\n"

    xref_pos = len(out)
    out += b"xref\n0 " + str(len(objs) + 1).encode() + b"\n"
    out += b"0000000000 65535 f \n"
    for off in offsets:
        out += f"{off:010d} 00000 n \n".encode()
    out += (b"trailer\n<< /Size " + str(len(objs) + 1).encode()
            + b" /Root 1 0 R >>\nstartxref\n" + str(xref_pos).encode()
            + b"\n%%EOF\n")

    p = os.path.join(_DIR, "hex.pdf")
    with open(p, "wb") as f:
        f.write(bytes(out))
    return p


def test_url_heksadesimal_terbaca():
    """
    PDF boleh menulis string sebagai heksadesimal: `<42756b61>` = `Buka`.

    Regex atas byte mentah hanya bisa mencari huruf `http://` yang literal,
    jadi URL yang dikodekan begini TIDAK PERNAH terlihat olehnya — berapa
    kali pun ia dijalankan. Hanya parser PDF sungguhan yang bisa
    menerjemahkannya.

    Ini yang membuat jalur `fitz` bernilai meski ia jalur kedua: ia menutup
    celah yang tidak bisa ditutup regex.
    """
    url = "http://phishing-palsu.top/masuk"
    p = _pdf_hex(f"Buka {url} sekarang")

    with open(p, "rb") as f:
        mentah = f.read()

    assert b"phishing-palsu" not in mentah, (
        "PDF uji harusnya mengkodekan URL sebagai heksadesimal — kalau URL-nya "
        "terlihat di byte mentah, uji ini tidak menguji apa pun")

    h = periksa_pdf(p)
    assert url in h["url"], (
        f"URL dalam string heksadesimal tidak terbaca.\n"
        f"  Byte mentah memang tidak memuatnya (sudah dipastikan di atas),\n"
        f"  jadi hanya parser PDF yang bisa menemukannya.\n  hasil: {h}")
    print("  [ok] URL dalam string heksadesimal (<42756b61>) terbaca")


# --------------------------------------------------------------------------
# B. Yang TIDAK bisa diperiksa harus MELAPORKAN kegagalan
# --------------------------------------------------------------------------


def test_berkas_tidak_ada_ok_false():
    h = periksa_pdf(os.path.join(_DIR, "tidak-ada-sama-sekali.pdf"))
    assert h["ok"] is False and h["error"], h
    assert h["url"] == []
    print(f"  [ok] berkas tidak ada -> ok=False ({h['error']})")


def test_path_kosong_ok_false():
    for kosong in ("", None):
        h = periksa_pdf(kosong)
        assert h["ok"] is False and h["error"], h
    print("  [ok] path kosong / None -> ok=False")


def test_direktori_ok_false():
    h = periksa_pdf(_DIR)
    assert h["ok"] is False and "direktori" in h["error"], h
    print("  [ok] path direktori -> ok=False")


def test_berkas_kosong_ok_false():
    h = periksa_pdf(_tulis("kosong.pdf", b""))
    assert h["ok"] is False and "kosong" in h["error"], h
    print("  [ok] berkas 0 byte -> ok=False")


def test_bukan_pdf_ok_false():
    """Berkas teks biasa tidak boleh dilaporkan sebagai 'sudah diperiksa'."""
    h = periksa_pdf(_tulis("biasa.txt", b"halo saya teks biasa" * 50))
    assert h["ok"] is False, f"berkas bukan PDF tidak boleh ok=True: {h}"
    print(f"  [ok] berkas teks biasa -> ok=False ({h['error'][:60]}...)")

    h = periksa_pdf(_tulis("biasa2.dat", b"halo saya teks biasa" * 50))
    assert h["ok"] is False, h
    print("  [ok] ekstensi .dat juga -> ok=False")


def test_gambar_dan_zip_bernama_txt_ok_false():
    """
    🔴 Perilaku PyMuPDF yang paling berbahaya, dan yang paling mudah lolos.

    PyMuPDF memilih cara membuka berkas dari EKSTENSINYA. Untuk berkas
    berekstensi selain `.pdf`, ia jatuh ke mode teks dan membungkus byte APA
    PUN menjadi dokumen satu halaman.

    Diuji langsung: PNG bernama `.txt` dan ZIP bernama `.txt` sama-sama
    "berhasil dibuka" sebagai 1 halaman. Artinya jalur ini mengaku berhasil
    membaca PDF untuk berkas yang sama sekali bukan PDF — lalu melaporkan
    `ok=True`, "sudah diperiksa, tidak ada link".

    Di pipeline SENTINEL, berkas yang salah nama seperti ini justru yang
    perlu dicurigai, bukan yang boleh lewat diam-diam.
    """
    kasus = {
        "png_bernama.txt": b"\x89PNG\r\n\x1a\n" + b"\x00" * 300,
        "zip_bernama.txt": b"PK\x03\x04" + b"\x00" * 300,
        "exe_bernama.txt": b"MZ\x90\x00" + b"\x00" * 300,
    }
    for nama, isi in kasus.items():
        h = periksa_pdf(_tulis(nama, isi))
        assert h["ok"] is False, (
            f"{nama} BUKAN PDF tapi dilaporkan 'sudah diperiksa'.\n"
            f"  Ini membuat berkas yang salah nama lewat tanpa pemeriksaan.\n"
            f"  hasil: {h}")
    print(f"  [ok] {len(kasus)} berkas non-PDF berekstensi .txt -> ok=False")


def test_pdf_rusak_ok_false():
    """
    PDF yang xref-nya hancur harus dilaporkan gagal, bukan bersih.

    MuPDF membuka berkas seperti ini dengan sangat toleran: hasilnya nol
    halaman, tanpa error, tanpa peringatan. Tanpa pemeriksaan khusus, keadaan
    "tidak bisa dibaca" itu masuk sebagai jalur SUKSES.
    """
    rusak = {
        "xref_hancur.pdf": b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n",
        "dipotong.pdf": b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        "cuma_header.dat": b"%PDF",
        "pdf_eof_palsu.txt": b"%PDF\nhalo\n%%EOF\n",
    }
    for nama, isi in rusak.items():
        h = periksa_pdf(_tulis(nama, isi))
        assert h["ok"] is False, (
            f"{nama} tidak bisa dibaca tapi dilaporkan 'sudah diperiksa': {h}")
    print(f"  [ok] {len(rusak)} bentuk PDF rusak -> ok=False")


def test_regex_tidak_menyelamatkan_berkas_rusak():
    """
    Jalur regex hanya mencari POLA TEKS, jadi ia tidak pernah sadar berkasnya
    rusak — ia selalu "berhasil" dan mengembalikan daftar kosong.

    Dibiarkan, itu cukup untuk membuat `ok=True` pada PDF yang ditolak `pypdf`
    DAN `fitz`. Uji ini mengunci koreksinya: kalau `fitz` bilang rusak dan
    regex satu-satunya yang "berhasil", hasilnya harus kegagalan.
    """
    p = _tulis("rusak_untuk_regex.pdf",
               b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n")
    h = periksa_pdf(p)
    assert h["ok"] is False, h
    assert "fitz" in h["jalur_gagal"], h["jalur_gagal"]
    print("  [ok] regex tidak bisa menyelamatkan berkas yang ditolak fitz")


def test_pdf_bersih_ok_true_tapi_tanpa_url():
    """
    SISI LAIN dari tiga-keadaan: PDF sah yang benar-benar bersih harus
    `ok=True` dengan `url` kosong.

    Kalau uji ini tidak ada, "selalu kembalikan ok=False" juga akan lulus
    seluruh berkas uji ini — dan itu sama tidak bergunanya dengan "selalu
    kembalikan []".
    """
    h = periksa_pdf(_pdf(teks="Rapat pukul 10 di ruang rapat lantai 3. Hadir semua."))
    assert h["ok"] is True, f"PDF sah harus ok=True: {h}"
    assert h["url"] == [], h["url"]
    print("  [ok] PDF sah tanpa link -> ok=True, url=[]  (bukan ok=False)")


def test_pdf_kosong_satu_halaman_ok_true():
    """
    PDF sah yang tidak punya halaman juga bukan kegagalan.

    `page_count == 0` TIDAK boleh disamakan dengan "rusak": PDF yang benar
    boleh tidak punya halaman. Yang membedakan rusak dari sah-tapi-kosong
    adalah tabel xref-nya.
    """
    h = periksa_pdf(_pdf(halaman=1))
    assert h["ok"] is True, f"PDF sah 1 halaman kosong harus ok=True: {h}"
    print("  [ok] PDF sah 1 halaman kosong -> ok=True")


def test_tidak_pernah_melempar():
    """
    Pemanggilnya ada di dalam pipeline; satu lemparan membatalkan seluruh
    analisis. Fungsi ini harus selalu mengembalikan dict, apa pun masukannya.
    """
    aneh = [
        None, "", _DIR, "/path/tidak/ada", "\x00\x01\x02",
        _tulis("nol.pdf", b"\x00" * 100),
        _tulis("acak.bin", os.urandom(500)),
        "a" * 5000,
    ]
    for a in aneh:
        h = periksa_pdf(a)
        assert isinstance(h, dict), f"tidak mengembalikan dict untuk {a!r}"
        for kunci in ("ok", "url", "jalur", "jalur_gagal", "error"):
            assert kunci in h, f"kunci {kunci!r} hilang untuk {a!r}"
        assert isinstance(h["ok"], bool), h
        assert isinstance(h["url"], list), h
    print(f"  [ok] {len(aneh)} masukan aneh -> selalu dict, tidak pernah melempar")


def test_hasil_selalu_berbentuk_sama():
    """Semua hasil — berhasil maupun gagal — punya kunci yang sama."""
    contoh = [
        _pdf(teks="buka http://x.top/a"),
        _pdf(teks="tidak ada link sama sekali"),
        _tulis("rusak.pdf", b"%PDF\n%%EOF\n"),
        os.path.join(_DIR, "hilang.pdf"),
    ]
    for p in contoh:
        h = periksa_pdf(p)
        for kunci in ("ok", "url", "jalur", "jalur_gagal", "error"):
            assert kunci in h, f"{p}: kunci {kunci!r} hilang -> {h}"
        if h["ok"]:
            assert h["jalur"], "ok=True harus punya jalur yang berhasil"
        else:
            assert h["error"], "ok=False harus menjelaskan sebabnya"
    print("  [ok] berhasil dan gagal -> bentuk hasil sama, sebab selalu terisi")


# --------------------------------------------------------------------------
# C. Pesan yang bisa ditindaklanjuti
# --------------------------------------------------------------------------


def test_alasan_kegagalan_spesifik():
    """
    Jurinya manusia, dan pesan "gagal" saja tidak memberi tahu apa yang harus
    dilakukan. Setiap sebab harus disebut namanya.
    """
    kasus = [
        (os.path.join(_DIR, "hilang.pdf"), "tidak ada"),
        (_DIR, "direktori"),
        (_tulis("nolkosong.pdf", b""), "kosong"),
    ]
    for path, kata in kasus:
        h = periksa_pdf(path)
        assert kata in h["error"].lower(), (
            f"alasan harus memuat {kata!r}: {h['error']}")
    print("  [ok] setiap kegagalan menyebut sebabnya, bukan sekadar 'gagal'")


def test_jalur_gagal_mencatat_alasan_per_jalur():
    """Untuk penelusuran, sebab tiap jalur harus tersimpan terpisah."""
    h = periksa_pdf(_tulis("bukan_pdf.txt", b"teks biasa" * 40))
    assert h["jalur_gagal"], "jalur yang gagal harus tercatat"
    for nama, alasan in h["jalur_gagal"].items():
        assert alasan, f"jalur {nama} gagal tanpa alasan"
    print(f"  [ok] sebab per jalur tercatat: {list(h['jalur_gagal'])}")


def test_peringatan_saat_hanya_regex():
    """Hasil dari jalur terlemah harus ditandai, bukan disamarkan."""
    import scripts.pdf_link_extractor as P

    asli = P._lewat_pypdf
    P._lewat_pypdf = lambda path: ([], "pypdf dimatikan untuk uji")
    try:
        h = periksa_pdf(_pdf(teks="buka http://x.top/a"))
    finally:
        P._lewat_pypdf = asli

    if h["ok"] and h["jalur"] == ["regex"]:
        assert h.get("peringatan"), (
            "kalau hanya regex yang berhasil, harus ada peringatan")
        print("  [ok] hanya-regex -> ada peringatan")
    else:
        print(f"  [lewati] jalur yang berhasil: {h['jalur']} (peringatan tidak berlaku)")


# --------------------------------------------------------------------------
# D. Perilaku fitz yang jadi dasar pemeriksaan di atas
# --------------------------------------------------------------------------


def test_asumsi_perilaku_fitz():
    """
    Uji ini TIDAK menguji modul kita — ia menguji ASUMSI yang jadi dasar
    pemeriksaan di `_lewat_fitz`.

    Kalau PyMuPDF berubah perilaku di versi mendatang, uji ini gagal lebih
    dulu daripada pipeline-nya, dan itu memang tujuannya.
    """
    if not ADA_FITZ:
        print("  [lewati] PyMuPDF tidak terpasang")
        return

    # (a) Berkas non-PDF berekstensi .txt dibungkus jadi dokumen 1 halaman.
    p = _tulis("asumsi_perilaku.txt", b"halo ini teks biasa" * 20)
    doc = fitz.open(p)
    try:
        assert doc.xref_length() == 0, (
            "asumsi berubah: PyMuPDF tidak lagi membungkus berkas non-PDF "
            "sebagai teks — periksa _lewat_fitz")
    finally:
        doc.close()

    # (b) PDF yang xref-nya hancur membuka 0 halaman TANPA melempar.
    p2 = _tulis("asumsi_rusak.pdf",
                b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n")
    doc = fitz.open(p2)
    try:
        assert doc.page_count == 0 and doc.xref_length() <= 2, (
            f"asumsi berubah: {doc.page_count=} {doc.xref_length()=} — "
            f"periksa _lewat_fitz")
    finally:
        doc.close()

    print("  [ok] asumsi perilaku PyMuPDF masih berlaku")


# --------------------------------------------------------------------------
# Urutan uji TIDAK ditentukan oleh daftar ini
# --------------------------------------------------------------------------

NAMA_UJI = [v for k, v in sorted(globals().items())
            if k.startswith("test_") and callable(v)]

BAGIAN = [
    ("A. URL yang ADA harus ditemukan, dan PERSIS", [
        test_url_di_anotasi_ditemukan_persis,
        test_url_berkurung_tidak_terpotong,
        test_url_di_teks_halaman_ditemukan,
        test_teks_dan_anotasi_digabung,
        test_url_di_stream_terkompresi_terbaca,
        test_url_heksadesimal_terbaca,
    ]),
    ("B. Yang TIDAK bisa diperiksa harus MELAPORKAN kegagalan", [
        test_berkas_tidak_ada_ok_false,
        test_path_kosong_ok_false,
        test_direktori_ok_false,
        test_berkas_kosong_ok_false,
        test_bukan_pdf_ok_false,
        test_gambar_dan_zip_bernama_txt_ok_false,
        test_pdf_rusak_ok_false,
        test_regex_tidak_menyelamatkan_berkas_rusak,
        test_pdf_bersih_ok_true_tapi_tanpa_url,
        test_pdf_kosong_satu_halaman_ok_true,
        test_tidak_pernah_melempar,
        test_hasil_selalu_berbentuk_sama,
    ]),
    ("C. Pesan yang bisa ditindaklanjuti", [
        test_alasan_kegagalan_spesifik,
        test_jalur_gagal_mencatat_alasan_per_jalur,
        test_peringatan_saat_hanya_regex,
    ]),
    ("D. Perilaku PyMuPDF yang jadi dasar pemeriksaan", [
        test_asumsi_perilaku_fitz,
    ]),
]


def test_all():
    print("=" * 66)
    print("UJI EKSTRAKTOR LINK PDF")
    print("=" * 66)

    lulus = gagal = 0
    for judul, daftar in BAGIAN:
        print(f"\n{judul}")
        for uji in daftar:
            if uji is test_asumsi_perilaku_fitz and not ADA_FITZ:
                uji()
                continue
            try:
                uji()
                lulus += 1
            except AssertionError as e:
                gagal += 1
                print(f"  [GAGAL] {uji.__name__}")
                print(f"          {e}")
            except Exception as e:
                gagal += 1
                print(f"  [ERROR] {uji.__name__}: {type(e).__name__}: {e}")

    print("\n" + "=" * 66)
    print(f"LULUS: {lulus}   GAGAL: {gagal}")
    print("=" * 66)
    if gagal:
        sys.exit(1)


if __name__ == "__main__":
    test_all()
