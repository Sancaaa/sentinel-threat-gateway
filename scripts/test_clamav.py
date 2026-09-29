"""
Uji ClamAV dan MalwareBazaar (docs/RENCANA_PEMINDAI_FILE.md Fase 4).

Tiga lapis:
  1. Server clamd TIRUAN (protokol INSTREAM asli) — semua keadaan: bersih,
     terdeteksi, batas ukuran, koneksi ditolak, tidak menjawab.
  2. MalwareBazaar dengan respons HTTP tiruan.
  3. clamd SUNGGUHAN — aktif kalau SENTINEL_CLAMD_NYATA=host:port (CI Linux dan
     uji lokal). clamd dijalankan dengan scripts/clamav_uji/ (signature uji
     yang tidak berbahaya), jadi hasilnya pasti tanpa unduhan database.

Jalankan: python -m pytest scripts/test_clamav.py -q
"""
import io
import os
import socket
import struct
import sys
import threading
import zipfile
from pathlib import Path
from unittest.mock import Mock

import pytest

ROOT = Path(__file__).resolve().parents[1]
for p in (ROOT, ROOT / "scripts"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from scripts import clamav_client as C, malwarebazaar_client as MB, file_scanner  # noqa: E402
from test_file_scanner import vt_tiruan  # noqa: E402

PENANDA = b"SENTINEL-CLAMAV-UJI-PENANDA-7f3a9c"


# ─── 1. Server clamd tiruan ─────────────────────────────────────────────

class ClamdTiruan:
    """Meniru clamd: zPING, zVERSION, zINSTREAM (potongan 4-byte big-endian)."""

    def __init__(self, mode="normal", batas=10 * 1024 * 1024, balasan=None):
        self.mode, self.batas, self.diterima, self.balasan = mode, batas, [], balasan
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(8)
        self.port = self.srv.getsockname()[1]
        threading.Thread(target=self._layani, daemon=True).start()

    def _baca(self, c, n):
        data = b""
        while len(data) < n:
            p = c.recv(n - len(data))
            if not p:
                raise ConnectionError
            data += p
        return data

    def _layani(self):
        while True:
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            with c:
                try:
                    cmd = b""
                    while not cmd.endswith(b"\0"):
                        cmd += c.recv(1)
                    if self.mode == "diam":
                        threading.Event().wait(5)
                        continue
                    if cmd == b"zPING\0":
                        c.sendall(b"PONG\0")
                    elif cmd == b"zVERSION\0":
                        c.sendall(b"ClamAV 1.4.3/Tiruan\0")
                    elif cmd == b"zINSTREAM\0":
                        isi = b""
                        while True:
                            n = struct.unpack("!I", self._baca(c, 4))[0]
                            if n == 0:
                                break
                            isi += self._baca(c, n)
                            if len(isi) > self.batas:
                                c.sendall(b"INSTREAM size limit exceeded. ERROR\0")
                                break
                        else:
                            pass
                        if self.balasan is not None:  # balasan clamd tertentu (mis. ERROR)
                            c.sendall(self.balasan + b"\0")
                        elif len(isi) <= self.batas:
                            self.diterima.append(isi)
                            c.sendall(b"stream: Sentinel.Uji.Penanda FOUND\0" if PENANDA in isi
                                      else b"stream: OK\0")
                except (ConnectionError, OSError):
                    pass

    def tutup(self):
        self.srv.close()


@pytest.fixture
def clamd(monkeypatch):
    srv = ClamdTiruan()
    monkeypatch.delenv("CLAMD_SOCKET", raising=False)
    monkeypatch.setenv("CLAMD_HOST", "127.0.0.1")
    monkeypatch.setenv("CLAMD_PORT", str(srv.port))
    yield srv
    srv.tutup()


def tulis(tmp_path, nama, data):
    p = tmp_path / nama
    p.write_bytes(data)
    return str(p)


def test_ping_dan_versi(clamd):
    assert C.ping() is True
    assert "ClamAV" in C.versi()


def test_bersih(clamd, tmp_path):
    r = C.pindai_berkas(tulis(tmp_path, "a.txt", b"halo" * 50_000))
    assert r == {"status": "SUCCESS", "checked": True, "found": False}
    assert clamd.diterima[0] == b"halo" * 50_000   # isi utuh terkirim lewat potongan


def test_terdeteksi(clamd, tmp_path):
    r = C.pindai_berkas(tulis(tmp_path, "a.bin", b"xx" + PENANDA + b"yy"))
    assert r["checked"] and r["found"] and r["nama"] == "Sentinel.Uji.Penanda"


def test_batas_ukuran_bukan_bersih(monkeypatch, tmp_path):
    srv = ClamdTiruan(batas=1000)
    monkeypatch.setenv("CLAMD_HOST", "127.0.0.1")
    monkeypatch.setenv("CLAMD_PORT", str(srv.port))
    r = C.pindai_berkas(tulis(tmp_path, "besar.bin", b"a" * 200_000))
    srv.tutup()
    assert r["checked"] is False
    assert "StreamMaxLength" in r["error"] or "Gagal" in r["error"]


@pytest.mark.parametrize("balasan", [
    b"INSTREAM size limit exceeded. ERROR",     # batas ukuran dibalas (tanpa memutus)
    b"Can't allocate memory ERROR",             # clamd kehabisan memori
    b"stream: Heuristics.Limits.Exceeded ERROR",
    b"",                                        # balasan kosong
])
def test_balasan_error_clamd_bukan_bersih(monkeypatch, tmp_path, balasan):
    srv = ClamdTiruan(balasan=balasan)
    monkeypatch.setenv("CLAMD_HOST", "127.0.0.1")
    monkeypatch.setenv("CLAMD_PORT", str(srv.port))
    r = C.pindai_berkas(tulis(tmp_path, "a.txt", b"halo"))
    srv.tutup()
    assert r["checked"] is False, (balasan, r)


def test_koneksi_ditolak_bukan_bersih(monkeypatch, tmp_path):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()  # port kosong -> ditolak
    monkeypatch.setenv("CLAMD_HOST", "127.0.0.1")
    monkeypatch.setenv("CLAMD_PORT", str(port))
    r = C.pindai_berkas(tulis(tmp_path, "a.txt", b"x"))
    assert r["checked"] is False and r["status"] == "ERROR"


def test_clamd_tidak_menjawab_berbatas_waktu(monkeypatch, tmp_path):
    srv = ClamdTiruan(mode="diam")
    monkeypatch.setenv("CLAMD_HOST", "127.0.0.1")
    monkeypatch.setenv("CLAMD_PORT", str(srv.port))
    r = C.pindai_berkas(tulis(tmp_path, "a.txt", b"x"), timeout=0.5)
    srv.tutup()
    assert r["checked"] is False and "tidak menjawab" in r["error"]


def test_tidak_dikonfigurasi_skipped(monkeypatch, tmp_path):
    for v in ("CLAMD_SOCKET", "CLAMD_HOST"):
        monkeypatch.delenv(v, raising=False)
    monkeypatch.setattr(C, "SOCKET_BAWAAN", ())
    r = C.pindai_berkas(tulis(tmp_path, "a.txt", b"x"))
    assert r["status"] == "SKIPPED" and r["checked"] is False


def test_pemindai_file_memakai_clamav(clamd, tmp_path):
    h = file_scanner.pindai_file(tulis(tmp_path, "foto.jpg", b"\xff\xd8\xff" + PENANDA),
                                 vt=vt_tiruan(), log=lambda *_: None)
    t = [x for x in h["temuan"] if x["kode"] == "CLAMAV_TERDETEKSI"]
    assert t and t[0]["tingkat"] == "CRITICAL" and "Sentinel.Uji.Penanda" in t[0]["penjelasan"]


def test_clamav_mati_tidak_jadi_temuan_dan_tercatat(monkeypatch, tmp_path):
    monkeypatch.setenv("CLAMD_HOST", "127.0.0.1")
    monkeypatch.setenv("CLAMD_PORT", "1")
    h = file_scanner.pindai_file(tulis(tmp_path, "a.pdf", b"%PDF-1.4\n%%EOF"),
                                 vt=vt_tiruan(), log=lambda *_: None)
    assert h["threat_findings"]["clamav_checked"] is False
    assert "CLAMAV_TERDETEKSI" not in {t["kode"] for t in h["temuan"]}


# ─── 2. MalwareBazaar ───────────────────────────────────────────────────

def _resp(status=200, json=None):
    r = Mock(status_code=status)
    r.json.return_value = json
    return r


@pytest.mark.parametrize("resp,harap", [
    (_resp(json={"query_status": "ok", "data": [{"signature": "SpyNote", "tags": ["apk", "rat"]}]}),
     {"checked": True, "found": True, "signature": "SpyNote"}),
    (_resp(json={"query_status": "hash_not_found"}), {"checked": True, "found": False}),
    (_resp(status=401), {"checked": False}),
    (_resp(json={"query_status": "illegal_hash"}), {"checked": False}),
])
def test_malwarebazaar_keadaan(monkeypatch, resp, harap):
    monkeypatch.setattr(MB.requests, "post", Mock(return_value=resp))
    r = MB.cek_hash_mb("a" * 64, api_key="k")
    for k, v in harap.items():
        assert r[k] == v


def test_malwarebazaar_tanpa_key_dan_jaringan_mati(monkeypatch):
    assert MB.cek_hash_mb("a" * 64, api_key="")["status"] == "SKIPPED"
    monkeypatch.setattr(MB.requests, "post", Mock(side_effect=OSError("gagal kunci-rahasia")))
    r = MB.cek_hash_mb("a" * 64, api_key="kunci-rahasia")
    assert r["checked"] is False and "kunci-rahasia" not in r["error"]


def test_malwarebazaar_hanya_kirim_hash(monkeypatch, tmp_path):
    post = Mock(return_value=_resp(json={"query_status": "hash_not_found"}))
    monkeypatch.setattr(MB.requests, "post", post)
    MB.cek_hash_mb("b" * 64, api_key="k")
    assert post.call_args.kwargs["data"] == {"query": "get_info", "hash": "b" * 64}
    assert "files" not in post.call_args.kwargs


def test_pemindai_file_memakai_malwarebazaar(tmp_path):
    mb = Mock(return_value={"status": "SUCCESS", "checked": True, "found": True,
                            "signature": "SpyNote", "tags": ["apk"]})
    from scripts import fixture_apk as F
    h = file_scanner.pindai_file(tulis(tmp_path, "a.apk", F.apk()), vt=vt_tiruan(), mb=mb,
                                 log=lambda *_: None)
    assert {t["kode"]: t["tingkat"] for t in h["temuan"]}["MB_TERDETEKSI"] == "CRITICAL"


# ─── Pipeline Core ──────────────────────────────────────────────────────

from test_status_contract import core, OWNER, MESSAGE_ID  # noqa: E402,F401
from test_file_scanner import _file_karantina  # noqa: E402


def test_pipeline_clamav_alert_cadangan_bila_hermes_gagal(core, clamd, monkeypatch):
    # CRITICAL pun kini diselidiki Hermes; Hermes gagal -> alert cadangan
    # dari pemindai. Yang diuji di sini: isi alert cadangan itu.
    core.run_hermes_agent.return_value["alert"] = ""
    monkeypatch.setattr(file_scanner, "_vt_bawaan", lambda: vt_tiruan(
        hash_result={"status": "SKIPPED", "checked": False, "error": "uji"}))
    p = _file_karantina(core, "1_ab_Dokumen.pdf", b"%PDF-1.4\n" + PENANDA + b"\n%%EOF")
    core.process_threat_pipeline(OWNER, "whatsapp", p, [], "X", "", MESSAGE_ID)
    core.run_hermes_agent.assert_called_once()
    teks = core.send_alert_to_user.call_args.args[2]
    assert "BAHAYA" in teks and "Sentinel.Uji.Penanda" in teks


# ─── 3. clamd SUNGGUHAN ─────────────────────────────────────────────────

NYATA = os.getenv("SENTINEL_CLAMD_NYATA", "")
perlu_clamd = pytest.mark.skipif(not NYATA, reason="SENTINEL_CLAMD_NYATA tidak diset")


@pytest.fixture
def clamd_nyata(monkeypatch):
    host, _, port = NYATA.partition(":")
    monkeypatch.delenv("CLAMD_SOCKET", raising=False)
    monkeypatch.setenv("CLAMD_HOST", host)
    monkeypatch.setenv("CLAMD_PORT", port or "3310")
    assert C.ping(), f"clamd sungguhan di {NYATA} tidak menjawab PING"


@perlu_clamd
def test_nyata_versi(clamd_nyata):
    print("versi clamd:", C.versi())
    assert C.versi().startswith("ClamAV")


@perlu_clamd
def test_nyata_bersih(clamd_nyata, tmp_path):
    r = C.pindai_berkas(tulis(tmp_path, "surat.txt", b"Surat undangan rapat RT jam 19.00"))
    assert r["checked"] and not r["found"]


@perlu_clamd
@pytest.mark.parametrize("nama,buat", [
    ("mentah.bin", lambda: b"awal " + PENANDA + b" akhir"),
    ("berganti_nama.pdf", lambda: PENANDA),
    ("di_dalam.zip", lambda: _zip({"isi/dokumen.txt": b"xx" + PENANDA})),
    ("zip_bersarang.zip", lambda: _zip({"dalam.zip": _zip({"a.txt": PENANDA})})),
])
def test_nyata_terdeteksi(clamd_nyata, tmp_path, nama, buat):
    r = C.pindai_berkas(tulis(tmp_path, nama, buat()))
    assert r["checked"] and r["found"], r
    assert r["nama"].startswith("Sentinel.Uji.Penanda")


@perlu_clamd
@pytest.mark.skipif(os.name == "nt", reason="Windows Defender menghapus EICAR begitu ditulis ke disk")
def test_nyata_eicar(clamd_nyata, tmp_path):
    eicar = (r"X5O!P%@AP[4\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*").encode()
    for nama, data in (("eicar.com", eicar), ("eicar.zip", _zip({"eicar.com": eicar})),
                       ("Laporan.pdf", eicar)):
        r = C.pindai_berkas(tulis(tmp_path, nama, data))
        assert r["checked"] and r["found"], (nama, r)


@perlu_clamd
def test_nyata_file_besar_di_bawah_batas_tetap_terdeteksi(clamd_nyata, tmp_path):
    # 30 MB = di atas batas bawaan clamd (25 MB), di bawah konfigurasi 40M.
    r = C.pindai_berkas(tulis(tmp_path, "besar.bin", PENANDA + os.urandom(30 * 1024 * 1024)))
    assert r["checked"] and r["found"], r


@perlu_clamd
def test_nyata_melewati_streammaxlength_bukan_bersih(clamd_nyata, tmp_path):
    # clamd sungguhan MEMUTUS koneksi (bukan membalas "size limit").
    r = C.pindai_berkas(tulis(tmp_path, "raksasa.bin", PENANDA + os.urandom(41 * 1024 * 1024)))
    assert r["checked"] is False and "StreamMaxLength" in r["error"], r


@perlu_clamd
def test_nyata_pipeline_core_lengkap(clamd_nyata, core, monkeypatch):
    # Dari pesan masuk sampai alert: Core -> pemindai file -> clamd sungguhan.
    monkeypatch.setattr(file_scanner, "_vt_bawaan", lambda: vt_tiruan(
        hash_result={"status": "SKIPPED", "checked": False, "error": "uji"}))
    p = _file_karantina(core, "1_ab_Invoice.zip", _zip({"Invoice.pdf": b"%PDF-1.4\n" + PENANDA}))
    core.process_threat_pipeline(OWNER, "whatsapp", p, [], "X", "", MESSAGE_ID)
    core.run_hermes_agent.assert_not_called()
    teks = core.send_alert_to_user.call_args.args[2]
    assert "BAHAYA" in teks and "Sentinel.Uji.Penanda" in teks


@perlu_clamd
def test_nyata_pipeline_lengkap(clamd_nyata, tmp_path):
    h = file_scanner.pindai_file(tulis(tmp_path, "Undangan.zip", _zip({"Undangan.pdf": PENANDA})),
                                 vt=vt_tiruan(), log=lambda *_: None)
    assert "CLAMAV_TERDETEKSI" in {t["kode"] for t in h["temuan"]}


def _zip(entri):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for n, d in entri.items():
            z.writestr(n, d)
    return buf.getvalue()


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
