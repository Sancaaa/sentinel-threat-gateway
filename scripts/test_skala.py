"""
Uji Fase 6 — skala (docs/RENCANA_PEMINDAI_FILE.md §6 K7 + antrean persisten).

Jalankan: python -m pytest scripts/test_skala.py -q
"""
import sqlite3
import sys
import threading
import time
from pathlib import Path
from unittest.mock import Mock

import pytest

ROOT = Path(__file__).resolve().parents[1]
for p in (ROOT, ROOT / "scripts"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from test_status_contract import core, ingest, OWNER, MESSAGE_ID  # noqa: E402,F401
from test_file_scanner import _file_karantina, PDF_MINI  # noqa: E402


def _hermes_lambat(detik, hitung=None):
    kunci = threading.Lock()
    aktif = {"n": 0, "maks": 0}

    def f(*a, **k):
        with kunci:
            aktif["n"] += 1
            aktif["maks"] = max(aktif["maks"], aktif["n"])
        time.sleep(detik)
        with kunci:
            aktif["n"] -= 1
        return {"ok": True, "alert": "laporan hermes", "status": "SUSPICIOUS", "trace": []}
    return f, aktif


def _paralel(fungsi, n):
    th = [threading.Thread(target=fungsi, args=(i,)) for i in range(n)]
    [t.start() for t in th]
    [t.join(30) for t in th]


# ─── K7: batas analisis bersamaan ───────────────────────────────────────

def test_k7_analisis_bersamaan_dibatasi(core, monkeypatch):
    monkeypatch.setattr(core, "_SLOT_ANALISIS", threading.BoundedSemaphore(2))
    f, aktif = _hermes_lambat(0.3)
    core.run_hermes_agent.side_effect = f
    _paralel(lambda i: core.process_threat_pipeline(
        f"62811100000{i}", "whatsapp", None, [f"https://beda{i}.invalid/"], "X", "", f"M{i}"), 6)
    assert aktif["maks"] == 2, "Tidak boleh lebih dari 2 analisis bersamaan"
    assert core.send_alert_to_user.call_count == 6, "Semua pesan tetap mendapat alert"


def test_k7_waktu_antre_tidak_memotong_jatah_hermes(core, monkeypatch):
    # Slot 1, Hermes 2 dtk, batas pipeline 5 dtk. Pesan kedua antre ±2 dtk.
    #   benar (dihitung setelah dapat slot): jatah Hermes = 5-2 = 3 dtk  -> lolos
    #   salah (dihitung dari awal)         : jatah = maks(1, 5-2-2) = 1 dtk
    #                                        (+0,5 toleransi) < 2 dtk -> ringkasan
    # Margin sengaja lebar di kedua sisi supaya tidak bergantung pada race.
    monkeypatch.setattr(core, "_SLOT_ANALISIS", threading.BoundedSemaphore(1))
    monkeypatch.setattr(core, "BATAS_PIPELINE_DETIK", 5)
    f, _ = _hermes_lambat(2.0)
    core.run_hermes_agent.side_effect = f
    _paralel(lambda i: core.process_threat_pipeline(
        f"62811100000{i}", "whatsapp", None, [f"https://antre{i}.invalid/"], "X", "", f"M{i}"), 2)
    teks = [c.args[2] for c in core.send_alert_to_user.call_args_list]
    # Laporan Hermes dihias Core (status + ringkasan); yang diuji: bukan ringkasan pemindai.
    assert len(teks) == 2 and all(t.endswith("laporan hermes") for t in teks), teks


# ─── Antrean persisten ──────────────────────────────────────────────────

def _tunggu_kosong(core, batas=10):
    t0 = time.monotonic()
    while core._antrean().jumlah() and time.monotonic() - t0 < batas:
        time.sleep(0.05)
    time.sleep(0.1)


def _data(**x):
    d = {"sender_id": OWNER, "platform": "whatsapp", "file_path": None,
         "urls": ["https://tertinggal.invalid/"], "original_sender": "X",
         "original_message": "", "msg_id": "TERTINGGAL-1", "lampiran_dilewati": None}
    d.update(x)
    return d


def test_ingest_tercatat_lalu_dihapus_setelah_selesai(core, monkeypatch):
    selama = []
    asli = core.process_threat_pipeline

    def rekam(*a, **k):
        selama.append(core._antrean().jumlah())  # harus sudah tercatat saat dianalisis
        return asli(*a, **k)

    monkeypatch.setattr(core, "process_threat_pipeline", rekam)
    assert ingest(core).status_code == 200
    assert selama == [1], "Pekerjaan harus tercatat SEBELUM dianalisis"
    assert core._antrean().jumlah() == 0, "dan dihapus SETELAH selesai"


def test_pekerjaan_tertinggal_dijalankan_ulang(core):
    # Seolah Core mati SETELAH mencatat, SEBELUM menganalisis.
    core._antrean().tambah(_data())
    core._pulihkan_antrean()
    _tunggu_kosong(core)
    core.run_hermes_agent.assert_called_once()
    assert core.run_hermes_agent.call_args.args[0]["pesan_pengirim"] == "-"
    assert core._antrean().jumlah() == 0


def test_startup_memanggil_pemulihan(core, monkeypatch):
    from fastapi.testclient import TestClient
    pulih = Mock()
    monkeypatch.setattr(core, "_pulihkan_antrean", pulih)
    with TestClient(core.app):
        pass
    pulih.assert_called_once()


def test_poison_job_tidak_diulang_tanpa_akhir(core):
    i = core._antrean().tambah(_data())
    for _ in range(3):
        core._antrean().mulai(i)
    core._pulihkan_antrean()
    time.sleep(0.3)
    core.run_hermes_agent.assert_not_called()
    assert core._antrean().jumlah() == 0


def test_pekerjaan_kedaluwarsa_dibuang(core):
    i = core._antrean().tambah(_data())
    db = sqlite3.connect(core.ANTREAN_DB)
    db.execute("UPDATE pekerjaan SET dibuat = dibuat - 2 * 86400 WHERE id = ?", (i,))
    db.commit()
    db.close()
    core._pulihkan_antrean()
    time.sleep(0.3)
    core.run_hermes_agent.assert_not_called()
    assert core._antrean().jumlah() == 0


def test_pemulihan_berkas_hilang_tetap_dilaporkan(core):
    p = _file_karantina(core, "1_ab_Undangan.apk", b"x")
    Path(p).unlink()
    core._antrean().tambah(_data(file_path=p, urls=[]))
    core._pulihkan_antrean()
    _tunggu_kosong(core)
    konteks = core.run_hermes_agent.call_args.args[0]
    t = [x for x in konteks["temuan_file"] if x["kode"] == "LAMPIRAN_TIDAK_DIPINDAI"]
    assert t and "hilang" in t[0]["penjelasan"] and t[0]["tingkat"] == "HIGH"
    assert core.send_alert_to_user.call_count == 1


def test_pemulihan_dengan_berkas_masih_ada(core):
    p = _file_karantina(core, "1_ab_Laporan.pdf", PDF_MINI)
    core._antrean().tambah(_data(file_path=p, urls=[]))
    core._pulihkan_antrean()
    _tunggu_kosong(core)
    konteks = core.run_hermes_agent.call_args.args[0]
    assert konteks["temuan"]["jenis_file"]["jenis"] == "pdf"
    assert not Path(p).exists(), "Berkas karantina dibersihkan setelah pemulihan"


def test_pipeline_crash_tetap_keluar_dari_antrean(core, monkeypatch):
    # Exception biasa (bukan kematian proses) tidak boleh membuat pekerjaan
    # diulang di setiap restart.
    monkeypatch.setattr(core, "sha256_file", Mock(side_effect=RuntimeError("x")))
    p = _file_karantina(core, "1_ab_a.pdf", PDF_MINI)
    i = core._antrean().tambah(_data(file_path=p))
    core._jalankan_pekerjaan(i, _data(file_path=p))
    assert core._antrean().jumlah() == 0


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
