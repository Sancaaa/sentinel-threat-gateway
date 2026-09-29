"""
Uji pemindai isi file (docs/RENCANA_PEMINDAI_FILE.md). Offline: VirusTotal,
LLM, dan pengiriman ditiru. Sampel hanya file buatan sendiri yang meniru POLA
berbahaya — tidak ada malware sungguhan.

Jalankan: python -m pytest scripts/test_file_scanner.py -q
"""
import io
import os
import sys
import zipfile
from pathlib import Path
from unittest.mock import Mock

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

from scripts import file_type, file_scanner, vt_client  # noqa: E402


# ─── Pembuat sampel ──────────────────────────────────────────────────────

def tulis(tmp_path, nama, data: bytes) -> str:
    p = tmp_path / nama
    p.write_bytes(data)
    return str(p)


def zip_bytes(entri: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for nama, isi in entri.items():
            z.writestr(nama, isi)
    return buf.getvalue()


APK = zip_bytes({"AndroidManifest.xml": b"\x03\x00\x08\x00", "classes.dex": b"dex\n035\x00"})
DOCX = zip_bytes({"[Content_Types].xml": b"<Types/>", "word/document.xml": b"<w:document/>"})
EXE = b"MZ\x90\x00" + b"\x00" * 60 + b"PE\x00\x00"
PDF_MINI = (b"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n"
            b"2 0 obj<</Type/Pages/Kids[]/Count 0>>endobj\ntrailer<</Root 1 0 R>>\n%%EOF")


def vt_tiruan(hash_result=None, upload_result=None):
    return {
        "hash": Mock(return_value=hash_result or {"status": "SUCCESS", "checked": True, "found": False}),
        "upload": Mock(return_value=upload_result or {
            "status": "SUCCESS", "checked": False, "pending": True,
            "analysis_id": "AN-1", "id": "AN-1", "type": "analysis"}),
    }


def kode(hasil):
    return {t["kode"]: t["tingkat"] for t in hasil["temuan"]}


# ─── B2: jenis file dari isi ─────────────────────────────────────────────

@pytest.mark.parametrize("nama,data,jenis", [
    ("a.pdf", PDF_MINI, "pdf"),
    ("a.apk", APK, "apk"),
    ("Undangan.APK", APK, "apk"),          # huruf besar dulu lolos cek VT
    ("a.docx", DOCX, "office"),
    ("a.zip", zip_bytes({"foto.jpg": b"\xff\xd8\xff"}), "zip"),
    ("a.exe", EXE, "exe"),
    ("a.html", b"<!DOCTYPE html><html><form></form></html>", "html"),
    ("a.svg", b"<svg xmlns='http://www.w3.org/2000/svg'><script/></svg>", "svg"),
    ("a.png", b"\x89PNG\r\n\x1a\n" + b"\x00" * 20, "gambar"),
    ("a.bat", b"@echo off\r\ndel *.*\r\n", "skrip"),
    ("tanpa_ekstensi", APK, "apk"),
])
def test_jenis_dari_isi(tmp_path, nama, data, jenis):
    assert file_type.kenali_jenis(tulis(tmp_path, nama, data))["jenis"] == jenis


@pytest.mark.parametrize("nama,data,menyamar", [
    ("Undangan.pdf", APK, True),
    ("foto.jpg", EXE, True),
    ("invoice.docx", EXE, True),
    ("a.apk", APK, False),
    ("a.docx", DOCX, False),
    ("arsip.docx", zip_bytes({"x.txt": b"x"}), False),   # nama salah, bukan program
])
def test_penyamaran(tmp_path, nama, data, menyamar):
    assert file_type.kenali_jenis(tulis(tmp_path, nama, data))["menyamar"] is menyamar


def test_file_tidak_ada_tidak_melempar():
    assert file_type.kenali_jenis("/tidak/ada.bin")["jenis"] == "tidak_dikenal"


# ─── B1: tanda terima upload VirusTotal BUKAN vonis bersih ──────────────

def test_upload_vt_adalah_tanda_terima_bukan_hasil(monkeypatch, tmp_path):
    resp = Mock(status_code=200)
    resp.json.return_value = {"data": {"type": "analysis", "id": "AN-9"}}
    monkeypatch.setattr(vt_client.requests, "post", Mock(return_value=resp))
    r = vt_client.upload_and_scan_file_vt(tulis(tmp_path, "a.apk", APK), api_key="k")
    assert r["checked"] is False and r["pending"] is True and r["analysis_id"] == "AN-9"
    assert "positives" not in r


@pytest.mark.parametrize("json_resp,harap", [
    ({"data": {"attributes": {"status": "queued", "stats": {}}}},
     {"checked": True, "completed": False}),
    ({"data": {"attributes": {"status": "completed", "stats": {"malicious": 7, "suspicious": 1}}}},
     {"checked": True, "completed": True, "positives": 7, "suspicious": 1}),
])
def test_get_analysis_vt(monkeypatch, json_resp, harap):
    resp = Mock(status_code=200)
    resp.json.return_value = json_resp
    monkeypatch.setattr(vt_client.requests, "get", Mock(return_value=resp))
    r = vt_client.get_analysis_vt("AN-1", api_key="k")
    for k, v in harap.items():
        assert r[k] == v


def test_get_analysis_vt_gagal_tidak_melempar(monkeypatch):
    monkeypatch.setattr(vt_client.requests, "get", Mock(side_effect=OSError("down k")))
    r = vt_client.get_analysis_vt("AN-1", api_key="k")
    assert r["checked"] is False and "k" not in r["error"].replace("***", "").split("down")[-1]
    assert vt_client.get_analysis_vt("AN-1", api_key="")["status"] == "SKIPPED"


def test_program_baru_tidak_dicap_bersih(tmp_path):
    vt = vt_tiruan()
    h = file_scanner.pindai_file(tulis(tmp_path, "a.exe", EXE), vt=vt, log=lambda *_: None)
    vt["upload"].assert_called_once()
    assert h["vt_tertunda"] == {"analysis_id": "AN-1"}
    assert "VT_TERDETEKSI" not in kode(h)
    assert any("BELUM tersedia" in c for c in h["catatan"])


def test_hash_dikenal_berbahaya_critical(tmp_path):
    vt = vt_tiruan(hash_result={"status": "SUCCESS", "checked": True, "found": True,
                                "positives": 12, "top_malware_names": ["Trojan.X"]})
    h = file_scanner.pindai_file(tulis(tmp_path, "a.exe", EXE), vt=vt, log=lambda *_: None)
    assert kode(h)["VT_TERDETEKSI"] == "CRITICAL"
    vt["upload"].assert_not_called()


# ─── B6: dokumen TIDAK PERNAH diunggah ──────────────────────────────────

@pytest.mark.parametrize("nama,data", [
    ("a.pdf", PDF_MINI), ("a.docx", DOCX), ("a.zip", zip_bytes({"ktp.jpg": b"\xff\xd8\xff"})),
])
def test_dokumen_tidak_diunggah(tmp_path, nama, data):
    vt = vt_tiruan()
    file_scanner.pindai_file(tulis(tmp_path, nama, data), vt=vt, log=lambda *_: None)
    vt["hash"].assert_called_once()          # hash boleh (tidak membocorkan isi)
    vt["upload"].assert_not_called()         # isi tidak pernah dikirim


def test_gambar_tidak_dicek_reputasi(tmp_path):
    vt = vt_tiruan()
    file_scanner.pindai_file(tulis(tmp_path, "a.png", b"\x89PNG\r\n\x1a\n" + b"\0" * 20),
                             vt=vt, log=lambda *_: None)
    vt["hash"].assert_not_called()


# ─── Kebijakan program & penyamaran ─────────────────────────────────────

def test_program_windows_minimal_suspicious(tmp_path):
    h = file_scanner.pindai_file(tulis(tmp_path, "a.exe", EXE), vt=vt_tiruan(), log=lambda *_: None)
    assert kode(h)["PROGRAM_DARI_CHAT"] == "SUSPICIOUS"


def test_skrip_minimal_suspicious(tmp_path):
    h = file_scanner.pindai_file(tulis(tmp_path, "hapus.bat", b"@echo off\r\n"),
                                 vt=vt_tiruan(), log=lambda *_: None)
    assert kode(h)["PROGRAM_DARI_CHAT"] == "SUSPICIOUS"


def test_apk_tidak_kena_kebijakan_program(tmp_path):
    h = file_scanner.pindai_file(tulis(tmp_path, "a.apk", APK), vt=vt_tiruan(), log=lambda *_: None)
    assert "PROGRAM_DARI_CHAT" not in kode(h)


def test_apk_menyamar_pdf_critical(tmp_path):
    h = file_scanner.pindai_file(tulis(tmp_path, "Undangan.pdf", APK), vt=vt_tiruan(), log=lambda *_: None)
    assert h["jenis"] == "apk"
    assert kode(h)["FILE_MENYAMAR"] == "CRITICAL"


def test_pemeriksa_rusak_bukan_aman(tmp_path, monkeypatch):
    monkeypatch.setitem(file_scanner.PEMERIKSA, "pdf", Mock(side_effect=RuntimeError("x")))
    h = file_scanner.pindai_file(tulis(tmp_path, "a.pdf", PDF_MINI), vt=vt_tiruan(), log=lambda *_: None)
    assert kode(h)["PEMERIKSA_GAGAL"] == "SUSPICIOUS"


def test_durasi_tercatat(tmp_path):
    h = file_scanner.pindai_file(tulis(tmp_path, "a.pdf", PDF_MINI), vt=vt_tiruan(), log=lambda *_: None)
    assert "kenali-jenis" in h["durasi"] and "periksa-pdf" in h["durasi"]


# ─── Integrasi Core: B1 susulan, B3, B4, B5 ─────────────────────────────

from test_status_contract import core, ingest, OWNER, MESSAGE_ID  # noqa: E402,F401


def _file_karantina(core_mod, nama, data):
    p = Path(core_mod.QUARANTINE_DIR) / nama
    p.write_bytes(data)
    return str(p)


def test_core_cek_ulang_vt_kirim_alert_susulan(core, monkeypatch):
    jadwal = []
    monkeypatch.setattr(core, "_jadwalkan", lambda detik, fn: jadwal.append((detik, fn)))
    monkeypatch.setattr(file_scanner, "_vt_bawaan", lambda: vt_tiruan())
    hasil_vt = iter([{"checked": True, "completed": False},
                     {"checked": True, "completed": True, "positives": 5, "suspicious": 0}])
    monkeypatch.setattr(core, "get_analysis_vt", lambda _id: next(hasil_vt))
    path = _file_karantina(core, "1_ab_Undangan.apk", APK)
    core.process_threat_pipeline(OWNER, "whatsapp", path, [], "X", "", MESSAGE_ID)

    assert jadwal and jadwal[0][0] == core.VT_CEK_ULANG_DETIK[0]
    jadwal.pop(0)[1]()                       # percobaan 1: masih antre -> dijadwal ulang
    assert jadwal and jadwal[0][0] == core.VT_CEK_ULANG_DETIK[1]
    sebelum = core.send_alert_to_user.call_count
    jadwal.pop(0)[1]()                       # percobaan 2: selesai, 5 mesin
    assert core.send_alert_to_user.call_count == sebelum + 1
    teks = core.send_alert_to_user.call_args.args[2]
    assert "PEMBARUAN" in teks and "Undangan.apk" in teks and "5 mesin" in teks


def test_core_vt_bersih_tidak_kirim_susulan(core, monkeypatch):
    jadwal = []
    monkeypatch.setattr(core, "_jadwalkan", lambda detik, fn: jadwal.append(fn))
    monkeypatch.setattr(file_scanner, "_vt_bawaan", lambda: vt_tiruan())
    monkeypatch.setattr(core, "get_analysis_vt",
                        lambda _id: {"checked": True, "completed": True, "positives": 0})
    core.process_threat_pipeline(OWNER, "whatsapp", _file_karantina(core, "a.apk", APK),
                                 [], "X", "", MESSAGE_ID)
    sebelum = core.send_alert_to_user.call_count
    jadwal[0]()
    assert core.send_alert_to_user.call_count == sebelum


@pytest.mark.parametrize("nama,tingkat", [("Undangan.apk", "HIGH"), ("video.mp4", "SUSPICIOUS")])
def test_core_lampiran_dilewati_tetap_dilaporkan(core, nama, tingkat):
    core.process_threat_pipeline(
        OWNER, "whatsapp", None, [], "X", "", MESSAGE_ID,
        {"nama": nama, "ukuran_byte": 40 * 1024 * 1024, "alasan": "melebihi batas pemindaian 32 MB"})
    konteks = core.run_hermes_agent.call_args.args[0]
    t = [x for x in konteks["temuan_file"] if x["kode"] == "LAMPIRAN_TIDAK_DIPINDAI"]
    assert t and t[0]["tingkat"] == tingkat and nama in t[0]["penjelasan"]
    assert konteks["status_deterministik"] == tingkat
    assert core.send_alert_to_user.call_count == 1


def test_core_payload_lampiran_dilewati_diterima(core):
    r = ingest(core, lampiran_dilewati={"nama": "a.apk", "ukuran_byte": 1, "alasan": "x"})
    assert r.status_code == 200
    assert core.send_alert_to_user.call_count == 1


def test_versi_kode_naik(core):
    assert core._KODE_VERSI != "agent-2026-09-23"


def test_llm_max_retries_dibatasi(monkeypatch):
    from scripts import ai_hermes
    dibuat = []

    class OpenAITiruan:
        def __init__(self, **kw):
            dibuat.append(kw)
            raise RuntimeError("stop")

    monkeypatch.setattr(ai_hermes, "OpenAI", OpenAITiruan)
    monkeypatch.setattr(ai_hermes, "PANITIA_API_KEY", "p")
    monkeypatch.setattr(ai_hermes, "DEEPSEEK_API_KEY", "d")
    with pytest.raises(Exception):
        ai_hermes._call_llm([{"role": "user", "content": "x"}])
    assert len(dibuat) == 2
    assert all(kw.get("max_retries") == 1 for kw in dibuat)


# ─── Fase 1: kecepatan ──────────────────────────────────────────────────

import threading  # noqa: E402
import time  # noqa: E402


def _pdf_berlink(core_mod, nama, urls):
    import fitz
    doc = fitz.open()
    page = doc.new_page()
    for i, u in enumerate(urls):
        page.insert_link({"kind": fitz.LINK_URI, "uri": u,
                          "from": fitz.Rect(50, 20 + i * 8, 300, 27 + i * 8)})
    p = Path(core_mod.QUARANTINE_DIR) / nama
    doc.save(str(p))
    return str(p)


def _lambat(detik, hasil):
    def f(*a, **k):
        time.sleep(detik)
        return hasil
    return f


def test_k1_link_dicek_paralel(core, monkeypatch):
    monkeypatch.setattr(core, "analyze_url_heuristics", _lambat(0.3, {"risk_verdict": "LOW_RISK"}))
    urls = [f"https://d{i}.invalid/x" for i in range(8)]
    t0 = time.monotonic()
    core.process_threat_pipeline(OWNER, "whatsapp", None, urls, "X", "", MESSAGE_ID)
    durasi = time.monotonic() - t0
    assert core.analyze_url_heuristics is not None
    assert durasi < 1.2, f"8 link × 0,3 dtk berurutan = 2,4 dtk; paralel harus jauh lebih cepat ({durasi:.2f})"


def test_k2_link_dari_file_dibatasi_per_domain(core, monkeypatch):
    dicek = []
    monkeypatch.setattr(core, "analyze_url_heuristics",
                        lambda u, *a, **k: dicek.append(u) or {"risk_verdict": "LOW_RISK"})
    urls = [f"https://beda{i}.invalid/p" for i in range(40)] + \
           [f"https://sama.invalid/hal{i}" for i in range(30)]
    path = _pdf_berlink(core, "banyak.pdf", urls)
    core.process_threat_pipeline(OWNER, "whatsapp", path, [], "X", "", MESSAGE_ID)
    assert len(dicek) == core.BATAS_URL_FILE
    konteks = core.run_hermes_agent.call_args.args[0]
    assert any("TIDAK diperiksa" in c for c in konteks["catatan_file"])


def test_k3_cek_link_berbatas_waktu_bukan_aman(core, monkeypatch):
    monkeypatch.setattr(core, "BATAS_TAHAP_URL_DETIK", 0.3)
    monkeypatch.setattr(core, "analyze_url_heuristics", _lambat(2.0, {"risk_verdict": "LOW_RISK"}))
    t0 = time.monotonic()
    core.process_threat_pipeline(OWNER, "whatsapp", None, ["https://lambat.invalid/"], "X", "", MESSAGE_ID)
    assert time.monotonic() - t0 < 1.5
    sinyal = core.run_hermes_agent.call_args.args[0]["url_sinyal_lemah"]
    assert sinyal and "belum diperiksa, bukan aman" in sinyal[0]["signals"][0]


def _lampiran_apk_besar():
    return {"nama": "Undangan.apk", "ukuran_byte": 40 * 1024 * 1024, "alasan": "melebihi batas"}


def test_k3_hermes_berbatas_waktu_pakai_ringkasan_pemindai(core, monkeypatch):
    monkeypatch.setattr(core, "BATAS_HERMES_DETIK", 0.2)
    core.run_hermes_agent.side_effect = _lambat(5.0, {"ok": True, "alert": "lambat", "status": "SAFE"})
    t0 = time.monotonic()
    core.process_threat_pipeline(OWNER, "whatsapp", None, [], "X", "", MESSAGE_ID, _lampiran_apk_besar())
    assert time.monotonic() - t0 < 3.0
    teks = core.send_alert_to_user.call_args.args[2]
    assert "BERISIKO TINGGI" in teks and "Undangan.apk" in teks


def test_hermes_crash_tetap_kirim_ringkasan(core):
    core.run_hermes_agent.side_effect = RuntimeError("down")
    core.process_threat_pipeline(OWNER, "whatsapp", None, [], "X", "", MESSAGE_ID, _lampiran_apk_besar())
    assert core.send_alert_to_user.call_count == 1
    assert "BERISIKO TINGGI" in core.send_alert_to_user.call_args.args[2]


def test_agent_berhenti_saat_batas_waktu(monkeypatch):
    from scripts import ai_hermes
    monkeypatch.setattr(ai_hermes, "PANITIA_API_KEY", "p")
    llm = Mock()
    monkeypatch.setattr(ai_hermes, "_call_llm", llm)
    r = ai_hermes.run_hermes_agent({"x": 1}, fallback_scan_json={"a": 1}, batas_waktu_detik=0)
    assert r["timed_out"] is True and r["alert"] is None
    llm.assert_not_called()   # tidak ada panggilan LLM (juga tidak untuk fallback)


def test_k4_critical_cadangan_bila_hermes_gagal_dan_link_dijinakkan(core):
    # CRITICAL pun kini diselidiki Hermes; Hermes gagal -> alert cadangan
    # dari pemindai. Yang diuji di sini: isi alert cadangan itu.
    core.run_hermes_agent.return_value["alert"] = ""
    core.check_url_safebrowsing.return_value = {"is_threat": True}
    core.process_threat_pipeline(OWNER, "whatsapp", None, ["https://jahat.invalid/login"],
                                 "X", "", MESSAGE_ID)
    core.run_hermes_agent.assert_called_once()
    teks = core.send_alert_to_user.call_args.args[2]
    assert "BAHAYA" in teks
    assert "hxxps://jahat[.]invalid/login" in teks and "https://jahat.invalid" not in teks


def test_k6_pesan_identik_berurutan_dari_cache(core):
    for _ in range(3):
        core.process_threat_pipeline(OWNER, "whatsapp", None, ["https://x.invalid/"], "G", "m", "M")
    assert core.run_hermes_agent.call_count == 1
    assert core.analyze_url_heuristics.call_count == 1


def test_k6_pesan_identik_bersamaan_digabung(core, monkeypatch):
    core.run_hermes_agent.side_effect = _lambat(0.4, {"ok": True, "alert": "r", "status": "SUSPICIOUS"})
    th = [threading.Thread(target=core.process_threat_pipeline,
                           args=(f"62811100000{i}", "whatsapp", None, ["https://grup.invalid/"],
                                 "Anggota di Grup 'G'", "klik ini", f"M{i}")) for i in range(5)]
    [t.start() for t in th]
    [t.join(10) for t in th]
    assert core.run_hermes_agent.call_count == 1           # 5 client, 1 analisis
    penerima = sorted(c.args[0] for c in core.send_alert_to_user.call_args_list)
    assert penerima == [f"62811100000{i}" for i in range(5)]  # tetap 5 alert


def test_k6_file_identik_dipindai_sekali(core, monkeypatch):
    panggil = []
    asli = core.pindai_file
    monkeypatch.setattr(core, "pindai_file", lambda *a, **k: panggil.append(1) or asli(*a, **k))
    for i in range(2):
        p = _file_karantina(core, f"{i}_x_a.pdf", PDF_MINI)
        core.process_threat_pipeline(OWNER, "whatsapp", p, [], "X", f"pesan beda {i}", f"M{i}")
    assert len(panggil) == 1


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
