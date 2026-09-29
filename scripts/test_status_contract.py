"""Offline acceptance tests for CX-1..CX-4.

Run: python -m pytest scripts/test_status_contract.py -q
Loads the real Core module and exercises its FastAPI routes/background tasks.
Only external scanners, LLM and delivery are substituted; no .env is loaded.
"""
import asyncio
import importlib.util
import itertools
import logging
import os
from pathlib import Path
import sys
import threading
from unittest.mock import Mock

import dotenv
from fastapi import HTTPException
from fastapi.testclient import TestClient
import httpx
import pytest
import requests
from starlette.background import BackgroundTask


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
OWNER = "628111000001"
MESSAGE_ID = "CX-offline-message-001"
PRIVATE_MESSAGE = "private fixture content that must not appear in logs"
CORE_STATUSES = ("SAFE", "SUSPICIOUS", "HIGH", "CRITICAL")


def load_core():
    spec = importlib.util.spec_from_file_location("sentinel_core_under_test", ROOT / "main.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def core(monkeypatch, tmp_path):
    monkeypatch.setattr(dotenv, "load_dotenv", lambda *args, **kwargs: False)
    monkeypatch.setenv("SENTINEL_WEBHOOK_API_KEY", "offline-test-key")
    monkeypatch.setenv("SENTINEL_QUARANTINE_DIR", str(tmp_path / "quarantine"))
    # Antrean persisten per uji: pekerjaan sisa satu uji tidak boleh
    # "dipulihkan" di uji lain saat startup TestClient.
    monkeypatch.setenv("SENTINEL_ANTREAN_DB", str(tmp_path / "antrean.sqlite"))

    def reject_network(*args, **kwargs):
        pytest.fail("Network access is forbidden in offline Core tests")

    monkeypatch.setattr(requests.sessions.Session, "request", reject_network)
    # TestClient uses its own in-process transport and remains available.
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", reject_network)
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", reject_network)
    module = load_core()
    monkeypatch.setattr(module, "analyze_url_heuristics", Mock(return_value={"risk_verdict": "LOW_RISK"}))
    monkeypatch.setattr(module, "check_url_safebrowsing", Mock(return_value={"is_threat": False}))
    monkeypatch.setattr(module, "_rantai_redirect", Mock(return_value={"sinyal": [], "diperiksa": False}))
    monkeypatch.setattr(module, "_clamav_halaman", Mock(return_value={"checked": False, "error": "fixture"}))
    monkeypatch.setattr(module, "_osint_domain", Mock(return_value={"diperiksa": False}))
    monkeypatch.setattr(module, "run_hermes_agent", Mock(return_value={
        "ok": True, "alert": "Synthetic report", "status": "SAFE",
        "reason": "fixture", "trace": [], "steps_used": 1, "fell_back": False,
    }))
    monkeypatch.setattr(module, "send_alert_to_user", Mock(return_value={"ok": True}))
    monkeypatch.setattr(module, "generate_hermes_alert", Mock(return_value="Synthetic consultation"))
    monkeypatch.setattr(module.chat_guard, "periksa", Mock(return_value={"boleh": True}))
    return module


def ingest(core, **overrides):
    payload = {
        "sender_id": OWNER, "platform": "whatsapp",
        "urls": ["https://sentinel-fixture.invalid/example"],
        "original_message": PRIVATE_MESSAGE, "msg_id": MESSAGE_ID,
    }
    payload.update(overrides)
    with TestClient(core.app) as client:
        return client.post("/webhook/ingest", json=payload,
                           headers={"X-API-Key": "offline-test-key"})


def hermes_gagal(core):
    """Hermes tidak menghasilkan laporan -> Core memakai jawaban deterministik."""
    core.run_hermes_agent.return_value["alert"] = ""


def attachment(core, name="fixture.bin"):
    folder = Path(core.QUARANTINE_DIR)
    folder.mkdir(parents=True, exist_ok=True)
    file = folder / name
    file.write_bytes(b"Harmless offline fixture")
    return file


@pytest.mark.parametrize("status,expected_risk,alerts", [
    ("MALICIOUS", "HIGH", 1), ("UNKNOWN", "SUSPICIOUS", 1),
    ("HIGH", "SUSPICIOUS", 1), ("CRITICAL", "SUSPICIOUS", 1),
    ("", "SUSPICIOUS", 1), ("SUSPICIOUS", "SUSPICIOUS", 1),
    ("SAFE", "SAFE", 0), (None, "SAFE", 0),
])
def test_agent_status_controls_delivery(core, status, expected_risk, alerts, capsys):
    core.run_hermes_agent.return_value["status"] = status
    assert ingest(core).status_code == 200
    core.run_hermes_agent.assert_called_once()
    assert core.send_alert_to_user.call_count == alerts
    if alerts:
        (tujuan, platform, teks, msg_id), _ = core.send_alert_to_user.call_args_list[0]
        assert (tujuan, platform, msg_id) == (OWNER, "whatsapp", MESSAGE_ID)
        assert "Synthetic report" in teks and "📋 *Info pesan*" in teks
    assert f"Status {expected_risk}" in capsys.readouterr().out


@pytest.mark.parametrize("status", ["SAFE", "SUSPICIOUS", "MALICIOUS", "UNKNOWN", None])
def test_agent_never_downgrades_deterministic_critical(core, status, capsys):
    core.check_url_safebrowsing.return_value = {"is_threat": True}
    core.run_hermes_agent.return_value["status"] = status
    assert ingest(core).status_code == 200
    core.send_alert_to_user.assert_called_once()
    assert "Status CRITICAL" in capsys.readouterr().out


@pytest.mark.parametrize("left,right", list(itertools.product(CORE_STATUSES, repeat=2)))
def test_worse_all_core_pairs(core, left, right):
    expected = CORE_STATUSES[max(CORE_STATUSES.index(left), CORE_STATUSES.index(right))]
    assert core._worse(left, right) == expected


@pytest.mark.parametrize("left,right,expected", [
    ("SAFE", "MALICIOUS", "HIGH"), ("MALICIOUS", "SAFE", "HIGH"),
    ("SAFE", "unknown", "SUSPICIOUS"), ("unknown", "SAFE", "SUSPICIOUS"),
    ("unknown", "CRITICAL", "CRITICAL"), ("HIGH", "unknown", "HIGH"),
    ("SAFE", None, "SAFE"), ("CRITICAL", None, "CRITICAL"),
])
def test_worse_handles_hermes_and_unknown_statuses(core, left, right, expected):
    assert core._worse(left, right) == expected


def test_unknown_status_warns_without_logging_untrusted_text(core, caplog):
    core.run_hermes_agent.return_value["status"] = PRIVATE_MESSAGE
    with caplog.at_level(logging.WARNING):
        assert ingest(core).status_code == 200
    warnings = [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING]
    assert any("SUSPICIOUS" in item and MESSAGE_ID in item for item in warnings)
    assert PRIVATE_MESSAGE not in caplog.text


@pytest.mark.parametrize("kind", ["pipeline", "chat"])
def test_background_work_runs_outside_event_loop(core, kind):
    worker_threads = []
    events = []

    def external_work(*args, **kwargs):
        worker_threads.append(threading.get_ident())
        events.append("worker")
        return {"ok": True, "status": "SAFE", "alert": "fixture", "trace": []} if kind == "pipeline" else "fixture"

    if kind == "pipeline":
        core.run_hermes_agent.side_effect = external_work
        task = BackgroundTask(core.process_threat_pipeline, OWNER, "whatsapp", msg_id=MESSAGE_ID)
    else:
        core.generate_hermes_alert.side_effect = external_work
        task = BackgroundTask(core.process_chat_reply, core.ChatPayload(
            sender_id=OWNER, platform="whatsapp", message=PRIVATE_MESSAGE, msg_id=MESSAGE_ID))

    async def scenario():
        loop_thread = threading.get_ident()
        asyncio.get_running_loop().call_soon(events.append, "heartbeat")
        await task()
        assert worker_threads and worker_threads[0] != loop_thread
        assert events.index("heartbeat") < events.index("worker")

    asyncio.run(scenario())


@pytest.mark.parametrize("relative", [False, True])
def test_quarantine_startup_ignores_cwd(core, monkeypatch, tmp_path, relative):
    intended = tmp_path / "configured-quarantine"
    configured = os.path.relpath(intended, ROOT) if relative else str(intended)
    elsewhere = tmp_path / "different-cwd"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)
    monkeypatch.setenv("SENTINEL_QUARANTINE_DIR", configured)
    reloaded = load_core()
    assert Path(reloaded.QUARANTINE_DIR).resolve() == intended.resolve()
    assert intended.is_dir()


def test_default_quarantine_is_project_relative(core, monkeypatch, tmp_path):
    monkeypatch.delenv("SENTINEL_QUARANTINE_DIR")
    monkeypatch.chdir(tmp_path)
    reloaded = load_core()
    assert Path(reloaded.QUARANTINE_DIR) == ROOT / "quarantine"


def test_quarantine_accepts_existing_internal_file(core):
    file = attachment(core)
    assert core.validate_file_path(str(file)) == str(file.resolve())


@pytest.mark.parametrize("kind", ["outside", "traversal", "sibling_prefix", "missing", "directory"])
def test_quarantine_rejects_invalid_paths(core, tmp_path, kind):
    folder = Path(core.QUARANTINE_DIR)
    folder.mkdir(exist_ok=True)
    outside = tmp_path / "outside.bin"
    outside.write_bytes(b"Do not read or delete")
    sibling = tmp_path / "quarantine-other"
    sibling.mkdir()
    (sibling / "outside.bin").write_bytes(b"Do not read or delete")
    candidate = {
        "outside": outside, "traversal": folder / ".." / "outside.bin",
        "sibling_prefix": sibling / "outside.bin", "missing": folder / "missing.bin",
        "directory": folder,
    }[kind]
    response = ingest(core, file_path=str(candidate))
    assert response.status_code == (404 if kind in {"missing", "directory"} else 400)
    core.run_hermes_agent.assert_not_called()
    assert outside.exists()


def test_quarantine_rejects_symlink_escape(core, tmp_path):
    outside = tmp_path / "outside.bin"
    outside.write_bytes(b"Do not read or delete")
    folder = Path(core.QUARANTINE_DIR)
    folder.mkdir(exist_ok=True)
    link = folder / "link.bin"
    try:
        link.symlink_to(outside)
    except OSError:
        pytest.skip("Creating symlinks requires OS permission")
    with pytest.raises(HTTPException) as error:
        core.validate_file_path(str(link))
    assert error.value.status_code == 400
    assert outside.exists()


@pytest.mark.parametrize("outcome", ["safe", "alert", "agent_error", "scanner_error", "delivery_rejected", "delivery_error"])
def test_pipeline_cleans_quarantine_on_every_exit(core, outcome):
    file = attachment(core)
    if outcome != "safe":
        core.run_hermes_agent.return_value["status"] = "SUSPICIOUS"
    if outcome == "agent_error":
        core.run_hermes_agent.side_effect = RuntimeError("Synthetic agent failure")
    elif outcome == "scanner_error":
        core.analyze_url_heuristics.side_effect = RuntimeError("Synthetic scanner failure")
    elif outcome == "delivery_rejected":
        core.send_alert_to_user.return_value = {"ok": False, "status_code": 503, "kategori": "ditolak"}
    elif outcome == "delivery_error":
        core.send_alert_to_user.side_effect = RuntimeError("Synthetic delivery failure")
    assert ingest(core, file_path=str(file)).status_code == 200
    assert not file.exists()


def test_direct_pipeline_cannot_delete_outside_quarantine(core, tmp_path):
    file = tmp_path / "outside.bin"
    file.write_bytes(b"Do not delete")
    asyncio.run(BackgroundTask(core.process_threat_pipeline, OWNER, "whatsapp", file_path=str(file))())
    assert file.exists()
    core.run_hermes_agent.assert_not_called()


def test_cleanup_revalidates_path_after_analysis(core, monkeypatch, tmp_path):
    file = attachment(core)
    outside = tmp_path / "outside.bin"
    outside.write_bytes(b"Do not delete")
    resolve = os.path.realpath
    unlink = Mock()

    def agent(*args, **kwargs):
        # Simulate a directory/symlink substitution after the initial validation.
        monkeypatch.setattr(os.path, "realpath", lambda p: str(outside) if os.fspath(p) == str(file) else resolve(p))
        return {"ok": True, "status": "SAFE", "alert": "fixture", "trace": []}

    core.run_hermes_agent.side_effect = agent
    # Check both common unlink entry points without touching unrelated test files.
    with monkeypatch.context() as deletion_patch:
        deletion_patch.setattr(os, "remove", unlink)
        deletion_patch.setattr(os, "unlink", unlink)
        assert ingest(core, file_path=str(file)).status_code == 200
    unlink.assert_not_called()
    assert outside.exists()


def test_lifecycle_logs_correlate_without_chat_content(core, capsys):
    assert ingest(core).status_code == 200
    with TestClient(core.app) as client:
        response = client.post("/webhook/chat", json={
            "sender_id": OWNER, "platform": "whatsapp", "message": PRIVATE_MESSAGE, "msg_id": "CX-chat-002",
        }, headers={"X-API-Key": "offline-test-key"})
    assert response.status_code == 200
    output = capsys.readouterr().out
    assert MESSAGE_ID in output and "CX-chat-002" in output
    assert PRIVATE_MESSAGE[:30] not in output


@pytest.mark.parametrize("route", ["ingest", "chat"])
def test_error_logs_keep_stack_frames_without_exception_message(core, capsys, route):
    def fail_in_external_service(*args, **kwargs):
        raise RuntimeError(PRIVATE_MESSAGE)

    if route == "ingest":
        core.run_hermes_agent.side_effect = fail_in_external_service
        response = ingest(core)
        # Kegagalan Hermes kini ditangkap di tahap analisis (bukan menggagalkan
        # seluruh pipeline), supaya ringkasan pemindai tetap bisa dikirim.
        handler = "_analisis_pesan"
    else:
        core.generate_hermes_alert.side_effect = fail_in_external_service
        with TestClient(core.app) as client:
            response = client.post("/webhook/chat", json={
                "sender_id": OWNER, "platform": "whatsapp", "message": PRIVATE_MESSAGE,
                "msg_id": MESSAGE_ID,
            }, headers={"X-API-Key": "offline-test-key"})
        handler = "process_chat_reply"
    assert response.status_code == 200
    output = capsys.readouterr().out
    assert MESSAGE_ID in output and "RuntimeError" in output
    assert handler in output and "fail_in_external_service" in output
    assert 'File "' in output and ", line " in output
    assert PRIVATE_MESSAGE not in output


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))


@pytest.mark.parametrize("diminta_user,alerts", [(True, 1), (False, 0)])
def test_safe_answered_only_when_user_asked_bot(core, diminta_user, alerts, capsys):
    # Link yang dikirim client ke bot ("ini aman?") harus dijawab walau SAFE;
    # pemantauan pasif tetap senyap untuk SAFE.
    hermes_gagal(core)
    assert ingest(core, diminta_user=diminta_user).status_code == 200
    assert core.send_alert_to_user.call_count == alerts
    if alerts:
        (tujuan, platform, teks, msg_id), _ = core.send_alert_to_user.call_args_list[0]
        assert (tujuan, platform, msg_id) == (OWNER, "whatsapp", MESSAGE_ID)
        assert "TIDAK DITEMUKAN TANDA BAHAYA" in teks
        # Link di jawaban dijinakkan, dan isi chat user tidak dikutip.
        assert "hxxps://sentinel-fixture[.]invalid/example" in teks
        assert PRIVATE_MESSAGE not in teks
    assert "Status SAFE" in capsys.readouterr().out


def test_danger_still_alerts_when_user_asked_bot(core):
    core.run_hermes_agent.return_value["status"] = "MALICIOUS"
    assert ingest(core, diminta_user=True).status_code == 200
    (tujuan, platform, teks, msg_id), _ = core.send_alert_to_user.call_args_list[0]
    assert (tujuan, platform, msg_id) == (OWNER, "whatsapp", MESSAGE_ID)
    assert "Synthetic report" in teks and "📋 *Info pesan*" in teks
    core.send_alert_to_user.assert_called_once()


def test_safe_answer_explains_what_was_checked(core):
    hermes_gagal(core)
    assert ingest(core, diminta_user=True).status_code == 200
    (_, _, teks, _), _ = core.send_alert_to_user.call_args_list[0]
    assert "• Tidak ada di daftar hitam Google Safe Browsing" in teks
    assert "• Halaman tidak berisi formulir password atau data login" in teks
    # Rantai redirect tidak diperiksa (mock) -> tidak boleh diklaim lulus.
    assert "pengalihan" not in teks and "Dialihkan" not in teks
    # Ringkas: maks 7 alasan di bawah baris "Link:" (ringkasan tidak dihitung).
    assert teks.split("Link: ", 1)[1].count("• ") <= 7


def test_safe_answer_uses_redirect_and_domain_age_facts(core):
    hermes_gagal(core)
    core._rantai_redirect.return_value = {
        "sinyal": [], "diperiksa": True, "jumlah_hop": 0,
        "domain_akhir": "sentinel-fixture.invalid", "umur_hari": 4400}
    assert ingest(core, diminta_user=True).status_code == 200
    (_, _, teks, _), _ = core.send_alert_to_user.call_args_list[0]
    assert "Domain sudah terdaftar ±12 tahun" in teks
    assert "Link langsung menuju situsnya, tanpa pengalihan tersembunyi" in teks


def test_safe_answer_admits_unchecked_safe_browsing(core):
    hermes_gagal(core)
    core.check_url_safebrowsing.return_value = {"status": "SKIPPED", "reason": "no key"}
    assert ingest(core, diminta_user=True).status_code == 200
    (_, _, teks, _), _ = core.send_alert_to_user.call_args_list[0]
    assert "Google Safe Browsing tidak sempat memeriksa" in teks
    assert "daftar hitam" not in teks


def test_danger_alert_explains_why(core):
    hermes_gagal(core)
    core.check_url_safebrowsing.return_value = {"is_threat": True, "threat_type": "MALWARE"}
    assert ingest(core).status_code == 200
    (_, _, teks, _), _ = core.send_alert_to_user.call_args_list[0]
    assert "*Kenapa berbahaya:*" in teks
    assert "Google Safe Browsing mencatatnya sebagai *malware* — situs ini diketahui" in teks


def test_safe_answer_includes_clamav_and_osint(core):
    hermes_gagal(core)
    core._clamav_halaman.return_value = {"checked": True, "found": False}
    core._osint_domain.return_value = {"diperiksa": True, "jumlah": 3, "kaitan_penipuan": False}
    assert ingest(core, diminta_user=True).status_code == 200
    (_, _, teks, _), _ = core.send_alert_to_user.call_args_list[0]
    assert "• Antivirus ClamAV memindai isi halaman: tidak ada kode jahat terdeteksi" in teks
    # Domain dijinakkan supaya WhatsApp tidak menjadikannya link.
    assert "• OSINT: *sentinel-fixture[.]invalid* dikenal publik" in teks


def test_clamav_detection_on_page_is_dangerous(core):
    hermes_gagal(core)
    core._clamav_halaman.return_value = {"checked": True, "found": True, "nama": "Html.Phishing.Bank-1"}
    assert ingest(core).status_code == 200  # pemantauan pasif pun kena
    (_, _, teks, _), _ = core.send_alert_to_user.call_args_list[0]
    assert "SENTINEL — BAHAYA" in teks
    assert "ClamAV mendeteksi isi halaman sebagai *Html.Phishing.Bank-1*" in teks
    # OSINT tidak dijalankan untuk pemantauan pasif.
    core._osint_domain.assert_not_called()


def test_osint_scam_link_shown_on_danger_when_user_asked(core):
    hermes_gagal(core)
    core.check_url_safebrowsing.return_value = {"is_threat": True, "threat_type": "SOCIAL_ENGINEERING"}
    core._osint_domain.return_value = {"diperiksa": True, "jumlah": 2, "kaitan_penipuan": True}
    assert ingest(core, diminta_user=True).status_code == 200
    (_, _, teks, _), _ = core.send_alert_to_user.call_args_list[0]
    assert "*phishing/penipuan*" in teks
    assert "OSINT: ada hasil pencarian publik yang mengaitkan" in teks


@pytest.mark.parametrize("hasil,jumlah,kaitan", [
    ("  1. Contoh Situs — beranda resmi contoh.id\n  2. contoh.id - Wikipedia", 2, False),
    ("  1. Awas penipuan contoh.id minta OTP — laporan warga", 1, True),
    # Kata "scam" tanpa menyebut domainnya tidak dianggap kaitan.
    ("  1. Tips hindari scam online — umum", 1, False),
])
def test_osint_domain_counts_and_links_scam_only_with_domain(core, monkeypatch, hasil, jumlah, kaitan):
    import scripts.ai_hermes as ah
    asli = load_core()._osint_domain  # fixture mem-mock versi `core`
    monkeypatch.setattr(ah, "perform_osint_search_detail",
                        Mock(return_value={"hasil": hasil, "penyedia": "ddgs", "dicoba": []}))
    assert asli("www.contoh.id") == {"diperiksa": True, "jumlah": jumlah, "kaitan_penipuan": kaitan}


def test_osint_domain_failure_is_not_clean(core, monkeypatch):
    import scripts.ai_hermes as ah
    asli = load_core()._osint_domain
    monkeypatch.setattr(ah, "perform_osint_search_detail",
                        Mock(return_value={"hasil": ah.OSINT_KOSONG, "penyedia": None, "dicoba": []}))
    assert asli("contoh.id") == {"diperiksa": False}


@pytest.mark.parametrize("pengirim,diminta,harapan", [
    ("Budi di Grup 'Keluarga Besar'", False, "• Dari: *Budi* di grup *Keluarga Besar*"),
    ("Budi di Grup Tidak Diketahui", False, "• Dari: *Budi* di sebuah grup"),
    ("Budi", False, "• Dari: *Budi* lewat chat pribadi"),
    ("Budi", True, "• Dari: Anda sendiri — dikirim ke SENTINEL untuk dicek"),
])
def test_deterministic_alert_has_summary(core, pengirim, diminta, harapan):
    hermes_gagal(core)
    core.check_url_safebrowsing.return_value = {"is_threat": True, "threat_type": "MALWARE"}
    assert ingest(core, original_sender=pengirim, diminta_user=diminta).status_code == 200
    (_, _, teks, _), _ = core.send_alert_to_user.call_args_list[0]
    assert "📋 *Info pesan*" in teks
    assert harapan in teks
    assert "• Isi: 1 link" in teks


def test_summary_neutralises_sender_controlled_text(core):
    # Nama pengirim/grup dikendalikan penipu: tidak boleh memalsukan format
    # atau menyisipkan link yang bisa diklik.
    baris = core._susun_ringkasan("*SENTINEL AMAN* cek bit.ly/x di Grup 'promo.xyz'", False, 0)
    teks = "\n".join(baris)
    assert "bit[.]ly/x" in teks and "promo[.]xyz" in teks
    assert "*SENTINEL AMAN*" not in teks


def test_safe_answer_summary_mentions_file_type_and_size(core):
    hermes_gagal(core)
    file = attachment(core, "123_abc_undangan.pdf")
    assert ingest(core, urls=[], file_path=str(file), diminta_user=True).status_code == 200
    (_, _, teks, _), _ = core.send_alert_to_user.call_args_list[0]
    assert "📋 *Info pesan*" in teks
    assert "• Isi: 1 file" in teks and " KB" in teks
    assert "File: *undangan.pdf*" in teks


LAPORAN_HERMES = (
    "*\U0001f50d HASIL PENYELIDIKAN \u2014 STN-UJI*\n\n"
    "*Ringkasan:* Pengumuman kegiatan dengan tautan `bit.ly/Daftar` dan file undangan.apk.\n\n"
    "*Yang saya periksa:*\n*1. Tautan bit.ly \u2192 Google Forms*\n"
    "\u2022 `bit.ly/Daftar` \u2192 https://docs.google.com/forms/abc\n\n"
    "*Kesimpulan:* Tidak ada bukti berbahaya."
)


def test_safe_user_request_gets_hermes_report_with_summary(core):
    core.run_hermes_agent.return_value["alert"] = LAPORAN_HERMES
    assert ingest(core, diminta_user=True, original_sender="Rama").status_code == 200
    (_, _, teks, _), _ = core.send_alert_to_user.call_args_list[0]
    baris = teks.splitlines()
    assert baris[0] == "*\U0001f50d HASIL PENYELIDIKAN \u2014 STN-UJI*"
    assert baris[1] == "\u2705 *Status: Tidak ditemukan tanda bahaya*"
    assert "\U0001f4cb *Info pesan*" in teks and "*Ringkasan:* Pengumuman" in teks
    # Semua link di laporan LLM dijinakkan; nama file tetap terbaca.
    assert "bit[.]ly/Daftar" in teks and "hxxps://docs[.]google[.]com/forms/abc" in teks
    assert "bit.ly" not in teks and "docs.google" not in teks
    assert "undangan.apk" in teks


def test_hermes_report_status_badge_follows_core_not_llm(core):
    # Hermes bilang SAFE, tapi heuristik sudah SUSPICIOUS: lencana ikut Core.
    core.analyze_url_heuristics.return_value = {"risk_verdict": "SUSPICIOUS", "indicators": ["x"]}
    core.run_hermes_agent.return_value.update(alert=LAPORAN_HERMES, status="SUSPICIOUS")
    assert ingest(core).status_code == 200
    (_, _, teks, _), _ = core.send_alert_to_user.call_args_list[0]
    assert teks.splitlines()[1] == "\u26a0\ufe0f *Status: Mencurigakan*"


def test_critical_user_request_sends_single_hermes_report(core):
    # Keputusan pemilik proyek: user yang bertanya cukup menerima SATU pesan —
    # laporan Hermes, tanpa alert singkat lebih dulu.
    core.check_url_safebrowsing.return_value = {"is_threat": True, "threat_type": "MALWARE"}
    core.run_hermes_agent.return_value["alert"] = LAPORAN_HERMES
    assert ingest(core, diminta_user=True).status_code == 200
    core.run_hermes_agent.assert_called_once()
    core.send_alert_to_user.assert_called_once()
    (_, _, teks, _), _ = core.send_alert_to_user.call_args
    assert teks.splitlines()[1] == "\U0001f6a8 *Status: BERBAHAYA*"
    assert "HASIL PENYELIDIKAN" in teks and "SENTINEL \u2014 BAHAYA" not in teks


def test_critical_user_request_falls_back_when_hermes_fails(core):
    core.check_url_safebrowsing.return_value = {"is_threat": True, "threat_type": "MALWARE"}
    hermes_gagal(core)
    assert ingest(core, diminta_user=True).status_code == 200
    core.send_alert_to_user.assert_called_once()
    (_, _, teks, _), _ = core.send_alert_to_user.call_args
    assert "SENTINEL \u2014 BAHAYA" in teks and "*Kenapa berbahaya:*" in teks


def test_critical_passive_sends_single_hermes_report(core):
    # Keputusan pemilik proyek: pemantauan pasif pun cukup SATU pesan —
    # laporan Hermes, tanpa alert singkat lebih dulu.
    core.check_url_safebrowsing.return_value = {"is_threat": True, "threat_type": "MALWARE"}
    core.run_hermes_agent.return_value["alert"] = LAPORAN_HERMES
    assert ingest(core).status_code == 200
    core.run_hermes_agent.assert_called_once()
    core.send_alert_to_user.assert_called_once()
    (_, _, teks, _), _ = core.send_alert_to_user.call_args
    assert teks.splitlines()[1] == "\U0001f6a8 *Status: BERBAHAYA*"
