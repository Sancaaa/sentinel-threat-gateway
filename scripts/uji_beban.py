"""
Uji beban Core (docs/RENCANA_PEMINDAI_FILE.md Fase 6) — ALAT, bukan uji CI.

Menjalankan server uvicorn SUNGGUHAN dengan main.py, semua panggilan jaringan
(buka halaman, Safe Browsing, rantai redirect, Hermes) diganti jeda dengan
latensi wajar yang diskalakan, lalu mengirim campuran pesan BERSAMAAN:

  - link di chat pribadi,
  - PDF berisi 20 link,
  - pesan GRUP yang sama diterima beberapa client sekaligus.

Pakai:
  python scripts/uji_beban.py [--client 10] [--slot 4] [--skala 0.02]

Hasil dalam detik NYATA (sudah dibagi skala). Tidak ada jaringan sungguhan,
tidak ada LLM, tidak memuat .env.
"""
import argparse
import importlib.util
import io
import contextlib
import json
import os
import statistics
import sys
import tempfile
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

LATENSI = {  # detik nyata, kondisi normal (bukan terburuk)
    "heuristik": 1.5, "safebrowsing": 0.4, "redirect": 2.5, "clamav": 1.0, "hermes": 25.0,
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--client", type=int, default=10, help="client tertaut yang mengirim pesan")
    ap.add_argument("--slot", type=int, default=4, help="SENTINEL_MAKS_ANALISIS")
    ap.add_argument("--skala", type=float, default=0.02, help="1 dtk nyata = skala dtk uji")
    ap.add_argument("--port", type=int, default=8766)
    a = ap.parse_args()

    tmp = tempfile.mkdtemp()
    os.environ.update({"SENTINEL_WEBHOOK_API_KEY": "k", "SENTINEL_MAKS_ANALISIS": str(a.slot),
                       "SENTINEL_QUARANTINE_DIR": os.path.join(tmp, "q"),
                       "SENTINEL_ANTREAN_DB": os.path.join(tmp, "antrean.sqlite")})
    sys.path.insert(0, ROOT)
    import dotenv
    dotenv.load_dotenv = lambda *x, **k: False
    spec = importlib.util.spec_from_file_location("core_beban", os.path.join(ROOT, "main.py"))
    core = importlib.util.module_from_spec(spec)
    with contextlib.redirect_stdout(io.StringIO()):
        spec.loader.exec_module(core)

    kunci = threading.Lock()
    aktif = {"n": 0, "maks": 0, "hermes": 0}
    selesai = {}

    def jeda(nama, hasil):
        def f(*x, **k):
            time.sleep(LATENSI[nama] * a.skala)
            return hasil
        return f

    def hermes(*x, **k):
        with kunci:
            aktif["n"] += 1
            aktif["hermes"] += 1
            aktif["maks"] = max(aktif["maks"], aktif["n"])
        time.sleep(LATENSI["hermes"] * a.skala)
        with kunci:
            aktif["n"] -= 1
        return {"ok": True, "alert": "laporan", "status": "SUSPICIOUS", "trace": []}

    core.analyze_url_heuristics = jeda("heuristik", {"risk_verdict": "LOW_RISK"})
    core.check_url_safebrowsing = jeda("safebrowsing", {"is_threat": False})
    core._rantai_redirect = jeda("redirect", {"sinyal": [], "diperiksa": False})
    core._clamav_halaman = jeda("clamav", {"checked": True, "found": False})
    core.run_hermes_agent = hermes
    core.send_alert_to_user = lambda sid, pf, teks, mid=None: (
        selesai.setdefault(mid, time.perf_counter()), {"ok": True})[1]

    import pymupdf

    def pdf(n):
        d = pymupdf.open()
        pg = d.new_page()
        pg.insert_text((10, 10), uuid.uuid4().hex)
        for i in range(n):
            pg.insert_link({"kind": pymupdf.LINK_URI, "uri": f"https://d{uuid.uuid4().hex[:8]}.invalid/",
                            "from": pymupdf.Rect(50, 20 + i * 8, 300, 27 + i * 8)})
        p = os.path.join(core.QUARANTINE_DIR, f"{uuid.uuid4().hex}_dok.pdf")
        d.save(p)
        return p

    import uvicorn
    import requests
    srv = uvicorn.Server(uvicorn.Config(core.app, host="127.0.0.1", port=a.port, log_level="error"))
    threading.Thread(target=srv.run, daemon=True).start()
    while not srv.started:
        time.sleep(0.05)

    # Beban: tiap client 1 link pribadi + 1 PDF; plus 3 pesan grup, masing-
    # masing diterima SEMUA client (satu pesan grup = N permintaan identik).
    kiriman = []
    for c in range(a.client):
        kiriman.append({"sender_id": f"62811{c:07d}", "urls": [f"https://p{c}.invalid/"],
                        "msg_id": f"dm-{c}", "original_sender": f"teman{c}"})
        kiriman.append({"sender_id": f"62811{c:07d}", "file_path": pdf(20), "urls": [],
                        "msg_id": f"pdf-{c}", "original_sender": f"teman{c}"})
    for g in range(3):
        for c in range(a.client):
            kiriman.append({"sender_id": f"62811{c:07d}", "urls": [f"https://grup{g}.invalid/"],
                            "msg_id": f"grup{g}-{c}", "original_sender": f"anggota di Grup 'G{g}'",
                            "original_message": f"cek link grup {g}"})

    dikirim = {}
    t0 = time.perf_counter()

    def kirim(k):
        body = {"platform": "whatsapp", "original_message": "", **k}
        dikirim[k["msg_id"]] = time.perf_counter()
        r = requests.post(f"http://127.0.0.1:{a.port}/webhook/ingest", json=body,
                          headers={"X-API-Key": "k"}, timeout=60)
        assert r.status_code == 200, r.text

    with contextlib.redirect_stdout(io.StringIO()):
        with ThreadPoolExecutor(32) as ex:
            list(ex.map(kirim, kiriman))
        batas = time.perf_counter() + 600 * a.skala + 60
        while len(selesai) < len(kiriman) and time.perf_counter() < batas:
            time.sleep(0.05)
    srv.should_exit = True

    lat = sorted((selesai[m] - dikirim[m]) / a.skala for m in selesai)
    unik = a.client * 2 + 3
    print(json.dumps({
        "client": a.client, "slot_analisis": a.slot,
        "permintaan": len(kiriman), "pesan_unik": unik,
        "alert_terkirim": len(selesai),
        "panggilan_hermes": aktif["hermes"],
        "hermes_bersamaan_maks": aktif["maks"],
        "waktu_sampai_alert_detik": {
            "p50": round(statistics.median(lat), 1) if lat else None,
            "p95": round(lat[int(len(lat) * 0.95) - 1], 1) if lat else None,
            "maks": round(lat[-1], 1) if lat else None},
        "total_detik": round((max(selesai.values()) - t0) / a.skala, 1) if selesai else None,
        "antrean_sisa": core._antrean().jumlah(),
    }, indent=1, ensure_ascii=False))


if __name__ == "__main__":
    main()
