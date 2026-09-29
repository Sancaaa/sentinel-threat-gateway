"""
Uji pembaca QR di gambar (docs/RENCANA_PEMINDAI_FILE.md Fase 5).
QR dibuat oleh OpenCV sendiri, jadi tidak ada gambar biner di repo.

Jalankan: python -m pytest scripts/test_qr.py -q
"""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
for p in (ROOT, ROOT / "scripts"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

cv2 = pytest.importorskip("cv2")
from scripts import qr_inspector as Q, file_scanner  # noqa: E402
from test_file_scanner import vt_tiruan  # noqa: E402


def gambar_qr(teks, ekstensi=".png", skala=8, latar=None) -> bytes:
    img = cv2.QRCodeEncoder.create().encode(teks)
    img = cv2.resize(img, None, fx=skala, fy=skala, interpolation=cv2.INTER_NEAREST)
    img = cv2.copyMakeBorder(img, 40, 40, 40, 40, cv2.BORDER_CONSTANT, value=255)
    if latar is not None:  # tempel QR di tengah "foto" yang lebih besar
        import numpy as np
        besar = np.full((latar, latar), 180, dtype=np.uint8)
        y = (latar - img.shape[0]) // 2
        besar[y:y + img.shape[0], y:y + img.shape[1]] = img
        img = besar
    ok, buf = cv2.imencode(ekstensi, img)
    assert ok
    return buf.tobytes()


def tulis(tmp_path, nama, data):
    p = tmp_path / nama
    p.write_bytes(data)
    return str(p)


@pytest.mark.parametrize("ekstensi", [".png", ".jpg"])
def test_qr_berisi_link(tmp_path, ekstensi):
    h = Q.periksa_gambar(tulis(tmp_path, f"promo{ekstensi}",
                               gambar_qr("https://hadiah-palsu.invalid/klaim", ekstensi)))
    assert h["ok"] and h["url"] == ["https://hadiah-palsu.invalid/klaim"]


def test_qr_di_dalam_foto_besar(tmp_path):
    h = Q.periksa_gambar(tulis(tmp_path, "poster.png",
                               gambar_qr("https://cek-resi.invalid/x", latar=2400)))
    assert h["url"] == ["https://cek-resi.invalid/x"]


def test_cadangan_pembaca_tunggal_saat_multi_gagal(tmp_path, monkeypatch):
    # OpenCV kadang gagal lewat detectAndDecodeMulti pada gambar yang bisa
    # dibaca detectAndDecode. Jalur cadangan harus benar-benar dipakai.
    asli = cv2.QRCodeDetector

    class DetektorMultiGagal:
        def __init__(self):
            self._d = asli()

        def detectAndDecodeMulti(self, img):
            return False, (), None, None

        def detectAndDecode(self, img):
            return self._d.detectAndDecode(img)

    monkeypatch.setattr(cv2, "QRCodeDetector", DetektorMultiGagal)
    h = Q.periksa_gambar(tulis(tmp_path, "a.png", gambar_qr("https://cadangan.invalid/x")))
    assert h["url"] == ["https://cadangan.invalid/x"]


def test_qr_www_dinormalisasi(tmp_path):
    h = Q.periksa_gambar(tulis(tmp_path, "a.png", gambar_qr("www.evil.invalid/login")))
    assert h["url"] == ["http://www.evil.invalid/login"]


def test_qr_bukan_link_tidak_jadi_url(tmp_path):
    h = Q.periksa_gambar(tulis(tmp_path, "a.png", gambar_qr("Terima kasih sudah belanja")))
    assert h["ok"] and h["qr"] == ["Terima kasih sudah belanja"] and h["url"] == []


def test_gambar_tanpa_qr(tmp_path):
    import numpy as np
    ok, buf = cv2.imencode(".png", np.full((300, 300), 128, dtype=np.uint8))
    h = Q.periksa_gambar(tulis(tmp_path, "foto.png", buf.tobytes()))
    assert h["ok"] and h["qr"] == [] and h["url"] == []


def test_bukan_gambar_tidak_melempar(tmp_path):
    h = Q.periksa_gambar(tulis(tmp_path, "a.png", b"bukan gambar"))
    assert not h["ok"] and h["error"]


def test_pemindai_file_meneruskan_link_qr(tmp_path):
    h = file_scanner.pindai_file(tulis(tmp_path, "promo.jpg", gambar_qr("https://hadiah.invalid/", ".jpg")),
                                 vt=vt_tiruan(), log=lambda *_: None)
    assert h["jenis"] == "gambar" and "https://hadiah.invalid/" in h["url"]


# ─── Pipeline: gambar tanpa apa pun harus senyap dan murah ──────────────

from test_status_contract import core, OWNER, MESSAGE_ID  # noqa: E402,F401
from test_file_scanner import _file_karantina  # noqa: E402


def test_pipeline_qr_berbahaya_alert(core):
    # CRITICAL pun kini diselidiki Hermes; Hermes gagal -> alert cadangan
    # dari pemindai. Yang diuji di sini: isi alert cadangan itu.
    core.run_hermes_agent.return_value["alert"] = ""
    core.check_url_safebrowsing.return_value = {"is_threat": True}
    p = _file_karantina(core, "1_ab_promo.png", gambar_qr("https://hadiah-palsu.invalid/klaim"))
    core.process_threat_pipeline(OWNER, "whatsapp", p, [], "X", "", MESSAGE_ID)
    teks = core.send_alert_to_user.call_args.args[2]
    assert "BAHAYA" in teks and "hxxps://hadiah-palsu[.]invalid/klaim" in teks


def test_pipeline_foto_biasa_senyap_tanpa_hermes(core):
    import numpy as np
    ok, buf = cv2.imencode(".jpg", np.full((200, 200), 90, dtype=np.uint8))
    p = _file_karantina(core, "1_ab_liburan.jpg", buf.tobytes())
    core.process_threat_pipeline(OWNER, "whatsapp", p, [], "X", "", MESSAGE_ID)
    core.run_hermes_agent.assert_not_called()      # foto biasa tidak memakai LLM
    assert core.send_alert_to_user.call_count == 0


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
