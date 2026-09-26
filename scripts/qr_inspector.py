"""
Pembaca QR code di gambar (docs/RENCANA_PEMINDAI_FILE.md §5.7).

Modus "scan QR untuk klaim hadiah / cek resi / verifikasi akun": link penipuan
tidak pernah muncul sebagai teks, jadi pemindai link tidak pernah melihatnya.
Di sini QR di dalam gambar dibaca, dan link-nya diteruskan ke pemeriksaan link
yang sama dengan link biasa (heuristik, Safe Browsing, rantai redirect).

Memakai OpenCV (opencv-python-headless) — tanpa pustaka sistem tambahan.
QR yang tidak berisi link (teks, QRIS pembayaran) tidak menjadi temuan.
"""
import re
from typing import Any, Dict

BATAS_PIKSEL = 4000 * 4000          # gambar lebih besar diperkecil dulu
BATAS_BYTE = 15 * 1024 * 1024
_URL = re.compile(r"^(?:https?://|www\.)\S+$", re.I)


def periksa_gambar(path: str) -> Dict[str, Any]:
    """Kembalikan {"ok", "qr": [isi], "url": [...], "error"}. TIDAK PERNAH melempar."""
    hasil: Dict[str, Any] = {"ok": False, "qr": [], "url": [], "error": ""}
    try:
        import cv2
        import numpy as np
    except ImportError:
        hasil["error"] = "OpenCV tidak terpasang — QR tidak dibaca"
        return hasil
    try:
        with open(path, "rb") as f:
            data = f.read(BATAS_BYTE + 1)
        if len(data) > BATAS_BYTE:
            hasil["error"] = "gambar terlalu besar untuk dibaca QR-nya"
            return hasil
        # imdecode dari memori: aman untuk path berhuruf non-ASCII di Windows.
        img = cv2.imdecode(np.frombuffer(data, np.uint8), cv2.IMREAD_GRAYSCALE)
        if img is None:
            hasil["error"] = "gambar tidak bisa dibaca"
            return hasil
        h, w = img.shape[:2]
        if h * w > BATAS_PIKSEL:
            skala = (BATAS_PIKSEL / (h * w)) ** 0.5
            img = cv2.resize(img, (max(1, int(w * skala)), max(1, int(h * skala))))
        det = cv2.QRCodeDetector()
        ok, isi, _, _ = det.detectAndDecodeMulti(img)
        teks = [t for t in (isi or ()) if t] if ok else []
        if not teks:
            satu, _, _ = det.detectAndDecode(img)
            teks = [satu] if satu else []
    except Exception as e:
        hasil["error"] = f"{type(e).__name__}"
        return hasil
    hasil["ok"] = True
    hasil["qr"] = teks
    for t in teks:
        t = t.strip()
        if _URL.match(t):
            hasil["url"].append(t if t.lower().startswith("http") else f"http://{t}")
    return hasil
