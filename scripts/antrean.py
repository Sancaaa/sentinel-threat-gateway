"""
Antrean persisten pekerjaan analisis (docs/RENCANA_PEMINDAI_FILE.md §6, Fase 6).

==================== KENAPA INI HARUS ADA ====================

Analisis berjalan di background task. Kalau Core mati atau di-restart
(deploy, crash, pm2) di tengah analisis, pekerjaan itu hilang tanpa jejak:
gateway sudah menerima "ok", jadi tidak ada yang mengirim ulang — dan korban
tidak pernah mendapat alert untuk link/file yang sedang diperiksa.

Setiap pekerjaan dicatat ke SQLite SEBELUM dianalisis dan dihapus SETELAH
selesai. Saat Core menyala, yang tertinggal dijalankan ulang.

Kenapa SQLite, bukan Redis: pustaka standar Python, satu berkas, tanpa layanan
tambahan di server. Cukup untuk satu proses Core.

Pengaman:
  - `percobaan` dihitung. Pekerjaan yang membuat pipeline crash berulang
    (poison job) berhenti diulang setelah BATAS_PERCOBAAN.
  - Pekerjaan yang lebih tua dari umur maksimal dibuang: alert untuk pesan
    kemarin sudah tidak menolong siapa pun.
"""
import json
import os
import sqlite3
import threading
import time
from typing import Any, Dict, List, Tuple

BATAS_PERCOBAAN = 3


class Antrean:
    def __init__(self, path: str):
        self.path = path
        folder = os.path.dirname(os.path.abspath(path))
        os.makedirs(folder, exist_ok=True)
        self._kunci = threading.Lock()
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS pekerjaan ("
            " id INTEGER PRIMARY KEY AUTOINCREMENT,"
            " dibuat REAL NOT NULL,"
            " percobaan INTEGER NOT NULL DEFAULT 0,"
            " payload TEXT NOT NULL)")

    def tambah(self, payload: Dict[str, Any]) -> int:
        with self._kunci:
            cur = self._db.execute("INSERT INTO pekerjaan (dibuat, payload) VALUES (?, ?)",
                                   (time.time(), json.dumps(payload, ensure_ascii=False)))
            return cur.lastrowid

    def mulai(self, id_: int) -> None:
        with self._kunci:
            self._db.execute("UPDATE pekerjaan SET percobaan = percobaan + 1 WHERE id = ?", (id_,))

    def selesai(self, id_: int) -> None:
        with self._kunci:
            self._db.execute("DELETE FROM pekerjaan WHERE id = ?", (id_,))

    def tertunda(self, umur_maks_detik: float) -> List[Tuple[int, Dict[str, Any]]]:
        """Pekerjaan yang layak diulang; sisanya (terlalu tua / poison) dibuang."""
        batas = time.time() - umur_maks_detik
        with self._kunci:
            self._db.execute("DELETE FROM pekerjaan WHERE dibuat < ? OR percobaan >= ?",
                             (batas, BATAS_PERCOBAAN))
            rows = self._db.execute("SELECT id, payload FROM pekerjaan ORDER BY id").fetchall()
        return [(i, json.loads(p)) for i, p in rows]

    def jumlah(self) -> int:
        with self._kunci:
            return self._db.execute("SELECT COUNT(*) FROM pekerjaan").fetchone()[0]
