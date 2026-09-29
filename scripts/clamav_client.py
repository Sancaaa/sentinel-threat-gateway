"""
Klien ClamAV (clamd) — mesin antivirus lokal untuk SEMUA jenis file.

Kenapa lewat `INSTREAM`, bukan `SCAN <path>`:
  File dikirim sebagai aliran byte lewat socket, jadi proses clamd TIDAK perlu
  izin membaca folder karantina SENTINEL (user/grup berbeda). Konfigurasi
  server lebih sederhana dan lebih aman: clamd tidak pernah menyentuh disk kita.

Konfigurasi (.env):
  CLAMD_SOCKET=/var/run/clamav/clamd.ctl     # socket Unix (disarankan), ATAU
  CLAMD_HOST=127.0.0.1 + CLAMD_PORT=3310     # TCP
  Tanpa keduanya, socket bawaan Debian/Ubuntu dicoba; kalau tidak ada,
  hasilnya SKIPPED (tidak diperiksa) — BUKAN bersih.

Tiga keadaan, sama seperti klien VirusTotal, dan TIDAK PERNAH melempar:
  checked=True,  found=True   -> terdeteksi; `nama` = nama signature
  checked=True,  found=False  -> dipindai, bersih menurut database ClamAV
  checked=False               -> TIDAK dipindai (SKIPPED/ERROR); jangan simpulkan apa pun

⚠️  clamd membatasi ukuran aliran (`StreamMaxLength`, bawaan 25 MB). Gateway
mengirim file sampai 32 MB, jadi di server set `StreamMaxLength 40M`. Kalau
tidak, file besar dilaporkan "tidak dipindai" (bukan bersih).
"""
import io
import os
import socket
import struct
from typing import Any, Dict, Optional

SOCKET_BAWAAN = ("/var/run/clamav/clamd.ctl", "/run/clamav/clamd.ctl",
                 "/var/run/clamd.scan/clamd.sock")
TIMEOUT_DETIK = 30
UKURAN_POTONGAN = 64 * 1024


def _alamat() -> Optional[tuple]:
    sock = os.getenv("CLAMD_SOCKET", "").strip()
    host = os.getenv("CLAMD_HOST", "").strip()
    if sock:
        return ("unix", sock)
    if host:
        return ("tcp", (host, int(os.getenv("CLAMD_PORT", "3310"))))
    for p in SOCKET_BAWAAN:
        if os.path.exists(p) and hasattr(socket, "AF_UNIX"):
            return ("unix", p)
    return None


def _sambung(alamat, timeout: float) -> socket.socket:
    jenis, tujuan = alamat
    if jenis == "unix":
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    else:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    s.connect(tujuan)
    return s


def _baca_balasan(s: socket.socket) -> str:
    data = b""
    while not data.endswith(b"\0"):
        potong = s.recv(4096)
        if not potong:
            break
        data += potong
        if len(data) > 64 * 1024:
            break
    return data.rstrip(b"\0").decode("utf-8", errors="replace").strip()


def _perintah(cmd: bytes, timeout: float = 5) -> Dict[str, Any]:
    alamat = _alamat()
    if not alamat:
        return {"ok": False, "error": "clamd tidak dikonfigurasi"}
    try:
        with _sambung(alamat, timeout) as s:
            s.sendall(b"z" + cmd + b"\0")
            return {"ok": True, "balasan": _baca_balasan(s)}
    except Exception as e:
        return {"ok": False, "error": f"{type(e).__name__}: {e}"}


def ping() -> bool:
    r = _perintah(b"PING")
    return r.get("ok") and r.get("balasan") == "PONG"


def versi() -> Optional[str]:
    r = _perintah(b"VERSION")
    return r.get("balasan") if r.get("ok") else None


def pindai_berkas(path: str, timeout: float = TIMEOUT_DETIK) -> Dict[str, Any]:
    """Pindai satu file lewat INSTREAM. Lihat docstring modul untuk tiga keadaan."""
    if not _alamat():
        return _pindai_aliran(None, timeout)  # SKIPPED: clamd tidak dikonfigurasi
    try:
        f = open(path, "rb")
    except OSError as e:
        return {"status": "ERROR", "checked": False,
                "error": f"File tidak bisa dibaca ({type(e).__name__}) — tidak dipindai."}
    with f:
        return _pindai_aliran(f, timeout)


def pindai_bytes(data: bytes, timeout: float = TIMEOUT_DETIK) -> Dict[str, Any]:
    """Pindai isi di memori (mis. HTML halaman dari sebuah link). Tiga keadaan sama."""
    return _pindai_aliran(io.BytesIO(data), timeout)


def _pindai_aliran(f, timeout: float) -> Dict[str, Any]:
    alamat = _alamat()
    if not alamat:
        return {"status": "SKIPPED", "checked": False,
                "error": "ClamAV (clamd) tidak dikonfigurasi — file tidak dipindai antivirus lokal."}
    try:
        with _sambung(alamat, timeout) as s:
            s.sendall(b"zINSTREAM\0")
            for potong in iter(lambda: f.read(UKURAN_POTONGAN), b""):
                s.sendall(struct.pack("!I", len(potong)) + potong)
            s.sendall(struct.pack("!I", 0))
            balasan = _baca_balasan(s)
    except ConnectionRefusedError:
        return {"status": "ERROR", "checked": False,
                "error": "clamd menolak koneksi (layanan mati?) — file tidak dipindai."}
    except socket.timeout:
        return {"status": "ERROR", "checked": False,
                "error": f"clamd tidak menjawab dalam {timeout:.0f} dtk — file tidak dipindai."}
    except (ConnectionResetError, BrokenPipeError, ConnectionAbortedError):
        # Terbukti pada clamd 1.4.3 sungguhan: aliran yang melewati
        # StreamMaxLength tidak dibalas pesan "size limit", koneksinya langsung
        # DIPUTUS di tengah pengiriman.
        return {"status": "ERROR", "checked": False,
                "error": "clamd memutus koneksi di tengah pengiriman — biasanya file melebihi "
                         "StreamMaxLength (naikkan ke 40M). File tidak dipindai."}
    except Exception as e:
        # Koneksi diputus clamd di tengah aliran biasanya berarti batas ukuran
        # terlewati; tetap "tidak dipindai", bukan bersih.
        return {"status": "ERROR", "checked": False,
                "error": f"Gagal memindai lewat clamd ({type(e).__name__})."}

    # Bentuk balasan: "stream: OK" | "stream: <Nama> FOUND" | "<pesan> ERROR"
    if balasan.endswith("FOUND"):
        nama = balasan.split(":", 1)[-1].rsplit(" ", 1)[0].strip()
        return {"status": "SUCCESS", "checked": True, "found": True, "nama": nama}
    if balasan.endswith(": OK") or balasan == "stream: OK":
        return {"status": "SUCCESS", "checked": True, "found": False}
    if "size limit" in balasan.lower():
        return {"status": "ERROR", "checked": False,
                "error": "File melebihi StreamMaxLength clamd — tidak dipindai (naikkan ke 40M)."}
    return {"status": "ERROR", "checked": False,
            "error": f"Balasan clamd tidak dikenal: {balasan[:120]}"}
