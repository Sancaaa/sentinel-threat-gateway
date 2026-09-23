"""
Hermes Tools — kumpulan tool yang bisa dipanggil sendiri oleh agent Hermes.

Filosofi modul ini: **membungkus, bukan menulis ulang**. Semua logika pemindaian
sudah ada di scripts/vt_client.py, safebrowsing_client.py, dan
dom_phishing_detector.py. Tool di sini hanya memberi "pegangan" yang bisa
dipanggil LLM lewat function-calling, dengan kontrak yang seragam.

Kontrak yang WAJIB dipatuhi setiap tool:
  1. Menerima argumen keyword sederhana (string/int).
  2. Mengembalikan dict yang JSON-serializable.
  3. TIDAK PERNAH melempar exception — kegagalan dikembalikan sebagai
     {"ok": False, "error": "..."}. Loop agent tidak boleh putus karena satu
     tool gagal; itu justru informasi yang berguna bagi LLM untuk melanjutkan.

Modul ini sengaja tidak mengimpor ai_hermes untuk menghindari impor melingkar
(ai_hermes mengimpor hermes_tools). perform_osint_search di-import secara lokal
di dalam fungsi tool yang membutuhkannya.
"""

import re
import requests
from bs4 import BeautifulSoup


# Batas ukuran teks halaman yang dikembalikan ke LLM. Halaman bisa sangat besar;
# tanpa batas ini konteks LLM bisa habis hanya oleh satu halaman berita.
MAX_PAGE_CHARS = 4000

# Timeout khusus pengambilan halaman. Lebih longgar dari scanner karena kita
# memang ingin halaman JS-heavy sempat merender sebagian.
FETCH_TIMEOUT = 8

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)


# ---------------------------------------------------------------------------
# Implementasi tool
# ---------------------------------------------------------------------------

def tool_vt_hash_lookup(sha256: str) -> dict:
    """Cek reputasi file di VirusTotal berdasarkan hash SHA-256."""
    try:
        from scripts.vt_client import check_file_hash_vt

        sha = (sha256 or "").strip().lower()
        if not re.fullmatch(r"[a-f0-9]{64}", sha):
            return {"ok": False, "error": "sha256 harus 64 karakter heksadesimal"}

        result = check_file_hash_vt(sha)
        if result is None:
            # get_file_hash_vt mengembalikan None kalau hash belum dikenal VT.
            return {
                "ok": True,
                "found": False,
                "note": "Hash belum pernah dilihat VirusTotal (file kemungkinan baru).",
            }

        return {"ok": True, "found": True, "virustotal": result}
    except Exception as e:
        return {"ok": False, "error": f"{type(e).__name__}: {e}"}


def tool_url_heuristics(url: str) -> dict:
    """Analisis heuristik DOM sebuah URL (form password, merek palsu, TLD)."""
    try:
        from scripts.dom_phishing_detector import analyze_url_heuristics

        if not url or not isinstance(url, str):
            return {"ok": False, "error": "url wajib diisi"}

        return {"ok": True, "heuristics": analyze_url_heuristics(url)}
    except Exception as e:
        return {"ok": False, "error": f"{type(e).__name__}: {e}"}


def tool_safe_browsing(url: str) -> dict:
    """Cek reputasi URL di Google Safe Browsing."""
    try:
        from scripts.safebrowsing_client import check_url_safebrowsing

        if not url or not isinstance(url, str):
            return {"ok": False, "error": "url wajib diisi"}

        return {"ok": True, "safe_browsing": check_url_safebrowsing(url)}
    except Exception as e:
        return {"ok": False, "error": f"{type(e).__name__}: {e}"}


def tool_osint_search(query: str) -> dict:
    """Cari konteks ancaman dari internet (DuckDuckGo)."""
    try:
        # Impor lokal: ai_hermes mengimpor modul ini, jadi impor di level modul
        # akan membuat siklus.
        from scripts.ai_hermes import perform_osint_search

        if not query or not isinstance(query, str):
            return {"ok": False, "error": "query wajib diisi"}

        hasil = perform_osint_search(query)

        # perform_osint_search TIDAK PERNAH melempar — ia menangkap semua
        # exception dan mengembalikan string kegagalan. Kalau kita teruskan
        # sebagai ok=True, agent membaca "tidak ada informasi publik" sebagai
        # SEBUAH TEMUAN ("domain ini bersih, tidak ada yang membicarakannya"),
        # padahal artinya pencariannya yang gagal. Itu membuat agent menalar di
        # atas premis palsu. Deteksi string kegagalannya dan laporkan jujur.
        if hasil.startswith("Informasi publik tidak tersedia"):
            return {"ok": False, "error": f"Pencarian OSINT gagal — {hasil}"}

        return {"ok": True, "osint": hasil}
    except Exception as e:
        return {"ok": False, "error": f"{type(e).__name__}: {e}"}


def tool_fetch_page_text(url: str) -> dict:
    """
    Ambil teks halaman supaya LLM bisa menilai isinya sendiri.

    Ini tool yang membedakan agent dari pipeline statis: scanner hanya bisa
    menjawab "ada form password atau tidak", sedangkan di sini LLM bisa membaca
    konteks halaman (mis. "form login bank BCA" di domain acak) dan menalar.

    Teks dipotong MAX_PAGE_CHARS agar konteks tidak habis.
    """
    try:
        if not url or not isinstance(url, str):
            return {"ok": False, "error": "url wajib diisi"}

        resp = requests.get(
            url,
            headers={"User-Agent": USER_AGENT},
            timeout=FETCH_TIMEOUT,
            allow_redirects=True,
        )

        soup = BeautifulSoup(resp.text, "html.parser")

        # Ambil judul SEBELUM <head> dibuang — <title> ada di dalam head, dan
        # judul halaman adalah sinyal phishing yang kuat ("Login BCA" di domain
        # acak). Membacanya setelah decompose selalu menghasilkan string kosong.
        page_title = ""
        if soup.title and soup.title.string:
            page_title = soup.title.string.strip()

        # Buang elemen yang tidak informatif supaya teks yang tersisa padat.
        for tag in soup(["script", "style", "noscript", "svg", "head"]):
            tag.decompose()

        text = re.sub(r"\s+", " ", soup.get_text(separator=" ", strip=True))

        signal = {
            "ok": True,
            "final_url": resp.url,
            "status_code": resp.status_code,
            "redirected": resp.url != url,
            "page_title": page_title,
            "text": text[:MAX_PAGE_CHARS],
            "truncated": len(text) > MAX_PAGE_CHARS,
            # Sinyal murah yang sering menentukan, dihitung di sini supaya LLM
            # tidak perlu menebak dari teks mentah.
            "has_password_field": bool(
                soup.find_all("input", {"type": re.compile(r"password", re.I)})
            ),
            "form_count": len(soup.find_all("form")),
        }
        return signal
    except requests.exceptions.Timeout:
        return {"ok": False, "error": f"Timeout saat mengambil halaman (>{FETCH_TIMEOUT}s)"}
    except Exception as e:
        return {"ok": False, "error": f"{type(e).__name__}: {e}"}


# ---------------------------------------------------------------------------
# Registry: peta nama tool -> (fungsi, schema, ringkas)
# ---------------------------------------------------------------------------

TOOL_REGISTRY = {
    "vt_hash_lookup": {
        "fn": tool_vt_hash_lookup,
        "schema": {
            "type": "function",
            "function": {
                "name": "vt_hash_lookup",
                "description": (
                    "Cek reputasi sebuah file di VirusTotal berdasarkan hash SHA-256. "
                    "Gunakan untuk file binari (APK/EXE/ZIP) ketika hash-nya tersedia."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "sha256": {
                            "type": "string",
                            "description": "Hash SHA-256 file, 64 karakter heksadesimal.",
                        }
                    },
                    "required": ["sha256"],
                },
            },
        },
    },
    "url_heuristics": {
        "fn": tool_url_heuristics,
        "schema": {
            "type": "function",
            "function": {
                "name": "url_heuristics",
                "description": (
                    "Analisis heuristik DOM sebuah URL: deteksi form password, "
                    "peniruan merek, dan TLD mencurigakan."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "url": {"type": "string", "description": "URL yang akan dianalisis."}
                    },
                    "required": ["url"],
                },
            },
        },
    },
    "safe_browsing": {
        "fn": tool_safe_browsing,
        "schema": {
            "type": "function",
            "function": {
                "name": "safe_browsing",
                "description": (
                    "Cek apakah URL terdaftar sebagai ancaman di Google Safe Browsing. "
                    "Catatan: URL phishing baru sering BELUM terdaftar di sini."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "url": {"type": "string", "description": "URL yang akan dicek."}
                    },
                    "required": ["url"],
                },
            },
        },
    },
    "osint_search": {
        "fn": tool_osint_search,
        "schema": {
            "type": "function",
            "function": {
                "name": "osint_search",
                "description": (
                    "Cari informasi publik di internet (DuckDuckGo) tentang domain, "
                    "nama malware, atau pola penipuan. Berguna untuk mencari laporan "
                    "masyarakat tentang domain yang belum masuk database manapun."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "query": {
                            "type": "string",
                            "description": "Kata kunci pencarian, mis. 'phishing bca-login.xyz'.",
                        }
                    },
                    "required": ["query"],
                },
            },
        },
    },
    "fetch_page_text": {
        "fn": tool_fetch_page_text,
        "schema": {
            "type": "function",
            "function": {
                "name": "fetch_page_text",
                "description": (
                    "Ambil isi teks sebuah halaman web untuk dibaca dan dinilai sendiri. "
                    "Gunakan ini ketika scanner otomatis tidak menemukan ancaman tetapi "
                    "Anda ingin memeriksa isi halamannya secara langsung."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "url": {"type": "string", "description": "URL halaman yang akan dibaca."}
                    },
                    "required": ["url"],
                },
            },
        },
    },
}


def get_tool_schemas(names=None) -> list:
    """Ambil daftar schema tool untuk parameter `tools=` OpenAI SDK."""
    keys = names if names else list(TOOL_REGISTRY.keys())
    return [TOOL_REGISTRY[k]["schema"] for k in keys if k in TOOL_REGISTRY]


def call_tool(name: str, arguments: dict) -> dict:
    """
    Jalankan tool berdasarkan nama + argumen hasil parsing LLM.

    Tidak pernah melempar: nama tak dikenal atau argumen salah bentuk tetap
    dikembalikan sebagai dict error supaya LLM bisa mengoreksi sendiri.
    """
    entry = TOOL_REGISTRY.get(name)
    if not entry:
        return {
            "ok": False,
            "error": f"Tool '{name}' tidak dikenal. Yang tersedia: {', '.join(TOOL_REGISTRY)}",
        }
    if not isinstance(arguments, dict):
        return {"ok": False, "error": "Argumen tool harus berupa objek JSON."}

    try:
        return entry["fn"](**arguments)
    except TypeError as e:
        # Argumen tidak cocok dengan signature — kesalahan LLM, bukan crash.
        return {"ok": False, "error": f"Argumen tidak sesuai untuk '{name}': {e}"}
    except Exception as e:
        return {"ok": False, "error": f"{type(e).__name__}: {e}"}
