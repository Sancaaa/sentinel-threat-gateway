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

        # "Tidak diperiksa" BUKAN "tidak ditemukan". Membedakan keduanya penting:
        # agent yang membaca kegagalan API sebagai "file baru di VirusTotal"
        # akan menurunkan kecurigaan berdasarkan premis yang salah.
        if not result.get("checked"):
            return {
                "ok": False,
                "checked": False,
                "error": f"VirusTotal TIDAK memeriksa hash ini "
                         f"({result.get('status')}): {result.get('error')}",
            }

        if not result.get("found"):
            return {
                "ok": True,
                "checked": True,
                "found": False,
                "note": "Hash belum pernah dilihat VirusTotal (file kemungkinan baru).",
            }

        return {"ok": True, "checked": True, "found": True, "virustotal": result}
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

        hasil = check_url_safebrowsing(url)

        # check_url_safebrowsing mengembalikan {"status": "SKIPPED"} kalau kunci
        # tidak ada, dan {"status": "ERROR"} kalau pemeriksaannya gagal (mis.
        # 403 karena kunci dibatasi IP). Keduanya berarti "URL INI TIDAK PERNAH
        # DIPERIKSA" — bukan "diperiksa dan bersih".
        #
        # Tanpa cabang ini, hasilnya diteruskan sebagai ok=True dan agent
        # membacanya sebagai temuan. Akibatnya URL yang tidak pernah diperiksa
        # bisa dilaporkan aman ke client — kegagalan yang paling berbahaya
        # justru karena tampak seperti sukses.
        if hasil.get("status") in ("SKIPPED", "ERROR"):
            sebab = hasil.get("error") or hasil.get("reason") or hasil["status"]
            return {
                "ok": False,
                "error": f"Safe Browsing TIDAK memeriksa URL ini ({hasil['status']}): {sebab}",
                "checked": False,
            }

        return {"ok": True, "checked": True, "safe_browsing": hasil}
    except Exception as e:
        return {"ok": False, "error": f"{type(e).__name__}: {e}"}


def tool_osint_search(query: str) -> dict:
    """Cari konteks ancaman dari internet (multi-penyedia)."""
    try:
        # Impor lokal: ai_hermes mengimpor modul ini, jadi impor di level modul
        # akan membuat siklus.
        from scripts.ai_hermes import perform_osint_search_detail, OSINT_KOSONG

        if not query or not isinstance(query, str):
            return {"ok": False, "error": "query wajib diisi"}

        detail = perform_osint_search_detail(query)
        hasil = detail["hasil"]

        # Kegagalan SEMUA penyedia bukan temuan. Kalau diteruskan sebagai
        # ok=True, agent membaca "tidak ada informasi publik" sebagai "domain
        # ini bersih, tidak ada yang membicarakannya" — padahal artinya
        # pencariannya yang gagal. Agent lalu menalar di atas premis palsu.
        if detail["penyedia"] is None:
            sebab = "; ".join(f"{n}: {e}" for n, e in detail["dicoba"]) or "sebab tidak diketahui"
            return {"ok": False, "error": f"Pencarian OSINT gagal — semua penyedia error ({sebab})"}

        if hasil == OSINT_KOSONG:
            # Penyedia berjalan normal, hasilnya memang kosong. Ini BUKAN
            # kegagalan teknis, dan agent boleh menimbangnya — tetapi harus
            # diberi tahu bahwa yang kosong adalah hasilnya, bukan alatnya.
            return {
                "ok": True,
                "osint": hasil,
                "penyedia": detail["penyedia"],
                "catatan": "Pencarian berhasil dijalankan tetapi tidak ada hasil. "
                           "Ini bukan bukti bahwa domainnya aman.",
            }

        return {"ok": True, "osint": hasil, "penyedia": detail["penyedia"]}
    except Exception as e:
        return {"ok": False, "error": f"{type(e).__name__}: {e}"}


def _normalisasi_domain(nilai: str) -> str:
    """
    Ubah URL atau domain menjadi domain telanjang.

    Agent sering mengirim URL utuh ke tool domain. Tanpa normalisasi, whois dan
    DNS menerima string seperti 'http://bca-login.xyz/konfirmasi?x=1' dan
    gagal — yang akan terbaca sebagai "domain ini tidak terdaftar" padahal
    hanya salah format.
    """
    s = (nilai or "").strip().lower()
    s = re.sub(r"^[a-z]+://", "", s)      # buang skema
    s = s.split("/")[0]                    # buang path
    s = s.split("?")[0].split("#")[0]      # buang query/fragment
    s = s.split("@")[-1]                   # buang userinfo
    s = s.split(":")[0]                    # buang port
    return s.strip(".")


def tool_whois_lookup(domain: str) -> dict:
    """
    Cek umur dan kepemilikan domain lewat WHOIS.

    Ini tool yang paling berguna saat OSINT mati: umur domain adalah bukti
    phishing yang kuat dan mandiri — domain penipuan hampir selalu baru
    didaftarkan beberapa hari sebelumnya, sementara domain institusi asli
    berumur bertahun-tahun. Tidak butuh API key dan tidak bisa diblokir
    seperti mesin pencari.
    """
    try:
        import whois
        import datetime

        d = _normalisasi_domain(domain)
        if not d or "." not in d:
            return {"ok": False, "error": f"domain tidak valid: {domain!r}"}

        w = whois.whois(d)

        def _satu(v):
            # python-whois sering mengembalikan LIST tanggal (satu per registry).
            # Ambil yang paling awal — itu tanggal pendaftaran sebenarnya.
            if isinstance(v, list):
                v = [x for x in v if isinstance(x, datetime.datetime)]
                return min(v) if v else None
            return v if isinstance(v, datetime.datetime) else None

        dibuat = _satu(w.creation_date)
        kedaluwarsa = _satu(w.expiration_date)

        hasil = {"ok": True, "domain": d, "terdaftar": bool(dibuat or w.registrar)}

        if dibuat:
            # Selalu bandingkan dalam UTC: python-whois mengembalikan datetime
            # sadar-timezone untuk sebagian registry dan naive untuk yang lain,
            # dan mengurangkan keduanya melempar TypeError.
            def _utc(dt):
                if dt.tzinfo is None:
                    return dt.replace(tzinfo=datetime.timezone.utc)
                return dt.astimezone(datetime.timezone.utc)

            umur = (datetime.datetime.now(datetime.timezone.utc) - _utc(dibuat)).days
            hasil["dibuat"] = dibuat.strftime("%Y-%m-%d")
            hasil["umur_hari"] = umur
            # Ambang 30 hari: di bawah itu, domain baru adalah sinyal kuat.
            hasil["domain_baru"] = umur < 30
            if umur < 0:
                hasil["catatan_tanggal"] = (
                    "Tanggal pendaftaran di masa depan — data registry tidak wajar, "
                    "jangan dijadikan dasar penilaian."
                )
        if kedaluwarsa:
            hasil["kedaluwarsa"] = kedaluwarsa.strftime("%Y-%m-%d")
        if w.registrar:
            hasil["registrar"] = str(w.registrar)[:120]
        if w.name_servers:
            hasil["name_servers"] = [str(n).lower() for n in list(w.name_servers)[:6]]
        if w.country:
            hasil["negara"] = str(w.country)[:40]

        if not hasil.get("terdaftar"):
            # WHOIS kosong untuk domain yang jelas ada biasanya berarti registry
            # tidak membalas (umum pada .xyz/.top), BUKAN bahwa domainnya tidak
            # terdaftar. Jangan biarkan agent menyimpulkan yang kedua.
            hasil["ok"] = False
            hasil["error"] = (
                f"WHOIS tidak memberi data untuk {d} — registry kemungkinan tidak "
                f"membalas. Ini BUKAN bukti domain tidak terdaftar; pakai dns_lookup "
                f"untuk memastikan."
            )
        return hasil
    except Exception as e:
        return {"ok": False, "error": f"{type(e).__name__}: {str(e)[:200]}"}


def tool_dns_lookup(domain: str) -> dict:
    """
    Cek catatan DNS sebuah domain: apakah benar-benar ada, dan apakah dipakai
    untuk menerima email (MX).

    Pelengkap whois yang tidak bisa gagal karena registry malas membalas: kalau
    NXDOMAIN, domainnya memang tidak ada. Domain phishing sering tidak punya MX
    karena tidak berniat menerima balasan.
    """
    try:
        import dns.resolver

        d = _normalisasi_domain(domain)
        if not d or "." not in d:
            return {"ok": False, "error": f"domain tidak valid: {domain!r}"}

        hasil = {"ok": True, "domain": d}
        ada = False

        for rtype in ("A", "AAAA", "MX", "NS", "TXT"):
            try:
                jawab = dns.resolver.resolve(d, rtype, lifetime=5)
                nilai = [str(r).strip() for r in jawab][:5]
                if nilai:
                    hasil[rtype.lower()] = nilai
                    ada = True
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer,
                    dns.resolver.NoNameservers, dns.resolver.LifetimeTimeout):
                continue

        if not ada:
            hasil["ok"] = False
            hasil["nxdomain"] = True
            hasil["error"] = (
                f"Tidak ada catatan DNS apa pun untuk {d} — domain kemungkinan "
                f"tidak ada atau sudah kedaluwarsa."
            )
            return hasil

        # Sinyal turunan: ketiadaan MX pada domain yang mengaku institusi
        # adalah kejanggalan yang layak ditimbang agent.
        hasil["punya_mx"] = bool(hasil.get("mx"))
        return hasil
    except Exception as e:
        return {"ok": False, "error": f"{type(e).__name__}: {str(e)[:200]}"}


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
    "whois_lookup": {
        "fn": tool_whois_lookup,
        "schema": {
            "type": "function",
            "function": {
                "name": "whois_lookup",
                "description": (
                    "Cek umur dan kepemilikan domain lewat WHOIS. Domain penipuan "
                    "hampir selalu baru didaftarkan (beberapa hari), sedangkan domain "
                    "institusi asli berumur bertahun-tahun. Gunakan ini untuk menimbang "
                    "domain yang belum ada di database ancaman mana pun."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "domain": {
                            "type": "string",
                            "description": "Domain atau URL, mis. 'bca-login.xyz' atau 'https://bca-login.xyz/konfirmasi'.",
                        }
                    },
                    "required": ["domain"],
                },
            },
        },
    },
    "dns_lookup": {
        "fn": tool_dns_lookup,
        "schema": {
            "type": "function",
            "function": {
                "name": "dns_lookup",
                "description": (
                    "Cek catatan DNS (A/MX/NS/TXT) sebuah domain. Memastikan domainnya "
                    "benar-benar ada dan apakah dipakai menerima email. Domain phishing "
                    "sering tidak punya MX karena tidak berniat menerima balasan."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "domain": {
                            "type": "string",
                            "description": "Domain atau URL yang akan dicek.",
                        }
                    },
                    "required": ["domain"],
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
