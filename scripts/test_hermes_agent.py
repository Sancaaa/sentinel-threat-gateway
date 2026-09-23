"""
Uji loop agent Hermes TANPA memanggil API.

Kenapa uji ini ada: loop agent punya tiga mode kegagalan yang tidak terlihat
kalau kita hanya menguji jalur sukses dengan LLM sungguhan —

  1. LLM tidak pernah berhenti memanggil tool (loop tak berujung).
  2. LLM memanggil tool yang sama berulang kali (kuota boros).
  3. LLM/API gagal di tengah jalan (harus jatuh ke fallback, bukan crash).

Di sini `_call_llm` diganti dengan jawaban tiruan, jadi ketiga skenario itu bisa
dipaksa terjadi secara deterministik. Tidak ada jaringan, tidak ada API key.

Jalankan: python scripts/test_hermes_agent.py
"""

import os
import sys
import json

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Muat .env seperti main.py. `run_hermes_agent` melakukan guard "tidak ada API
# key -> langsung fallback", jadi tanpa ini uji loop akan lolos secara palsu
# (selalu mengembalikan fallback, tidak pernah menguji loop-nya).
from dotenv import load_dotenv
load_dotenv()

from scripts import ai_hermes


# ---------------------------------------------------------------------------
# Jawaban LLM tiruan
# ---------------------------------------------------------------------------

class _Fn:
    def __init__(self, name, arguments):
        self.name = name
        self.arguments = arguments


class _ToolCall:
    def __init__(self, call_id, name, arguments):
        self.id = call_id
        self.function = _Fn(name, arguments)


class _Message:
    def __init__(self, content=None, tool_calls=None):
        self.content = content
        self.tool_calls = tool_calls


class _Choice:
    def __init__(self, message):
        self.message = message


class _Response:
    def __init__(self, message):
        self.choices = [_Choice(message)]


def _tool_round(call_id, name, arguments):
    return _Response(_Message(None, [_ToolCall(call_id, name, arguments)]))


def _final(text):
    return _Response(_Message(text, None))


# ---------------------------------------------------------------------------
# Perekam panggilan
# ---------------------------------------------------------------------------

class Recorder:
    """Gantikan _call_llm; kembalikan jawaban berurutan dari daftar."""

    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []          # daftar `messages` tiap pemanggilan
        self.tools_seen = []     # apakah `tools=` dikirim

    def __call__(self, messages, max_tokens=500, tools=None):
        # Simpan salinan dangkal; cukup untuk memeriksa panjang riwayat.
        self.calls.append(list(messages))
        self.tools_seen.append(tools)
        if not self.responses:
            raise AssertionError("LLM tiruan kehabisan jawaban — loop tidak berhenti?")
        nxt = self.responses.pop(0)
        if isinstance(nxt, Exception):
            raise nxt
        return nxt


# ---------------------------------------------------------------------------
# Uji
# ---------------------------------------------------------------------------

def test_import():
    """Modul bisa diimpor dan punya permukaan API yang diharapkan."""
    assert hasattr(ai_hermes, "run_hermes_agent")
    assert hasattr(ai_hermes, "MAX_AGENT_STEPS")
    assert ai_hermes.MAX_AGENT_STEPS >= 3
    # generate_hermes_alert() harus tetap ada — ia fallback-nya.
    assert hasattr(ai_hermes, "generate_hermes_alert")
    print("  [ok] permukaan API lengkap")


def test_parse_status():
    """Baris STATUS: dibaca dari berbagai bentuk yang wajar ditulis LLM."""
    cases = [
        ("STATUS: MALICIOUS | terdaftar di Safe Browsing", "MALICIOUS", "terdaftar di Safe Browsing"),
        ("STATUS: SAFE", "SAFE", ""),
        ("...\n\n**STATUS: SUSPICIOUS** - domain baru", "SUSPICIOUS", "domain baru"),
        ("Kesimpulan:\nstatus: suspicious | perlu kehati-hatian", "SUSPICIOUS", "perlu kehati-hatian"),
        ("Tidak ada penanda apa pun di sini.", None, ""),
    ]
    for text, want_status, want_reason in cases:
        got_status, got_reason = ai_hermes._parse_agent_status(text)
        assert got_status == want_status, f"{text!r}: status {got_status!r} != {want_status!r}"
        if want_reason:
            assert want_reason in got_reason, f"{text!r}: alasan {got_reason!r}"
    print(f"  [ok] {len(cases)} bentuk baris STATUS terbaca")


def test_loop_selesai_normal():
    """Satu tool call, lalu kesimpulan -> ok=True, status terbaca, trace terisi."""
    rec = Recorder([
        _tool_round("c1", "safe_browsing", json.dumps({"url": "http://x.test"})),
        _final("Laporan...\nSTATUS: SUSPICIOUS | ada form password"),
    ])
    old_llm, old_tool = ai_hermes._call_llm, None
    from scripts import hermes_tools
    old_tool = hermes_tools.call_tool
    calls_made = []

    ai_hermes._call_llm = rec
    hermes_tools.call_tool = lambda name, args: (
        calls_made.append((name, args)),
        {"ok": True, "safe_browsing": {"is_threat": False, "threat_type": "CLEAN"}},
    )[1]

    try:
        result = ai_hermes.run_hermes_agent({"urls": ["http://x.test"]})
    finally:
        ai_hermes._call_llm = old_llm
        hermes_tools.call_tool = old_tool

    assert result["ok"] is True
    assert result["status"] == "SUSPICIOUS", result
    assert result["reason"] == "ada form password"
    assert result["fell_back"] is False
    assert result["steps_used"] == 2
    assert len(calls_made) == 1, calls_made
    assert len(result["trace"]) == 2
    assert result["trace"][0]["action"] == "safe_browsing"
    assert result["trace"][1]["action"] == "final"
    print(f"  [ok] selesai di langkah {result['steps_used']}, trace {len(result['trace'])} entri")


def test_dedup_tool_call():
    """Tool yang sama + argumen sama tidak dieksekusi dua kali."""
    from scripts import hermes_tools
    same = {"url": "http://loop.test"}
    rec = Recorder([
        _tool_round("c1", "safe_browsing", json.dumps(same)),
        _tool_round("c2", "safe_browsing", json.dumps(same)),   # identik
        _final("STATUS: SAFE | tidak ada temuan"),
    ])

    executed = []
    old_llm = ai_hermes._call_llm
    old_tool = hermes_tools.call_tool
    ai_hermes._call_llm = rec
    hermes_tools.call_tool = lambda name, args: (
        executed.append(name),
        {"ok": True, "safe_browsing": {"is_threat": False, "threat_type": "CLEAN"}},
    )[1]

    try:
        result = ai_hermes.run_hermes_agent({"urls": ["http://loop.test"]})
    finally:
        ai_hermes._call_llm = old_llm
        hermes_tools.call_tool = old_tool

    assert len(executed) == 1, f"tool dieksekusi {len(executed)}x, seharusnya 1x"
    # Keduanya tetap tercatat di trace, yang kedua ditandai cached.
    assert len(result["trace"]) == 3
    assert result["trace"][1]["summary"] == result["trace"][0]["summary"]
    print("  [ok] panggilan duplikat dilayani dari cache, tool hanya jalan 1x")


def test_henti_di_max_steps():
    """LLM yang terus memanggil tool harus dihentikan paksa di MAX_STEPS."""
    from scripts import hermes_tools
    # Selalu minta tool, sebanyak apa pun langkah yang diberikan.
    # Panggilan "kesimpulan dipaksa" datang TANPA `tools=` — itulah yang
    # membedakannya dari panggilan loop biasa.
    class AlwaysTool(Recorder):
        def __call__(self, messages, max_tokens=500, tools=None):
            self.calls.append(list(messages))
            self.tools_seen.append(tools)
            if not tools:
                return _final("Penyelidikan dihentikan.\nSTATUS: SAFE | tidak cukup bukti")
            i = len(self.calls)
            # Argumen berbeda tiap kali supaya tidak kena cache.
            return _tool_round(f"c{i}", "osint_search", json.dumps({"query": f"q{i}"}))

    rec = AlwaysTool([])
    old_llm = ai_hermes._call_llm
    old_tool = hermes_tools.call_tool
    ai_hermes._call_llm = rec
    hermes_tools.call_tool = lambda name, args: {"ok": True, "osint": "tidak ada hasil"}

    try:
        result = ai_hermes.run_hermes_agent({"urls": ["http://x"]}, max_steps=3)
    finally:
        ai_hermes._call_llm = old_llm
        hermes_tools.call_tool = old_tool

    # 3 langkah tool + 1 panggilan "kesimpulan dipaksa" = 4 panggilan LLM.
    assert len(rec.calls) == 4, f"{len(rec.calls)} panggilan LLM, seharusnya 4"
    assert result["ok"] is True
    assert result["status"] == "SAFE"
    assert result["fell_back"] is False
    assert result["trace"][-1]["action"] == "forced_final"
    # Kesimpulan yang dipaksa harus sampai ke user, bukan hilang.
    assert "STATUS: SAFE" in result["alert"]
    print(f"  [ok] berhenti di batas, panggilan LLM = {len(rec.calls)} (3 tool + 1 dipaksa)")


def test_fallback_saat_llm_gagal():
    """LLM melempar -> jatuh ke generate_hermes_alert, tidak crash."""
    rec = Recorder([RuntimeError("kedua API mati")])
    old_llm = ai_hermes._call_llm
    old_gen = ai_hermes.generate_hermes_alert
    ai_hermes._call_llm = rec
    ai_hermes.generate_hermes_alert = lambda scan_json: "LAPORAN LAMA"

    try:
        result = ai_hermes.run_hermes_agent({"urls": ["http://x"]}, fallback_scan_json={"risk_level": "HIGH"})
    finally:
        ai_hermes._call_llm = old_llm
        ai_hermes.generate_hermes_alert = old_gen

    assert result["ok"] is False
    assert result["fell_back"] is True
    assert result["alert"] == "LAPORAN LAMA", result["alert"]
    assert result["status"] is None
    print("  [ok] gagal -> fallback ke laporan lama, status=None")


def test_argumen_json_rusak():
    """LLM mengirim JSON rusak -> dikembalikan sebagai error, loop lanjut."""
    from scripts import hermes_tools
    rec = Recorder([
        _tool_round("c1", "safe_browsing", "{url: tidak-valid"),
        _final("STATUS: SUSPICIOUS | argumen tool gagal"),
    ])
    executed = []
    old_llm = ai_hermes._call_llm
    old_tool = hermes_tools.call_tool
    ai_hermes._call_llm = rec
    hermes_tools.call_tool = lambda name, args: (executed.append(name), {"ok": True})[1]

    try:
        result = ai_hermes.run_hermes_agent({"urls": ["http://x"]})
    finally:
        ai_hermes._call_llm = old_llm
        hermes_tools.call_tool = old_tool

    assert executed == [], "tool tidak boleh dipanggil dengan JSON rusak"
    assert result["ok"] is True
    assert "GAGAL" in result["trace"][0]["summary"]
    print("  [ok] JSON rusak ditangani sebagai error, loop tidak putus")


def test_argumen_bukan_objek():
    """JSON valid tapi bukan objek (mis. array) -> error, bukan crash."""
    from scripts import hermes_tools
    rec = Recorder([
        _tool_round("c1", "safe_browsing", '["http://x"]'),
        _final("STATUS: SAFE | selesai"),
    ])
    executed = []
    old_llm = ai_hermes._call_llm
    old_tool = hermes_tools.call_tool
    ai_hermes._call_llm = rec
    hermes_tools.call_tool = lambda name, args: (executed.append(name), {"ok": True})[1]

    try:
        result = ai_hermes.run_hermes_agent({"urls": ["http://x"]})
    finally:
        ai_hermes._call_llm = old_llm
        hermes_tools.call_tool = old_tool

    assert result["ok"] is True
    assert "GAGAL" in result["trace"][0]["summary"]
    print("  [ok] argumen non-objek ditolak tanpa crash")


def test_tanpa_api_key():
    """Tanpa API key sama sekali -> langsung fallback, tidak memanggil LLM."""
    old_p, old_d = ai_hermes.PANITIA_API_KEY, ai_hermes.DEEPSEEK_API_KEY
    old_gen = ai_hermes.generate_hermes_alert
    ai_hermes.PANITIA_API_KEY = ""
    ai_hermes.DEEPSEEK_API_KEY = ""
    ai_hermes.generate_hermes_alert = lambda scan_json: "LAPORAN LAMA"

    try:
        result = ai_hermes.run_hermes_agent({"urls": ["http://x"]}, fallback_scan_json={"a": 1})
    finally:
        ai_hermes.PANITIA_API_KEY, ai_hermes.DEEPSEEK_API_KEY = old_p, old_d
        ai_hermes.generate_hermes_alert = old_gen

    assert result["fell_back"] is True
    assert result["steps_used"] == 0
    print("  [ok] tanpa API key -> fallback langsung")


def test_allowed_tools():
    """allowed_tools membatasi schema yang dikirim ke LLM."""
    from scripts import hermes_tools
    rec = Recorder([_final("STATUS: SAFE | selesai")])
    old_llm = ai_hermes._call_llm
    ai_hermes._call_llm = rec
    try:
        ai_hermes.run_hermes_agent({"urls": ["http://x"]}, allowed_tools=["safe_browsing"])
    finally:
        ai_hermes._call_llm = old_llm

    names = [t["function"]["name"] for t in rec.tools_seen[0]]
    assert names == ["safe_browsing"], names
    print(f"  [ok] allowed_tools diteruskan: {names}")


def test_osint_gagal_dilaporkan_jujur():
    """
    perform_osint_search tidak pernah melempar — ia mengembalikan string
    kegagalan. Tool harus menerjemahkannya jadi ok=False, kalau tidak agent
    akan membaca "tidak ada informasi" sebagai temuan bahwa domainnya bersih.
    """
    from scripts import ai_hermes, hermes_tools

    old = ai_hermes.perform_osint_search
    ai_hermes.perform_osint_search = lambda q: "Informasi publik tidak tersedia."
    try:
        r = hermes_tools.tool_osint_search("apa saja")
        assert r["ok"] is False, f"kegagalan OSINT harus ok=False, dapat {r}"
        assert "gagal" in r["error"].lower()
    finally:
        ai_hermes.perform_osint_search = old

    # Kebalikannya: hasil sungguhan tetap dianggap sukses.
    ai_hermes.perform_osint_search = lambda q: "1. domain ini dilaporkan phishing"
    try:
        r = hermes_tools.tool_osint_search("apa saja")
        assert r["ok"] is True and "phishing" in r["osint"]
    finally:
        ai_hermes.perform_osint_search = old

    print("  [ok] kegagalan OSINT dilaporkan sebagai error, bukan temuan")


def test_all():
    print("=" * 60)
    print("UJI LOOP AGENT HERMES (tanpa API)")
    print("=" * 60)
    test_import()
    test_parse_status()
    test_loop_selesai_normal()
    test_dedup_tool_call()
    test_henti_di_max_steps()
    test_fallback_saat_llm_gagal()
    test_argumen_json_rusak()
    test_argumen_bukan_objek()
    test_tanpa_api_key()
    test_allowed_tools()
    test_osint_gagal_dilaporkan_jujur()
    print("=" * 60)
    print("SEMUA UJI LULUS")
    print("=" * 60)


if __name__ == "__main__":
    test_all()
