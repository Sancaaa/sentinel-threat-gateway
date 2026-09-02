"""
Quick self-test to verify helper functions and dummy parsers.
"""

import os
import sys

# Ensure root dir is in sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from scripts.dom_phishing_detector import analyze_url_heuristics
from scripts.vt_client import calculate_sha256

def test_all():
    print("[TEST 1] Testing SHA-256 calculation...")
    sample_bytes = b"Hello SENTINEL Hackathon 2026"
    hash_res = calculate_sha256(sample_bytes)
    assert len(hash_res) == 64
    print(f"[OK] Hash generated: {hash_res}")

    print("\n[TEST 2] Testing DOM Heuristics on Mock URL...")
    heuristic_res = analyze_url_heuristics("http://login-bpjs-palsu.xyz", timeout=1)
    print(f"[OK] Heuristic result: {heuristic_res.get('risk_verdict')}")
    print(f"     Indicators: {heuristic_res.get('indicators')}")

    print("\n[SUCCESS] All micro-script unit tests passed!")

if __name__ == "__main__":
    test_all()
