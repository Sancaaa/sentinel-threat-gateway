"""
PDF Link & Macro Extractor for SENTINEL Threat Gateway
Author: Anggota 3 (Scripter)
Target: Anggota 1 (Pipeline Integrator)
"""

import re
from typing import List, Dict, Any

def extract_links_from_pdf(pdf_path: str) -> List[str]:
    """
    Mengekstrak seluruh URL/hyperlink yang tersembunyi di dalam halaman dokumen PDF.
    Mendukung pypdf / PyMuPDF dengan fallback Regex pada binary stream.
    """
    found_urls = set()

    # 1. Coba menggunakan pypdf jika terpasang
    try:
        from pypdf import PdfReader
        reader = PdfReader(pdf_path)
        for page in reader.pages:
            if "/Annots" in page:
                for annot in page["/Annots"]:
                    obj = annot.get_object()
                    if "/A" in obj and "/URI" in obj["/A"]:
                        found_urls.add(obj["/A"]["/URI"])
    except Exception:
        pass

    # 2. Coba menggunakan PyMuPDF (fitz) jika terpasang
    try:
        import fitz
        doc = fitz.open(pdf_path)
        for page in doc:
            links = page.get_links()
            for link in links:
                if link.get("uri"):
                    found_urls.add(link.get("uri"))
    except Exception:
        pass

    # 3. Fallback: Ekstraksi Regex langsung dari raw binary stream PDF
    try:
        with open(pdf_path, "rb") as f:
            content = f.read().decode("latin1", errors="ignore")
            regex_urls = re.findall(r'https?://(?:[-\w.]|(?:%[\da-fA-F]{2}))+[/\w\-.~:?#[\]@!$&\'()*+,;=]*', content)
            for u in regex_urls:
                # Bersihkan URL dari tag internal PDF jika ada
                clean_u = u.split(")")[0].split(">")[0].strip()
                if "." in clean_u:
                    found_urls.add(clean_u)
    except Exception:
        pass

    return list(found_urls)
