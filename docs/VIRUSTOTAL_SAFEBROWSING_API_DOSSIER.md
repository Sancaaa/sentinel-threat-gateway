# 📡 VirusTotal v3 & Google Safe Browsing v4 API Dossier
**Disusun oleh:** Anggota 3 (API Researcher)  
**Untuk:** Anggota 1 (Pipeline Integrator) & Anggota 2 (Mock Server / DevOps)  
**Proyek:** SENTINEL Threat Gateway  

---

## 1. 🛡️ VirusTotal API v3

### A. Konfigurasi Dasar
* **Base URL:** `https://www.virustotal.com/api/v3`
* **Wajib Header:**  
  ```http
  x-apikey: <YOUR_VIRUSTOTAL_API_KEY>
  Accept: application/json
  ```
* **Free Tier Quota & Limit:**
  * **Rate Limit:** 4 requests per menit (Wajib ada delay/cache di kode kita!).
  * **Daily Limit:** 500 requests per hari.
  * **Direct Upload Limit:** Maksimal ukuran file 32 MB.

---

### B. Endpoint Utama

#### 1. Quick Hash Lookup (Langkah Pertama - 0 Byte Bandwidth)
Cek apakah file sudah pernah di-scan oleh VirusTotal berdasarkan nilai SHA-256 / SHA-1 / MD5 hash-nya.
* **HTTP Method:** `GET`
* **Endpoint:** `/files/{sha256_hash}`
* **Contoh Request (Python):**
  ```python
  import requests

  headers = {"x-apikey": "YOUR_API_KEY", "Accept": "application/json"}
  response = requests.get("https://www.virustotal.com/api/v3/files/e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", headers=headers)
  ```
* **Respon Sukses (`200 OK`):**
  ```json
  {
    "data": {
      "id": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "type": "file",
      "attributes": {
        "meaningful_name": "Undangan_Nikah.apk",
        "last_analysis_stats": {
          "malicious": 45,
          "suspicious": 3,
          "undetected": 22,
          "harmless": 0,
          "timeout": 0
        },
        "last_analysis_results": {
          "Kaspersky": {
            "category": "malicious",
            "result": "HEUR:Trojan-Spy.AndroidOS.SmsStealer"
          },
          "Avast": {
            "category": "malicious",
            "result": "Android:SpyBanker-DJ"
          }
        },
        "type_description": "Android Package"
      }
    }
  }
  ```
* **Respon Hash Tidak Ditemukan (`404 Not Found`):**
  ```json
  {
    "error": {
      "code": "NotFoundError",
      "message": "File not found"
    }
  }
  ```
  *(Jika 404, lanjut ke Langkah 2: Upload File Biner).*

---

#### 2. File Upload Fallback (Langkah Kedua - Jika Hash 404)
Mengirim file fisik ke antrean scanning VirusTotal jika file belum pernah tercatat di database mereka.
* **HTTP Method:** `POST`
* **Endpoint:** `/files`
* **Content-Type:** `multipart/form-data`
* **Contoh Request (Python):**
  ```python
  with open("sample.apk", "rb") as f:
      files = {"file": ("sample.apk", f)}
      response = requests.post("https://www.virustotal.com/api/v3/files", headers={"x-apikey": "YOUR_API_KEY"}, files=files)
  ```
* **Respon Sukses (`200 OK`):**
  ```json
  {
    "data": {
      "id": "OGMzMDcyNmE3YjM5M...==",
      "type": "analysis"
    }
  }
  ```
* **Polling Status Analisis:**
  `GET /analyses/{id}` -> Tunggu sampai `"status": "completed"`.

---

#### 3. URL Scan Lookup
Cek reputasi URL hasil ekstraksi dari chat atau isi dokumen PDF.
* **Format URL ID di VirusTotal:** Base64 encoded URL **tanpa padding `=`**
  ```python
  import base64
  url = "http://login-bpjs-palsu.xyz"
  url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
  # Endpoint: GET /api/v3/urls/{url_id}
  ```
* **HTTP Method:** `GET`
* **Endpoint:** `/urls/{url_id}`
* **Respon Sukses (`200 OK`):**
  ```json
  {
    "data": {
      "attributes": {
        "last_analysis_stats": {
          "malicious": 12,
          "suspicious": 2,
          "harmless": 56
        },
        "categories": {
          "Forcepoint ThreatSeeker": "phishing and other scams"
        }
      }
    }
  }
  ```

---

## 2. 🌐 Google Safe Browsing API v4

### A. Konfigurasi Dasar
* **Endpoint:** `POST https://safebrowsing.googleapis.com/v4/threatMatches:find?key=<GSB_API_KEY>`
* **Content-Type:** `application/json`

### B. Payload Request
```json
{
  "client": {
    "clientId": "sentinel-threat-gateway",
    "clientVersion": "1.0.0"
  },
  "threatInfo": {
    "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
    "platformTypes": ["ANY_PLATFORM"],
    "threatEntryTypes": ["URL"],
    "threatEntries": [
      {"url": "http://login-bpjs-palsu.xyz"},
      {"url": "https://secure-bank-update-2026.com"}
    ]
  }
}
```

### C. Respon Output
* **Jika Terdeteksi Berbahaya:**
  ```json
  {
    "matches": [
      {
        "threatType": "SOCIAL_ENGINEERING",
        "platformType": "ANY_PLATFORM",
        "threat": {
          "url": "http://login-bpjs-palsu.xyz"
        },
        "threatEntryType": "URL"
      }
    ]
  }
  ```
* **Jika Aman (Bersih):**
  Respon berupa objek JSON kosong `{}`.
