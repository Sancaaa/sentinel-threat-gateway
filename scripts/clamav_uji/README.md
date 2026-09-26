# Database signature UJI untuk ClamAV

Hanya untuk uji integrasi `scripts/test_clamav.py` (lokal dan CI). **Bukan
database produksi** — di server, clamd memakai database resmi dari `freshclam`.

| Berkas | Isi |
|---|---|
| `sentinel-uji.ndb` | Pola byte `SENTINEL-CLAMAV-UJI-PENANDA-7f3a9c` di posisi mana pun. Penanda tidak berbahaya. |
| `eicar-uji.hdb` | Hash MD5 file uji EICAR (standar industri, tidak berbahaya). Hanya hash — tidak ada isi EICAR di repo. |

Menjalankan clamd dengan database ini saja (tanpa unduhan 300 MB):

```
DatabaseDirectory <folder ini>
TCPSocket 3310
TCPAddr 127.0.0.1
StreamMaxLength 40M
Foreground yes
```
