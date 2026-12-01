# Cheat Sheet — Dosya Yükleme, Dosya Yolları ve Arşivler

Anahtar kelimeler: file upload, dosya yükleme, secure_filename, uzantı izin listesi, MIME, boyut sınırı, path traversal, pathlib resolve, is_relative_to, send_from_directory, zip slip, tarfile filter, OWASP File Upload Cheat Sheet

## Dosya yükleme — Kurallar

Yüklenen dosyanın adına güvenilmez: kullanıcı adını `../../app.py` veya `shell.php` yapabilir. Sunucu kendi
adını üretir (`uuid4().hex + uzantı`) veya `werkzeug.utils.secure_filename` kullanır. Uzantı izin listesiyle
(`{".png", ".jpg", ".pdf"}`) kontrol edilir; yalnız `Content-Type` başlığına güvenilmez, gerekirse dosya imzası
(magic bytes) doğrulanır. Boyut sınırı uygulanır (Flask `MAX_CONTENT_LENGTH`). Yüklemeler web kökü dışında,
çalıştırma izni olmayan bir dizinde saklanır. Görüntüler yeniden işlenerek (re-encode) gömülü içerik temizlenir.

## Dosya yolları — Güvenli okuma kalıbı

```python
from pathlib import Path
from flask import send_from_directory, abort

UPLOAD_ROOT = Path("/srv/uploads").resolve()

def safe_path(name: str) -> Path:
    target = (UPLOAD_ROOT / name).resolve()
    if not target.is_relative_to(UPLOAD_ROOT):
        abort(404)
    return target

@app.get("/files/<path:name>")
def download(name):
    return send_from_directory(UPLOAD_ROOT, name)   # Flask içte güvenli birleştirme yapar
```

`send_file(user_path)` yerine `send_from_directory(kök, ad)` tercih edilir. `os.path.join(kök, ad)` tek başına
güvenli değildir (mutlak yol kökü ezer).

## Arşivler (Zip Slip) — Kurallar

`tarfile.extractall(dest, filter="data")` kullanılır; zip arşivlerinde her `ZipInfo.filename` için hedef yol
kanonikleştirilip kök içinde olduğu kontrol edilir; toplam açılmış boyut ve dosya sayısı sınırlanır (zip
bombası). İlgili kart: CWE-22.
