# CWE-22 — Path Traversal ve Zip Slip (Dizin Geçişi, Güvensiz Arşiv Çıkarma)

Anahtar kelimeler: path traversal, dizin geçişi, ../, open(), pathlib, read_text, send_file, zip slip, tarfile.extractall, zipfile, shutil.unpack_archive, filter='data', is_relative_to, resolve
OWASP: A01:2021 Broken Access Control | Varsayılan risk: Yüksek

## CWE-22 Path Traversal — Nasıl tanınır

Dosya yolu dış kaynaklı bir değerle kurulup `open()`, `Path.read_text()`, `write_bytes()`, `unlink()` veya
Flask `send_file()` ile kullanılırsa saldırgan `../../etc/passwd` ya da mutlak yol (`/etc/passwd`,
`C:\Windows\...`) vererek izinli klasör dışına çıkabilir. `os.path.join(base, user)` güvenli DEĞİLDİR:
ikinci argüman mutlak yolsa base yok sayılır. Yalnız `..` metnini silmek de yetmez (`....//`).

## CWE-22 Path Traversal — Güvensiz ve güvenli Python örneği

```python
from pathlib import Path
BASE = Path("uploads")
def read_unsafe(name):
    return (BASE / name).read_text()                 # CWE-22: name = "../../secret.txt"

def read_safe(name):
    root = BASE.resolve()
    target = (root / name).resolve()
    if not target.is_relative_to(root):              # kanonik yol izinli kökün içinde mi?
        raise PermissionError("izin verilmeyen yol")
    return target.read_text()
```

`resolve()` sembolik bağlantıları ve `..` ifadelerini çözer; ardından `is_relative_to` (Python 3.9+) veya
`os.path.commonpath([root, target]) == root` kontrolü yapılır.

## CWE-22 Zip Slip — Arşiv çıkarma riski

`tarfile.extractall()`, `zipfile.ZipFile.extractall()` ve `shutil.unpack_archive()` arşivdeki üye adlarını
hedef yola ekler. `../../.bashrc` veya mutlak yol içeren kötü niyetli arşiv hedef klasör dışına dosya yazar;
tar arşivlerinde sembolik/sert bağlantılar da kullanılabilir.

```python
import tarfile
def unpack(path, dest):
    with tarfile.open(path) as tar:
        tar.extractall(dest, filter="data")   # Python 3.12+ (3.8+ güvenlik yamalarında da var)
```

`filter="data"` mutlak yolları, `..` bileşenlerini ve tehlikeli bağlantıları reddeder. Zip için her üyenin
hedef yolu kanonikleştirilip kök içinde olduğu kontrol edilmelidir.

## CWE-22 — Yanlış alarm ve düzeltme

Yol tamamen sabitse (`open("config.ini")`) veya değer sabit bir izin listesinden seçiliyorsa risk yoktur.
Uygulamanın kendi ürettiği dosya adları (ör. `uuid4().hex`) güvenlidir. Düzeltme: kanonik yol + kök içi
kontrolü, dosya adları için izin listesi veya `secure_filename`, arşivlerde `filter="data"`.
Rapor örneği: "Satır 4: `name` parametresi yola ekleniyor, kök içi kontrolü yok (CWE-22, OWASP A01)."
