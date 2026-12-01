# CWE-377 — Güvensiz Geçici Dosya (tempfile.mktemp Yarış Koşulu)

Anahtar kelimeler: insecure temporary file, güvensiz geçici dosya, tempfile.mktemp, race condition, yarış koşulu, TOCTOU, NamedTemporaryFile, mkstemp, TemporaryDirectory, /tmp, symlink saldırısı
OWASP: A04:2021 Insecure Design | Varsayılan risk: Orta

## CWE-377 Güvensiz Geçici Dosya — Nasıl tanınır

`tempfile.mktemp()` yalnızca bir dosya ADI üretir, dosyayı oluşturmaz. Ad üretimi ile dosyanın daha sonra
`open()` ile açılması arasındaki zaman aralığında, aynı paylaşılan dizinde (`/tmp`) başka bir kullanıcı o adla
bir dosya veya sembolik bağlantı oluşturabilir (TOCTOU yarış koşulu). Sonuçta uygulama saldırganın dosyasına
yazar ya da başka bir dosyanın üzerine yazar. Benzer sinyaller: `"/tmp/" + name` ile tahmin edilebilir yol,
`os.path.exists(p)` kontrolünden sonra `open(p, "w")`.

## CWE-377 Güvensiz Geçici Dosya — Güvensiz ve güvenli Python örneği

```python
import tempfile
def write_report(data):
    path = tempfile.mktemp(suffix=".txt")       # CWE-377: ad üretildi, dosya henüz yok
    with open(path, "w") as handle:
        handle.write(data)
    return path
```

```python
import tempfile
def write_report(data):
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as handle:
        handle.write(data)                       # dosya atomik ve 0600 izniyle oluşturuldu
        return handle.name
```

`tempfile.mkstemp()` dosyayı atomik oluşturup tanımlayıcı döndürür; `TemporaryDirectory()` özel bir dizin sağlar.

## CWE-377 Güvensiz Geçici Dosya — Yanlış alarm ve düzeltme

`tempfile.TemporaryFile`, `NamedTemporaryFile`, `mkstemp` ve `TemporaryDirectory` bu riski taşımaz. Tek
kullanıcılı, uygulamaya özel izinli bir dizinde sabit adla dosya yazmak genellikle bu CWE kapsamında değildir.
Düzeltme: atomik oluşturan `tempfile` API'lerini kullanın, `mktemp` kullanmayın.
Rapor örneği: "Satır 3: `tempfile.mktemp` ile üretilen ad sonradan açılıyor; yarış koşulu (CWE-377, OWASP A04)."
