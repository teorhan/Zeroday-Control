# Cheat Sheet — Güvenli Alt Süreç ve İşletim Sistemi Kullanımı (subprocess, os)

Anahtar kelimeler: subprocess güvenli kullanım, shell=False, argüman listesi, shlex.quote, shlex.split, timeout, os.system alternatifi, shutil, OWASP OS Command Injection Defense Cheat Sheet

## Güvenli subprocess — Kurallar

1. Mümkünse dış program çağırma; Python kütüphanesi kullan: dosya kopyalama için `shutil.copy`, arşiv için
   `zipfile`/`tarfile`, ağ testi için `socket`, sıkıştırma için `gzip`.
2. Program çağırmak gerekiyorsa `subprocess.run([...], shell=False)` ile argümanları LİSTE olarak ver.
3. Program yolu sabit olsun; kullanıcı programı seçmesin. Gerekiyorsa izin listesinden seçilsin.
4. Kullanıcı argümanı seçenek gibi yorumlanmasın: `["grep", "--", pattern, path]`.
5. `timeout=` ver, `check=True` ile hata durumunu ele al, çıktıyı sınırla.
6. Ortam değişkenlerini daralt (`env={...}`), gerekirse çalışma dizinini (`cwd=`) sabitle.

## Güvenli subprocess — Örnekler

```python
import subprocess
# Kötü: os.system("convert " + filename + " out.png")
# İyi:
subprocess.run(["convert", "--", filename, "out.png"], shell=False, check=True, timeout=30)

# Kabuk gerçekten zorunluysa (boru hattı vb.) yalnız tek tek kaçışlanmış değerler:
import shlex
subprocess.run(f"tar czf - {shlex.quote(folder)} | gzip -t", shell=True, check=True, timeout=60)
```

## Güvenli subprocess — Dikkat edilecek API'ler

`os.system`, `os.popen`, `subprocess.getoutput`, `subprocess.getstatusoutput`, `asyncio.create_subprocess_shell`
ve `shell=True` her zaman kabuk kullanır. `os.exec*`/`os.spawn*` kabuk kullanmaz ama program yolunu dışarıdan
almamalıdır. Windows'ta `shell=False` olsa bile `.bat`/`.cmd` dosyaları `cmd.exe` üzerinden çalışır; bu
dosyalara kullanıcı argümanı verilmemelidir. İlgili kart: CWE-78.
