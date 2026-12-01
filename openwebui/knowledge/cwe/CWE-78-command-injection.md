# CWE-78 — OS Command Injection (İşletim Sistemi Komut Enjeksiyonu)

Anahtar kelimeler: command injection, komut enjeksiyonu, os.system, os.popen, subprocess.run shell=True, Popen, shlex, kabuk metakarakteri, asyncio.create_subprocess_shell, os.exec
OWASP: A03:2021 Injection | Varsayılan risk: Yüksek

## CWE-78 Command Injection — Nasıl tanınır

Dış kaynaklı bir değer kabuk (shell) tarafından yorumlanan bir komut METNİNE eklenirse saldırgan `;`, `&&`,
`|`, `$()` veya ters tırnak ile ek komut çalıştırabilir. Python sinyalleri: `os.system("ping " + host)`,
`os.popen(cmd)`, `subprocess.run(cmd, shell=True)`, `subprocess.getoutput(...)`,
`asyncio.create_subprocess_shell(cmd)`. `os.execv(path, args)` ve `os.spawn*` kabuk kullanmaz ama
çalıştırılacak programın yolu dışarıdan geliyorsa saldırgan programı seçebilir.

## CWE-78 Command Injection — Güvensiz Python örneği

```python
import subprocess
def ping(host):
    return subprocess.run(f"ping -c 1 {host}", shell=True, capture_output=True)  # CWE-78
```

`host = "8.8.8.8; cat /etc/passwd"` ikinci bir komut çalıştırır.

## CWE-78 Command Injection — Güvenli Python örneği

```python
import ipaddress, subprocess
def ping(host):
    ipaddress.ip_address(host)                     # biçim doğrulaması (izin listesi)
    return subprocess.run(["ping", "-c", "1", host], shell=False, capture_output=True, timeout=5)
```

Program sabittir, argümanlar LİSTE olarak verilir ve `shell=False` olduğu için metakarakterler yorumlanmaz.
Liste biçiminde `shlex.quote` KULLANILMAZ: kabuk olmadığı için gereksizdir ve tırnakları argümana ekleyerek
programın yanlış değer almasına yol açar; `shlex.quote` yalnız kabuk zorunluysa metin komutta kullanılır.
Argümanın `-` ile başlayıp seçenek olarak yorumlanmaması için gerekirse `--` ayırıcısı eklenir.

## CWE-78 Command Injection — Yanlış alarm (güvenli sayılan durumlar)

Tamamen sabit komutlar (`os.system("clear")`, `subprocess.run(["git", "status"])`) dış veri içermediği için
komut enjeksiyonu değildir. Liste biçimi ve `shell=False` kullanılan çağrıda risk yalnızca program yolunun
veya tehlikeli seçeneklerin dışarıdan seçilmesiyle sınırlıdır. Ancak sabit metin içinde `$VAR` veya ters
tırnak geçiyorsa kabuk ortam değişkenini genişletir; bu durum sabit sayılmamalıdır.

## CWE-78 Command Injection — Düzeltme ve rapor cümlesi

Düzeltme: kabuktan kaçının; sabit program + doğrulanmış argüman listesi + `shell=False` kullanın; mümkünse
komut yerine Python kütüphanesi kullanın (ör. dosya kopyalamak için `shutil`). `shlex.quote` yalnızca kabuk
zorunluysa son çaredir.
Rapor örneği: "Satır 3: `host` f-string ile komut metnine ekleniyor ve `shell=True` (CWE-78, OWASP A03)."
