# CWE-295 — TLS Sertifika Doğrulamasının Kapatılması (Improper Certificate Validation)

Anahtar kelimeler: verify=False, requests, httpx, ssl._create_unverified_context, CERT_NONE, check_hostname=False, MITM, ortadaki adam, sertifika doğrulama, urllib3 InsecureRequestWarning
OWASP: A02:2021 Cryptographic Failures | Varsayılan risk: Yüksek

## CWE-295 TLS Doğrulaması — Nasıl tanınır

HTTPS istemcisinde sunucu sertifikasının doğrulanması kapatılırsa bağlantı şifreli olsa bile karşı tarafın
kimliği doğrulanmaz; aynı ağdaki saldırgan ortadaki adam (MITM) olarak trafiği okuyup değiştirebilir.
Python sinyalleri: `requests.get(url, verify=False)`, `httpx.Client(verify=False)`,
`ssl._create_unverified_context()`, `ctx.check_hostname = False` ile `ctx.verify_mode = ssl.CERT_NONE`,
`urllib3.disable_warnings(InsecureRequestWarning)` (uyarıyı susturmak genellikle verify=False'u gizler).

## CWE-295 TLS Doğrulaması — Güvensiz ve güvenli Python örneği

```python
import requests
def fetch_status(url):
    return requests.get(url, verify=False, timeout=5).text      # CWE-295
```

```python
import requests
def fetch_status(url):
    return requests.get(url, timeout=5).text                   # verify=True varsayılandır

# Kurum içi CA gerekiyorsa doğrulamayı kapatmak yerine CA paketini gösterin:
requests.get("https://intranet.local", verify="/etc/ssl/certs/company-ca.pem", timeout=5)
```

## CWE-295 TLS Doğrulaması — Yanlış alarm (güvenli sayılan durumlar)

`verify` adlı her parametre TLS ile ilgili değildir: bir JWT kütüphanesinin `verify=False` seçeneği (CWE-347),
bir form doğrulama bayrağı veya kendi fonksiyonunuzun `verify` argümanı bu CWE değildir. Yalnızca `localhost`
üzerinde düz HTTP kullanan bir test istemcisi de bu kapsamda değildir. Ağ istemcisi olduğu doğrulanmalıdır.

## CWE-295 TLS Doğrulaması — Düzeltme ve rapor cümlesi

Düzeltme: doğrulamayı açık bırakın, kurum içi CA için `verify="ca.pem"` veya sistem güven deposunu kullanın,
`check_hostname` açık kalsın. Ayrıca istek zaman aşımı (`timeout`) verin.
Rapor örneği: "Satır 3: `requests.get` çağrısında `verify=False`; MITM mümkün (CWE-295, OWASP A02)."
