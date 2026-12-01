# Cheat Sheet — Güvenli HTTP İstemcisi: TLS, Zaman Aşımı, SSRF

Anahtar kelimeler: requests güvenli kullanım, httpx, timeout, verify, CA bundle, allow_redirects, SSRF önleme, urllib, Session, retry, TLS 1.2, OWASP SSRF Prevention Cheat Sheet, OWASP TLS Cheat Sheet

## HTTP istemcisi — Kontrol listesi

1. TLS doğrulaması açık kalır (`verify=True` varsayılan). Kurum içi CA için `verify="/yol/ca.pem"`. (CWE-295)
2. Her isteğe `timeout=(bağlantı, okuma)` verilir; `requests` varsayılan olarak SONSUZ bekler (kaynak tüketimi).
3. Hedef URL kullanıcıdan geliyorsa şema/host izin listesi ve iç IP kontrolü yapılır. (CWE-918)
4. Kullanıcı URL'lerinde yönlendirme kapatılır (`allow_redirects=False`) veya her adım yeniden doğrulanır.
5. Yanıt boyutu sınırlanır (`stream=True` + okunan bayt sayısı kontrolü).
6. Kimlik bilgileri URL'ye değil başlığa konur ve loglanmaz.

## HTTP istemcisi — Örnek

```python
import requests
session = requests.Session()
session.headers["Authorization"] = f"Bearer {os.environ['API_TOKEN']}"

def get_report(report_id: int):
    r = session.get(f"https://api.example.com/reports/{int(report_id)}", timeout=(3, 10))
    r.raise_for_status()
    return r.json()
```

Burada host sabittir; kullanıcı yalnız tam sayıya dönüştürülen bir kimlik verir, bu nedenle SSRF yoktur.

## Sunucu tarafı TLS notları

Python `ssl.create_default_context()` güvenli varsayılanlar kullanır (sertifika ve host adı doğrulaması açık,
TLS 1.2+). `ssl._create_unverified_context()`, `CERT_NONE` ve `check_hostname = False` kullanılmaz.
`urllib3.disable_warnings()` ile uyarıların susturulması genellikle kapatılmış doğrulamaya işaret eder.
