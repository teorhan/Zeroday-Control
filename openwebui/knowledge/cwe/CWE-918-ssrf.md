# CWE-918 — Server-Side Request Forgery (SSRF, Sunucu Taraflı İstek Sahteciliği)

Anahtar kelimeler: SSRF, sunucu taraflı istek, requests.get(url), httpx, urllib.request.urlopen, webhook, URL önizleme, cloud metadata 169.254.169.254, iç ağ, allowlist, DNS rebinding
OWASP: A10:2021 Server-Side Request Forgery | Varsayılan risk: Yüksek

## CWE-918 SSRF — Nasıl tanınır

Sunucu, kullanıcının verdiği veya kullanıcının etkileyebildiği bir URL'ye kendisi HTTP isteği yapıyorsa
saldırgan sunucuyu iç ağa yönlendirebilir: `http://localhost:6379`, `http://10.0.0.5/admin`, bulut
metadata servisi `http://169.254.169.254/latest/meta-data/` (kimlik bilgisi sızıntısı), `file://` şeması.
Python sinyalleri: `requests.get(url)`, `requests.post(user_url, ...)`, `httpx.get(url)`,
`urllib.request.urlopen(url)`; URL fonksiyon parametresi, `request.args["url"]`, webhook adresi veya
"bağlantı önizleme" özelliğinden geliyor. URL'nin yalnız yolu değil HOST kısmı dışarıdan seçiliyorsa risk yüksektir.

## CWE-918 SSRF — Güvensiz ve güvenli Python örneği

```python
import requests
def preview(url):
    return requests.get(url, timeout=5).text[:500]          # CWE-918: herhangi bir host
```

```python
import ipaddress, socket, requests
from urllib.parse import urlsplit
ALLOWED_HOSTS = {"api.example.com", "cdn.example.com"}

def preview(url):
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.hostname not in ALLOWED_HOSTS:
        raise ValueError("izin verilmeyen hedef")
    for info in socket.getaddrinfo(parts.hostname, 443):
        if not ipaddress.ip_address(info[4][0]).is_global:
            raise ValueError("iç ağ adresi")
    return requests.get(url, timeout=5, allow_redirects=False).text[:500]
```

## CWE-918 SSRF — Yanlış alarm (güvenli sayılan durumlar)

Sabit bir URL'ye (`requests.get("https://api.example.com/status")`) yapılan istek SSRF değildir. Host sabit,
yalnızca sorgu parametresi veya yol parçası kodlanarak değişiyorsa (`params={"q": term}`) risk düşüktür.
İstemci tarafı betikler (kullanıcının kendi makinesinde çalışan CLI) genellikle SSRF bağlamı taşımaz.

## CWE-918 SSRF — Düzeltme ve rapor cümlesi

Düzeltme: şema+host izin listesi, iç/özel IP aralıklarını reddetme (DNS çözümlemesinden SONRA kontrol),
yönlendirmeleri kapatma (`allow_redirects=False`), zaman aşımı, yanıt boyutu sınırı, ağ seviyesinde çıkış filtresi.
Rapor örneği: "Satır 3: `url` parametresi doğrulanmadan `requests.get` ile çağrılıyor (CWE-918, OWASP A10)."
