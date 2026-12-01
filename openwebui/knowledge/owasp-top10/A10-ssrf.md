# OWASP A10:2021 — Server-Side Request Forgery (SSRF)

Anahtar kelimeler: A10, SSRF, server-side request forgery, sunucu taraflı istek sahteciliği, requests.get, urlopen, webhook, metadata, 169.254.169.254, iç ağ, allowlist, CWE-918
OWASP 2025 karşılığı: 2025 listesinde ayrı kategori değil; A01:2025 Broken Access Control kapsamına alındı.

## A10 SSRF — Tanım

Uygulamanın, kullanıcının sağladığı bir URL'yi doğrulamadan getirmesidir. Saldırgan sunucuyu güvenlik
duvarının arkasındaki iç servislere, yerel yönetim panellerine (`localhost:8080/admin`), veritabanlarına
(`redis://`, `gopher://`) veya bulut metadata servisine yönlendirerek kimlik bilgisi çalabilir. 2021'de
topluluk anketiyle listeye girdi; bulut mimarileri nedeniyle önemi artmaktadır.

## A10 SSRF — Python kodunda aranacaklar

- `requests.get/post/request`, `httpx`, `urllib.request.urlopen` çağrısına dış kaynaklı URL. Bkz. CWE-918 kartı.
- URL önizleme, webhook kaydı, "URL'den resim yükle", PDF/HTML render servisleri.
- Yönlendirmelerin takip edilmesi (`allow_redirects=True` varsayılanı) ile izin listesi atlatma.
- Host doğrulamasının DNS çözümlemesinden ÖNCE metin üzerinde yapılması (DNS rebinding).

## A10 SSRF — Önleme

Şema ve host izin listesi; çözümlenen IP'nin özel/iç aralıkta olmadığının kontrolü; yönlendirmeleri kapatma;
ağ katmanında sunucudan çıkışı kısıtlama; ham yanıtı kullanıcıya döndürmeme; zaman aşımı ve boyut sınırı.
