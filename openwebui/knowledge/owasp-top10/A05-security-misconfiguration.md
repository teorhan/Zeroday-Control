# OWASP A05:2021 — Security Misconfiguration (Güvenlik Yanlış Yapılandırması)

Anahtar kelimeler: A05, security misconfiguration, yanlış yapılandırma, debug=True, DEBUG, XXE, varsayılan parola, açık hata mesajı, CORS *, güvenlik başlıkları, CWE-489, CWE-611, CWE-16, CWE-209
OWASP 2025 karşılığı: A02:2025 Security Misconfiguration

## A05 Security Misconfiguration — Tanım

Güvenlik ayarlarının eksik, yanlış veya varsayılan bırakılmasıdır: üretimde açık debug modu, ayrıntılı hata
mesajlarında yığın izi (stack trace), varsayılan hesaplar ve parolalar, gereksiz açık servisler, dizin listeleme,
eksik güvenlik başlıkları, aşırı izinli CORS (`Access-Control-Allow-Origin: *` + kimlik bilgisi), bulut
depolama izinleri. 2021'de XML External Entities (XXE) de bu kategoriye taşındı.

## A05 Security Misconfiguration — Python kodunda aranacaklar

- `app.run(debug=True)`, Django `DEBUG = True`. Bkz. CWE-489 kartı.
- Dış varlık çözen XML ayrıştırıcıları (`resolve_entities=True`, `no_network=False`). Bkz. CWE-611 kartı.
- `CORS(app, origins="*", supports_credentials=True)`.
- `SESSION_COOKIE_SECURE = False`, `SESSION_COOKIE_HTTPONLY = False`.
- İstisnaların kullanıcıya `str(e)` veya `traceback.format_exc()` ile gösterilmesi (CWE-209).
- `ALLOWED_HOSTS = ["*"]` (Django).

## A05 Security Misconfiguration — Önleme

Tekrarlanabilir ve sertleştirilmiş kurulum süreci; ortam başına ayrı yapılandırma (geliştirme/üretim);
varsayılanı güvenli ayarlar; kullanılmayan özellikleri kaldırma; güvenlik başlıkları; yapılandırmanın
otomatik doğrulanması. Debug ve ayrıntılı hata mesajları yalnız geliştirme ortamında açık olmalıdır.
