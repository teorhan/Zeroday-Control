# OWASP A09:2021 — Security Logging and Monitoring Failures (Güvenlik Loglama ve İzleme Hataları)

Anahtar kelimeler: A09, logging failures, loglama, izleme, audit log, log injection, hassas veri loglama, parola loglama, logging modülü, CWE-778, CWE-117, CWE-532, CWE-223
OWASP 2025 karşılığı: A09:2025 Security Logging and Alerting Failures

## A09 Logging and Monitoring Failures — Tanım

Saldırıların tespit edilememesi ve müdahale edilememesidir. Başarısız girişler, yetki hataları ve yüksek
değerli işlemler loglanmazsa ihlal aylarca fark edilmeyebilir. Tersine, loglara parola/token yazılması
(CWE-532) ve kullanıcı girdisinin satır sonu karakterleriyle loglara sahte kayıt eklemesi (log injection,
CWE-117) de bu kategoriyle ilgilidir.

## A09 Logging and Monitoring Failures — Python kodunda aranacaklar

- Giriş başarısızlığı, yetki reddi (403) ve hassas işlemlerde log kaydı olmaması (CWE-778).
- `logging.info(f"login {username} {password}")` gibi parola, token veya kart verisi loglanması (CWE-532).
- `except Exception: pass` ile güvenlik hatalarının sessizce yutulması.
- Kullanıcı girdisinin `\n` temizlenmeden log satırına yazılması (CWE-117).
- `print` ile hata ayıklama çıktısının üretimde hassas veri sızdırması.

## A09 Logging and Monitoring Failures — Önleme ve kapsam notu

Kimlik doğrulama, erişim kontrolü ve girdi doğrulama hatalarını bağlamla birlikte logla; logları merkezi ve
değiştirilemez bir yerde tut; uyarı (alerting) eşikleri tanımla; hassas veriyi maskele; log girdilerini
kodla/temizle. Kapsam notu: Zeroday Guard'ın AST adayları bu kategoriyi doğrudan aramaz; model kodu genel
incelerken bu belge yol göstericidir.
