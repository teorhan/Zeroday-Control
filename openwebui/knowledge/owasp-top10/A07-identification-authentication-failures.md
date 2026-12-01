# OWASP A07:2021 — Identification and Authentication Failures (Kimlik Tanımlama ve Doğrulama Hataları)

Anahtar kelimeler: A07, authentication failures, kimlik doğrulama, sabit parola, hardcoded credentials, brute force, oturum yönetimi, session fixation, MFA, JWT, CWE-798, CWE-287, CWE-307, CWE-384, CWE-521
OWASP 2025 karşılığı: A07:2025 Authentication Failures

## A07 Authentication Failures — Tanım

Kullanıcının kimliğinin, oturumunun veya kimlik bilgilerinin yeterince korunmamasıdır. Eski adı "Broken
Authentication"dı. Örnekler: kaynak kodda sabit parola/API anahtarı, kaba kuvvet (brute force) ve kimlik
bilgisi doldurma (credential stuffing) saldırılarına karşı sınır olmaması, zayıf parola politikası, parolanın
düz metin veya zayıf hash ile saklanması, oturum kimliğinin URL'de taşınması, çıkışta oturumun geçersiz
kılınmaması, imzası doğrulanmayan JWT.

## A07 Authentication Failures — Python kodunda aranacaklar

- Sabit parola, API anahtarı, `SECRET_KEY`. Bkz. CWE-798 kartı.
- Giriş fonksiyonunda deneme sayacı/hız sınırı/kilitleme olmaması (CWE-307).
- Parola karşılaştırmasında `==` yerine `hmac.compare_digest` kullanılmaması (zamanlama sızıntısı).
- Parolanın MD5/SHA-1 ile saklanması. Bkz. CWE-328 kartı.
- `jwt.decode` ile imza doğrulamasının kapatılması. Bkz. CWE-347 kartı.
- Girişten sonra oturum kimliğinin yenilenmemesi (session fixation, CWE-384).

## A07 Authentication Failures — Önleme

Çok faktörlü kimlik doğrulama; varsayılan kimlik bilgisi kullanmama; parola kara listesi; giriş denemelerini
sınırlama ve loglama; güvenli oturum yöneticisi (girişte yeni oturum kimliği, `HttpOnly`/`Secure`/`SameSite`
çerezler); kimlik bilgilerini ortam değişkeni veya gizli bilgi yöneticisinde saklama.
