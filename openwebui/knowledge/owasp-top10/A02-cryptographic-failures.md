# OWASP A02:2021 — Cryptographic Failures (Kriptografik Hatalar)

Anahtar kelimeler: A02, cryptographic failures, şifreleme hatası, zayıf hash, MD5, SHA-1, random, secrets, TLS verify=False, düz metin parola, ECB, sabit IV, CWE-327, CWE-328, CWE-338, CWE-295, CWE-916
OWASP 2025 karşılığı: A04:2025 Cryptographic Failures

## A02 Cryptographic Failures — Tanım

Hassas verinin (parola, kart numarası, sağlık verisi, oturum token'ı) şifrelenmemesi veya zayıf/yanlış
kriptografi ile korunmasıdır. Eski adı "Sensitive Data Exposure"dı; 2021'de kök nedene, yani kriptografi
hatalarına odaklanacak şekilde yeniden adlandırıldı. Tipik biçimler: parolanın MD5/SHA-1 ile veya tuzsuz
saklanması, güvenlik token'ının `random` ile üretilmesi, TLS sertifika doğrulamasının kapatılması, verinin
HTTP ile düz metin taşınması, sabit/yeniden kullanılan anahtar veya IV, ECB modu.

## A02 Cryptographic Failures — Python kodunda aranacaklar

- `hashlib.md5` / `hashlib.sha1` parola, imza veya token için mi kullanılıyor? Bkz. CWE-328 kartı.
- Token, OTP, sıfırlama kodu `random` modülüyle mi üretiliyor? Bkz. CWE-338 kartı.
- `requests`/`httpx` çağrılarında `verify=False` var mı? Bkz. CWE-295 kartı.
- `Crypto.Cipher.AES.new(key, AES.MODE_ECB)`, sabit `iv = b"0000000000000000"` gibi kullanımlar var mı?
- Anahtar kaynak kodda sabit mi? Bkz. CWE-798 kartı.

## A02 Cryptographic Failures — Önleme

Veriyi sınıflandır ve gereksiz hassas veriyi saklama; aktarımda TLS kullan ve doğrulamayı açık tut; parolalar
için Argon2id/bcrypt/scrypt/PBKDF2; rastgelelik için `secrets`; şifreleme için kimlik doğrulamalı modlar
(AES-GCM, `cryptography.fernet`); anahtarları gizli bilgi yöneticisinde tut.
