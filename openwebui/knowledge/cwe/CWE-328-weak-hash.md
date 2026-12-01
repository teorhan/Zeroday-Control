# CWE-328 — Zayıf Kriptografik Özet (MD5, SHA-1, Tuzsuz Parola Hash'i)

Anahtar kelimeler: weak hash, zayıf hash, hashlib.md5, hashlib.sha1, parola hash, password hashing, bcrypt, argon2, scrypt, pbkdf2_hmac, salt, tuz, usedforsecurity, CWE-327, CWE-916, CWE-759
OWASP: A02:2021 Cryptographic Failures | Varsayılan risk: Orta (parola için Yüksek)

## CWE-328 Zayıf Hash — Nasıl tanınır

MD5 ve SHA-1 çakışma (collision) saldırılarına karşı kırıktır; imza, sertifika veya saldırgana karşı bütünlük
için kullanılamaz. Parola saklamak için MD5, SHA-1 hatta tek tur SHA-256 de uygun değildir: bunlar çok hızlıdır
ve GPU ile saniyede milyarlarca deneme yapılır; tuz yoksa gökkuşağı tabloları kullanılır (CWE-916, CWE-759).
Sinyaller: `hashlib.md5(password.encode()).hexdigest()`, `hashlib.sha1(...)`, `hashlib.new("md5", ...)`,
fonksiyon/değişken adında password, token, signature, auth geçmesi.

## CWE-328 Zayıf Hash — Güvensiz ve güvenli Python örneği

```python
import hashlib
def store_password(password):
    return hashlib.md5(password.encode()).hexdigest()           # CWE-328 / CWE-916
```

```python
import hashlib, hmac, os
def hash_password(password):
    salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600_000)
    return salt + digest

def verify_password(password, stored):
    salt, digest = stored[:16], stored[16:]
    candidate = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600_000)
    return hmac.compare_digest(candidate, digest)
```

Tercih edilen kütüphaneler: `argon2-cffi` (Argon2id), `bcrypt`, `hashlib.scrypt`.

## CWE-328 Zayıf Hash — Yanlış alarm (güvenli sayılan durumlar)

Dosya değişikliği tespiti, önbellek anahtarı, veri tekilleştirme (deduplication), ETag üretimi veya
güvenlikle ilgisi olmayan tanımlayıcılar için MD5/SHA-1 kullanımı güvenlik açığı değildir.
`hashlib.md5(data, usedforsecurity=False)` bu amacı açıkça belgeler. Amaç koddan çıkarılamıyorsa "belirsiz" denir.

## CWE-328 Zayıf Hash — Düzeltme ve rapor cümlesi

Düzeltme: parolalar için Argon2id/bcrypt/scrypt/PBKDF2 (yüksek iterasyon, rastgele tuz); bütünlük/imza için
SHA-256+ ve HMAC; karşılaştırmada `hmac.compare_digest`.
Rapor örneği: "Satır 3: parola MD5 ile tuzsuz özetleniyor (CWE-328/CWE-916, OWASP A02). Argon2id veya PBKDF2 kullanılmalı."
