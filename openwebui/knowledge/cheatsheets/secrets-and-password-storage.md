# Cheat Sheet — Gizli Bilgi Yönetimi ve Parola Saklama

Anahtar kelimeler: secrets management, gizli bilgi yönetimi, .env, os.environ, python-dotenv, vault, rotate, parola saklama, password storage, argon2, bcrypt, pbkdf2, hmac.compare_digest, OWASP Password Storage Cheat Sheet, OWASP Secrets Management Cheat Sheet

## Gizli bilgi yönetimi — Kurallar

Parola, API anahtarı, token, özel anahtar ve bağlantı metinleri kaynak koda, docker imajına veya git geçmişine
yazılmaz. Ortam değişkeni (`os.environ["API_KEY"]`), git'e eklenmeyen `.env` dosyası (`.gitignore`) veya gizli
bilgi yöneticisi (HashiCorp Vault, bulut secret manager) kullanılır. Eksik gizli bilgi için uygulama açıkça
hata vermeli, sabit bir yedek değere düşmemelidir. Sızan anahtar hemen iptal edilip yenilenir (rotate);
git geçmişinden silmek tek başına yetmez. Pre-commit gizli bilgi taraması (gitleaks, detect-secrets) eklenir.

## Parola saklama — Kurallar

Parolalar şifrelenmez, yavaş ve tuzlu bir parola özet fonksiyonuyla saklanır. Tercih sırası: Argon2id
(`argon2-cffi`), scrypt (`hashlib.scrypt`), bcrypt, PBKDF2-HMAC-SHA256 (en az 600.000 iterasyon). Her parola
için rastgele tuz (`os.urandom(16)`) üretilir; kütüphaneler bunu otomatik yapar. MD5, SHA-1 ve tek tur SHA-256
parola için kullanılmaz (CWE-328, CWE-916).

```python
from argon2 import PasswordHasher
ph = PasswordHasher()
stored = ph.hash(password)
ph.verify(stored, attempt)          # eşleşmezse istisna fırlatır
```

## Gizli değer karşılaştırma

Token, HMAC veya API anahtarı karşılaştırırken `==` yerine `hmac.compare_digest(a, b)` kullanılır; `==`
ilk farklı karakterde durduğu için zamanlama yan kanalı oluşturabilir. İlgili kartlar: CWE-798, CWE-328.
