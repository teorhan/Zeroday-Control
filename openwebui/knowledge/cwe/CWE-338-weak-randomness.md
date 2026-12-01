# CWE-338 — Güvenlik Amaçlı Zayıf Rastgelelik (Kriptografik Olmayan PRNG)

Anahtar kelimeler: weak randomness, zayıf rastgelelik, random.randint, random.choice, random.random, Mersenne Twister, secrets.token_urlsafe, secrets.choice, os.urandom, şifre sıfırlama token, OTP, CWE-330
OWASP: A02:2021 Cryptographic Failures | Varsayılan risk: Orta

## CWE-338 Zayıf Rastgelelik — Nasıl tanınır

Python `random` modülü Mersenne Twister kullanır; tahmin edilebilir ve 624 çıktı gözlenerek iç durumu
çözülebilir. Bu nedenle güvenlik amaçlı değerler için kullanılmamalıdır: oturum kimliği, şifre sıfırlama
token'ı, e-posta doğrulama kodu, OTP/2FA kodu, API anahtarı, CSRF token'ı, geçici parola, kriptografik tuz
veya anahtar. Risk, ÇAĞRININ AMACINA bağlıdır; aynı `random.randint` çağrısı oyunda zararsızdır. Amaç,
değerin döndürüldüğü fonksiyon adından ve çağıranlardan (ör. `create_reset_token`) izlenmelidir.

## CWE-338 Zayıf Rastgelelik — Güvensiz ve güvenli Python örneği

```python
import random, string
def make_reset_token():
    return "".join(random.choice(string.ascii_letters) for _ in range(20))   # CWE-338
```

```python
import secrets
def make_reset_token():
    return secrets.token_urlsafe(32)          # CSPRNG (os.urandom tabanlı)

def make_otp():
    return f"{secrets.randbelow(10**6):06d}"
```

`secrets` modülünde `randint` YOKTUR. Kullanılabilen fonksiyonlar: `token_urlsafe`, `token_hex`,
`token_bytes`, `choice`, `randbelow`, `SystemRandom`.

## CWE-338 Zayıf Rastgelelik — Yanlış alarm (güvenli sayılan durumlar)

Zar oyunu / oyun zarı, kart oyunu, simülasyon, Monte Carlo hesapları, veri karıştırma (shuffle), örnekleme, test verisi üretimi,
yeniden deneme beklemesinde jitter gibi güvenlik dışı kullanımlar CWE-338 DEĞİLDİR. `random.seed(42)` ile
tekrarlanabilir deney yapmak da güvenlik açığı değildir. Bu durumlarda aday "güvenli (güvenlik dışı kullanım)"
olarak değerlendirilmelidir.

## CWE-338 Zayıf Rastgelelik — Düzeltme ve rapor cümlesi

Düzeltme: güvenlik değerleri için `secrets` modülünü (`token_urlsafe`, `token_hex`, `choice`, `randbelow`)
veya `os.urandom` kullanın; token'lara süre sınırı ve tek kullanımlık kuralı ekleyin.
Rapor örneği: "Satır 3: şifre sıfırlama token'ı `random.choice` ile üretiliyor; tahmin edilebilir (CWE-338, OWASP A02)."
