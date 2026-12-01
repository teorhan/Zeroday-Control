# CWE-347 — JWT İmza Doğrulamasının Atlanması (Improper Verification of Cryptographic Signature)

Anahtar kelimeler: JWT, jwt.decode, PyJWT, verify_signature False, algorithms, alg none, python-jose, token doğrulama, imza doğrulama, HS256, RS256, algorithm confusion, CWE-345
OWASP: A08:2021 Software and Data Integrity Failures (kimlik doğrulama bağlamında A07) | Varsayılan risk: Yüksek

## CWE-347 JWT Doğrulaması — Nasıl tanınır

JWT'nin imzası doğrulanmadan içindeki iddialar (user_id, role, exp) kullanılırsa saldırgan token'ı kendisi
üretip "admin" olabilir. Sinyaller: `jwt.decode(token, options={"verify_signature": False})`, eski PyJWT
sürümlerinde `jwt.decode(token, verify=False)`, `algorithms` listesinin verilmemesi veya `"none"` içermesi,
`verify_exp: False` ile süre kontrolünün kapatılması, RS256 açık anahtarının HS256 sırrı olarak kullanılmasına
izin veren karışık algoritma listesi (algorithm confusion).

## CWE-347 JWT Doğrulaması — Güvensiz ve güvenli Python örneği

```python
import jwt
def current_user(token):
    claims = jwt.decode(token, options={"verify_signature": False})   # CWE-347
    return claims["user_id"]
```

```python
import os, jwt
SECRET = os.environ["JWT_SECRET"]
def current_user(token):
    claims = jwt.decode(token, SECRET, algorithms=["HS256"], audience="my-api",
                        options={"require": ["exp", "aud"]})
    return claims["user_id"]
```

Algoritma listesi sabitlenir, süre (`exp`) ve hedef kitle (`aud`) zorunlu tutulur, anahtar koddan değil
yapılandırmadan gelir (CWE-798).

## CWE-347 JWT Doğrulaması — Yanlış alarm (güvenli sayılan durumlar)

Token'ın başlığını yalnız hangi anahtarın kullanılacağını seçmek için okumak (`jwt.get_unverified_header`)
ve ardından imzayı doğrulamak güvenlidir. İmzası zaten doğrulanmış bir token'ı yalnız ekranda göstermek için
tekrar doğrulamadan çözmek, yetki kararında kullanılmıyorsa düşük risktir. Bu JWT `verify=False` seçeneği
TLS doğrulaması (CWE-295) DEĞİLDİR.

## CWE-347 JWT Doğrulaması — Düzeltme ve rapor cümlesi

Düzeltme: imza doğrulamasını asla kapatmayın, `algorithms=["HS256"]` gibi sabit liste verin, `none`
algoritmasını reddedin, `exp`/`aud`/`iss` kontrol edin.
Rapor örneği: "Satır 3: `jwt.decode` imza doğrulaması kapalıyken kimlik için kullanılıyor (CWE-347, OWASP A08)."
