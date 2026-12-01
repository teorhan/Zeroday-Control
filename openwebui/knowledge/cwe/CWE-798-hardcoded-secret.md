# CWE-798 — Sabit Gizli Bilgi (Hardcoded Credentials / Secrets)

Anahtar kelimeler: hardcoded password, sabit parola, API key, token, secret key, private key, connection string, os.environ, getenv, secrets manager, CWE-259, CWE-321
OWASP: A07:2021 Identification and Authentication Failures | Varsayılan risk: Yüksek

## CWE-798 Sabit Gizli Bilgi — Nasıl tanınır

Gerçek bir parola, API anahtarı, erişim token'ı, özel anahtar veya veritabanı bağlantı metni kaynak koda
yazılmışsa, kodu (git geçmişi dahil) gören herkes bu kimliğe erişir ve anahtar değiştirilemez hâle gelir.
Sinyaller: `PASSWORD = "S3cr3t!"`, `API_KEY = "sk-live-..."`, `connect(password="...")`,
`jwt.encode(payload, "sabit-anahtar")`, `SECRET_KEY = "..."` (Flask/Django), adı password/secret/token
içeren bir fonksiyonun sabit metin döndürmesi.

## CWE-798 Sabit Gizli Bilgi — Güvensiz ve güvenli Python örneği

```python
import psycopg2
DB_PASSWORD = "Pr0d-P@ss-2024"                      # CWE-798
conn = psycopg2.connect(host="db", user="app", password=DB_PASSWORD)
```

```python
import os, psycopg2
conn = psycopg2.connect(host="db", user="app", password=os.environ["DB_PASSWORD"])
```

Gizli bilgi ortam değişkeninden, `.env` dosyasından (git'e eklenmeden) veya bir gizli bilgi yöneticisinden
(Vault, AWS Secrets Manager, Azure Key Vault) okunur.

## CWE-798 Sabit Gizli Bilgi — Yanlış alarm (güvenli sayılan durumlar)

Alan etiketleri ve form adları (`PASSWORD_FIELD = "password"`), boş/yer tutucu değerler (`"changeme"` gibi
açıkça örnek olan ve üretimde kullanılmayan değerler), herkese açık tanımlayıcılar (public client id,
yayınlanabilir anahtar) ve testlerde kullanılan sahte değerler genellikle gerçek kimlik bilgisi değildir.
Yine de yer tutucunun üretime taşınma riski rapora "düşük" olarak not edilebilir.

## CWE-798 Sabit Gizli Bilgi — Düzeltme ve rapor cümlesi

Düzeltme: değeri koddan çıkarın, yapılandırmadan okuyun, sızmış anahtarı hemen iptal edip yenileyin
(rotate), git geçmişini temizleyin, gizli bilgi taraması (pre-commit) ekleyin. Raporda gizli değerin kendisini
tekrar yazmayın; yalnız ilk karakterleri maskeli gösterin (ör. `Pr***`).
Rapor örneği: "Satır 2: veritabanı parolası kaynakta sabit (CWE-798, OWASP A07). Ortam değişkenine taşınmalı ve parola değiştirilmeli."
