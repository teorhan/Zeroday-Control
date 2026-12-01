# Cheat Sheet — Girdi Doğrulama (Input Validation) Python'da

Anahtar kelimeler: input validation, girdi doğrulama, allowlist, izin listesi, denylist, pydantic, regex fullmatch, tür dönüşümü, uzunluk sınırı, kanonikleştirme, OWASP Input Validation Cheat Sheet

## Girdi doğrulama — Temel ilkeler

Tüm dış veriler güvenilmezdir: HTTP parametreleri, başlıklar, çerezler, JSON gövdesi, dosya adları, ortam
değişkenleri, komut satırı argümanları, veritabanından okunan ama kullanıcı tarafından yazılmış veri ve LLM
çıktısı. Doğrulama SUNUCU tarafında yapılır; istemci tarafı doğrulama yalnız kullanıcı deneyimi içindir.
İzin listesi (allowlist: yalnız bilinen iyi değerleri kabul et) yasak listesinden (denylist: bilinen kötüyü
engelle) her zaman daha güvenlidir.

## Girdi doğrulama — Python kalıpları

```python
import re
from pydantic import BaseModel, Field, conint

USERNAME = re.compile(r"[a-z0-9_]{3,32}")
def valid_username(value: str) -> bool:
    return USERNAME.fullmatch(value) is not None     # match değil fullmatch: tüm metin eşleşmeli

class Transfer(BaseModel):
    to_account: str = Field(pattern=r"^TR\d{24}$")
    amount: conint(gt=0, le=1_000_000)

SORT_COLUMNS = {"name": "name", "date": "created_at"}  # tanımlayıcı için izin listesi
column = SORT_COLUMNS.get(request.args.get("sort"), "name")
```

Tür dönüşümü (`int(value)`), uzunluk ve aralık sınırı, biçim (regex `fullmatch`), izinli değer kümesi ve
iş kuralı kontrolü birlikte uygulanır. Dosya yolları ve URL'ler önce kanonikleştirilir, sonra doğrulanır.

## Girdi doğrulama — Sınırları

Doğrulama tek başına enjeksiyonu önlemez; asıl savunma bağlama uygun güvenli API'dir (bağlı SQL parametresi,
argüman listesi, şablon değişkeni). Doğrulama bir derinlemesine savunma (defense in depth) katmanıdır.
Yalnız `'` veya `..` karakterini silmek gibi "temizleme" yaklaşımları kolayca atlatılır.
