# CWE-89 — SQL Injection (SQL Enjeksiyonu)

Anahtar kelimeler: SQL injection, SQL enjeksiyonu, sqlite3, psycopg2, cursor.execute, f-string sorgu, string birleştirme, parametreli sorgu, bound parameters
OWASP: A03:2021 Injection | Varsayılan risk: Yüksek

## CWE-89 SQL Injection — Nasıl tanınır

Dış kaynaktan gelen bir değer (fonksiyon parametresi, request.args, input(), dosya içeriği) SQL sorgu
METNİNE eklenirse SQL Injection riski oluşur. Python'da tipik sinyaller: `cursor.execute(f"... {x}")`,
`"... WHERE id = " + x`, `"... '%s'" % x` veya `.format(x)` ile kurulan sorgu ve bu sorgunun ayrı bir
parametre argümanı olmadan `execute` / `executemany` çağrısına verilmesi. f-string, `%` biçimlendirme ve
`.format` SQL için kaçış (escape) yapmaz. Değişken önce bir yardımcı fonksiyonda kurulup sonra
`execute(query)` ile çalıştırılabilir; akış yardımcı fonksiyon üzerinden izlenmelidir.

## CWE-89 SQL Injection — Güvensiz Python örneği

```python
def find_user(db, username):
    query = f"SELECT * FROM users WHERE name = '{username}'"
    return db.execute(query).fetchall()   # CWE-89: username sorgu metnine gömülü
```

Saldırgan `username = "x' OR '1'='1"` göndererek tüm kayıtları okuyabilir veya `; DROP TABLE` gibi
ikinci ifadeler çalıştırmayı deneyebilir.

## CWE-89 SQL Injection — Güvenli Python örneği

```python
def find_user(db, username):
    return db.execute("SELECT * FROM users WHERE name = ?", (username,)).fetchall()
```

Sorgu metni sabittir; değer sürücüye AYRI bir parametre argümanı olarak gider (sqlite3 için `?`,
psycopg2/MySQL için `%s` yer tutucusu). SQLAlchemy'de `text("... :name")` ile `{"name": v}` kullanılır.

## CWE-89 SQL Injection — Yanlış alarm (güvenli sayılan durumlar)

Tamamen sabit sorgular (`db.execute("SELECT 1")`) SQL Injection değildir. Tablo veya sütun adı gibi
parametre olarak bağlanamayan parçalar, sabit bir izin listesinden (allowlist) seçiliyorsa güvenlidir:
`column = {"name": "name", "date": "created_at"}[sort]`. Yalnız "parametreli" kelimesinin geçmesi yetmez;
`execute` çağrısında ikinci bir parametre argümanı gerçekten bulunmalıdır.

## CWE-89 SQL Injection — Düzeltme ve rapor cümlesi

Düzeltme: sorgu metnini sabit tutun, değerleri sürücünün bağlı parametreleriyle verin; dinamik tanımlayıcılar
için izin listesi kullanın; veritabanı kullanıcısına en az yetki verin.
Rapor örneği: "Satır 3: `username` parametresi f-string ile SQL metnine ekleniyor ve `execute` çağrısında
ayrı parametre yok (CWE-89, OWASP A03). Değer `?` yer tutucusu ile bağlanmalı."
