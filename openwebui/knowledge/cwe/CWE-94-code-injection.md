# CWE-94 — Code Injection (Kod Enjeksiyonu: eval / exec)

Anahtar kelimeler: code injection, kod enjeksiyonu, eval, exec, compile, __import__, importlib.import_module, ast.literal_eval, CWE-95 eval injection, dinamik kod
OWASP: A03:2021 Injection | Varsayılan risk: Yüksek | İlgili: CWE-95 (Eval Injection), CWE-470

## CWE-94 Code Injection — Nasıl tanınır

`eval(x)`, `exec(x)` veya `compile(x, ...)` çağrısına dış kaynaklı bir metin ulaşırsa saldırgan Python kodu
çalıştırır: `__import__('os').system('...')`. Değer doğrudan parametre olabileceği gibi bir yardımcı
fonksiyonda `compile` edilip sonra `eval` edilebilir. `__import__(name)` veya
`importlib.import_module(name)` ile dışarıdan gelen modül adının yüklenmesi de kod çalıştırma yoludur
(CWE-470). `eval(x, {"__builtins__": {}})` bir sandbox DEĞİLDİR; nesne özellikleri üzerinden kaçılabilir.

## CWE-94 Code Injection — Güvensiz Python örneği

```python
def calculate(expression):
    return eval(expression)        # CWE-94: kullanıcı ifadesi Python olarak çalışır
```

## CWE-94 Code Injection — Güvenli Python örneği

```python
import ast
def parse_value(text):
    return ast.literal_eval(text)  # yalnız sayı, metin, liste, sözlük gibi sabitleri ayrıştırır

OPERATIONS = {"add": lambda a, b: a + b, "mul": lambda a, b: a * b}
def calculate(op, a, b):
    return OPERATIONS[op](float(a), float(b))   # izinli işlem tablosu
```

## CWE-94 Code Injection — Yanlış alarm (güvenli sayılan durumlar)

`eval("1 + 2")` gibi tamamen sabit argümanlar dış veri içermez. `ast.literal_eval` kod çalıştırmaz; ancak
çok büyük girdilerde bellek/özyineleme tüketebilir (girdi boyutu sınırlanmalı). `json.loads` kod
çalıştırmaz. Sabit modül adıyla `importlib.import_module("json")` risk değildir.

## CWE-94 Code Injection — Düzeltme ve rapor cümlesi

Düzeltme: güvenilmeyen metni asla `eval`/`exec` ile çalıştırmayın; veri için `json` veya `ast.literal_eval`,
işlem seçimi için izinli tablo, matematik ifadeleri için sınırlı bir ayrıştırıcı kullanın.
Rapor örneği: "Satır 2: `expression` parametresi doğrudan `eval` ediliyor (CWE-94, OWASP A03)."
Not: Bazı test etiketleri aynı durumu CWE-95 olarak adlandırır; CWE-95, CWE-94'ün eval'e özgü alt türüdür.
