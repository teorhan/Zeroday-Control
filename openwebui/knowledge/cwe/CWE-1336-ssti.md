# CWE-1336 — Server-Side Template Injection (SSTI, Şablon Enjeksiyonu)

Anahtar kelimeler: SSTI, template injection, şablon enjeksiyonu, render_template_string, jinja2.Template, Environment.from_string, {{ }}, Mako, SandboxedEnvironment, Flask
OWASP: A03:2021 Injection | Varsayılan risk: Yüksek

## CWE-1336 SSTI — Nasıl tanınır

Şablon motoruna verilen ŞABLON METNİ dışarıdan geliyorsa kullanıcı `{{ ... }}` ifadeleri yazabilir. Jinja2'de
`{{ ''.__class__.__mro__[1].__subclasses__() }}` gibi zincirlerle Python nesnelerine ve sonunda komut
çalıştırmaya ulaşılabilir. Sinyaller: `render_template_string(request.args["t"])`,
`render_template_string("Merhaba " + name)` (kullanıcı verisi şablon metnine birleştirilmiş),
`jinja2.Template(user_text).render()`, `env.from_string(user_text)`.

## CWE-1336 SSTI — Güvensiz ve güvenli Python örneği

```python
from flask import request, render_template_string
@app.get("/hello")
def hello():
    name = request.args.get("name", "")
    return render_template_string("<h1>Merhaba " + name + "</h1>")   # CWE-1336
```

```python
from flask import request, render_template_string
@app.get("/hello")
def hello():
    name = request.args.get("name", "")
    return render_template_string("<h1>Merhaba {{ name }}</h1>", name=name)  # veri değişken olarak
```

Kullanıcı verisi yalnız şablon DEĞİŞKENİ olarak verilir; Jinja2 autoescape HTML çıktısını da kaçışlar.

## CWE-1336 SSTI — Yanlış alarm (güvenli sayılan durumlar)

Sabit şablon metni + bağlam değişkenleri (`render_template("page.html", user=user)`) SSTI değildir.
Kullanıcıların kendi şablonlarını yazması bir özellikse (ör. e-posta şablonu editörü)
`jinja2.sandbox.SandboxedEnvironment` ve sınırlı bağlam kullanılmalıdır; bu durumda risk "azaltılmış" sayılır.

## CWE-1336 SSTI — Düzeltme ve rapor cümlesi

Düzeltme: şablon metnini sabit tutun, veriyi değişken olarak geçin, kullanıcı tanımlı şablonlarda
SandboxedEnvironment kullanın, autoescape açık olsun.
Rapor örneği: "Satır 5: `name` şablon metnine birleştiriliyor ve `render_template_string` ile işleniyor (CWE-1336, OWASP A03)."
