# CWE-489 — Üretimde Açık Bırakılan Hata Ayıklama Modu (Active Debug Code)

Anahtar kelimeler: debug mode, debug=True, app.run(debug=True), Werkzeug debugger, interactive console, PIN, DEBUG = True, Django settings, stack trace, CWE-215, CWE-209
OWASP: A05:2021 Security Misconfiguration | Varsayılan risk: Orta (dışa açık sunucuda Yüksek)

## CWE-489 Debug Modu — Nasıl tanınır

Flask `app.run(debug=True)` Werkzeug etkileşimli hata ayıklayıcısını açar: hata sayfasındaki konsol
tarayıcıdan Python kodu çalıştırır (PIN korumalıdır ama PIN sızıntısı/tahmini bilinen bir saldırıdır).
Django'da `DEBUG = True` ayrıntılı hata sayfalarında ayarları, yolları ve SQL sorgularını gösterir (CWE-215).
`host="0.0.0.0"` ile birlikte kullanılması sunucuyu ağa açar ve riski artırır.

## CWE-489 Debug Modu — Güvensiz ve güvenli Python örneği

```python
from flask import Flask
app = Flask(__name__)
if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)         # CWE-489: ağdan erişilebilir debug konsolu
```

```python
import os
from flask import Flask
app = Flask(__name__)
if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")   # yalnız geliştiricinin bilinçli açması
```

Üretimde Flask uygulaması gunicorn/uwsgi gibi bir WSGI sunucusuyla çalıştırılır; `app.run` kullanılmaz.

## CWE-489 Debug Modu — Yanlış alarm ve düzeltme

`app.run(debug=False)` risk değildir. Yalnız `127.0.0.1` üzerinde çalışan, açıkça yerel geliştirme amaçlı
bir betikte debug modu düşük risklidir; raporda "üretime taşınmamalı" notuyla düşük risk verilir. Test
ayarları dosyasında (`settings_test.py`) `DEBUG = True` genellikle kabul edilebilir.
Düzeltme: debug ayarını ortam değişkenine bağlayın, varsayılan kapalı olsun, üretimde genel hata sayfası kullanın.
Rapor örneği: "Satır 4: `app.run(debug=True, host='0.0.0.0')` ağdan erişilebilir debug konsolu açıyor (CWE-489, OWASP A05)."
