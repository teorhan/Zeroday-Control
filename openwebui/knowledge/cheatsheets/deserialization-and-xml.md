# Cheat Sheet — Güvenli Veri Ayrıştırma: Deserialization, YAML, XML

Anahtar kelimeler: deserialization cheat sheet, pickle alternatifi, json, yaml.safe_load, defusedxml, lxml güvenli ayar, HMAC imza, ast.literal_eval, veri biçimi seçimi, OWASP Deserialization Cheat Sheet, OWASP XXE Prevention Cheat Sheet

## Veri biçimi seçimi

Güvenilmeyen kaynaktan gelen veri için yalnız VERİ taşıyan biçimler seçilir: JSON (`json.loads`), YAML'ın
güvenli alt kümesi (`yaml.safe_load`), Python sabitleri için `ast.literal_eval`, şema doğrulama için pydantic.
Nesne/kod taşıyabilen biçimler (pickle, dill, marshal, shelve, jsonpickle, joblib, `yaml.load` tam Loader)
yalnız uygulamanın kendisinin ürettiği ve değiştirilemeyen veride kullanılır.

## İmzalı veri kalıbı

İstemciye gönderilip geri alınan veri (çerez, gizli alan, önbellek) imzalanır ve açmadan önce imza doğrulanır:

```python
import hmac, hashlib, json, os
KEY = os.environ["STATE_KEY"].encode()

def dump(obj):
    body = json.dumps(obj, separators=(",", ":")).encode()
    return body + b"." + hmac.new(KEY, body, hashlib.sha256).hexdigest().encode()

def load(blob):
    body, _, sig = blob.rpartition(b".")
    expected = hmac.new(KEY, body, hashlib.sha256).hexdigest().encode()
    if not hmac.compare_digest(sig, expected):
        raise ValueError("imza geçersiz")
    return json.loads(body)
```

Hazır çözümler: `itsdangerous` (Flask oturumları bunu kullanır).

## XML güvenliği

Güvenilmeyen XML için `defusedxml` paketi kullanılır (`defusedxml.ElementTree.fromstring`). lxml zorunluysa
`XMLParser(resolve_entities=False, no_network=True, load_dtd=False)`. `xml.sax` ile dış varlık özelliği
(`feature_external_ges`) açılmaz. XML bombasına karşı girdi boyutu sınırlanır. İlgili kartlar: CWE-502, CWE-611.
