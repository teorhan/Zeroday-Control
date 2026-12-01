# CWE-502 — Güvensiz Deserialization (Güvenilmeyen Verinin Nesneye Dönüştürülmesi)

Anahtar kelimeler: insecure deserialization, pickle.loads, pickle.load, dill, marshal, joblib.load, shelve, jsonpickle, yaml.load, yaml.unsafe_load, FullLoader, SafeLoader, yaml.safe_load, __reduce__
OWASP: A08:2021 Software and Data Integrity Failures | Varsayılan risk: Yüksek

## CWE-502 Deserialization — Nasıl tanınır

`pickle` biçimi yalnız veri değil, nesne oluşturma talimatı taşır. Saldırganın hazırladığı bir pickle,
`__reduce__` yöntemiyle yükleme ANINDA `os.system` çağırabilir. Bu nedenle ağdan, kullanıcı yüklemesinden,
çerezden veya paylaşılan dosyadan gelen veri `pickle.loads`, `pickle.load`, `dill.loads`, `marshal.loads`,
`joblib.load`, `pandas.read_pickle`, `shelve.open` veya `jsonpickle.decode` ile açılmamalıdır. PyYAML'da
`yaml.load(data)` (Loader belirtilmeden veya `Loader=yaml.Loader/UnsafeLoader`) ve `yaml.unsafe_load`
Python nesnesi oluşturabilir.

## CWE-502 Deserialization — Güvensiz Python örneği

```python
import base64, pickle
def load_session(cookie_value):
    return pickle.loads(base64.b64decode(cookie_value))   # CWE-502: çerez saldırgan kontrolünde
```

## CWE-502 Deserialization — Güvenli Python örneği

```python
import json, yaml
def load_session(cookie_value):
    return json.loads(cookie_value)          # yalnız veri: dict, list, str, sayı

def load_config(text):
    return yaml.safe_load(text)              # SafeLoader nesne oluşturmaz
```

Bütünlük gerekiyorsa veri HMAC ile imzalanır ve imza `hmac.compare_digest` ile doğrulanmadan açılmaz.

## CWE-502 Deserialization — Yanlış alarm (güvenli sayılan durumlar)

`pickle.dumps` / `json.dumps` serileştirme yapar, kod çalıştırmaz. `yaml.load(data, Loader=yaml.SafeLoader)`
ve `yaml.safe_load` güvenlidir. Uygulamanın kendi oluşturduğu ve yalnız kendisinin yazabildiği yerel bir
model dosyasını `joblib.load` ile açmak düşük risklidir; ancak dosya kullanıcı tarafından değiştirilebiliyorsa risktir.

## CWE-502 Deserialization — Düzeltme ve rapor cümlesi

Düzeltme: güvenilmeyen veride JSON veya `yaml.safe_load` kullanın; pickle zorunluysa yalnız imzası doğrulanmış
ve güvenilen kaynaktan gelen veriyi açın.
Rapor örneği: "Satır 3: çerez değeri `pickle.loads` ile açılıyor; yükleme sırasında kod çalışabilir (CWE-502, OWASP A08)."
