# CWE-611 — XML External Entity (XXE) ve XML Bombası

Anahtar kelimeler: XXE, XML external entity, lxml.etree.fromstring, lxml.etree.parse, XMLParser resolve_entities, no_network, xml.dom.minidom, xml.sax, defusedxml, billion laughs, CWE-776
OWASP: A05:2021 Security Misconfiguration | Varsayılan risk: Yüksek

## CWE-611 XXE — Nasıl tanınır

XML belgesi `<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]>` gibi dış varlık tanımlayabilir.
Ayrıştırıcı dış varlıkları çözerse yerel dosya okunur veya sunucu ağ isteği yapar (SSRF). İç içe varlıklar
"billion laughs" bellek tüketimine yol açar (CWE-776). Python'da risk ayrıştırıcıya ve sürüme bağlıdır:
`lxml.etree.XMLParser(resolve_entities=True)` ve `no_network=False` açıkça tehlikelidir; `xml.sax` ile
`feature_external_ges` açılması da öyle. Güvenilmeyen XML'in `lxml.etree.fromstring/parse`,
`xml.dom.minidom.parseString` veya `xml.sax.parseString` ile işlendiği yerler incelenmelidir.

## CWE-611 XXE — Güvensiz ve güvenli Python örneği

```python
from lxml import etree
def parse_invoice(xml_bytes):
    parser = etree.XMLParser(resolve_entities=True, no_network=False)   # CWE-611
    return etree.fromstring(xml_bytes, parser)
```

```python
import defusedxml.ElementTree as ET
def parse_invoice(xml_bytes):
    return ET.fromstring(xml_bytes)          # DTD/varlık saldırılarını reddeder

# lxml zorunluysa:
from lxml import etree
SAFE = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False, huge_tree=False)
```

## CWE-611 XXE — Yanlış alarm (güvenli sayılan durumlar)

Güncel Python'da standart `xml.etree.ElementTree` dış varlıkları ağdan/dosyadan getirmez; ancak eski expat
sürümlerinde XML bombasına açıktır, bu nedenle güvenilmeyen girdide yine de `defusedxml` önerilir.
Uygulamanın kendi ürettiği sabit XML'i ayrıştırmak risk değildir. `defusedxml` kullanılan çağrılar güvenlidir.

## CWE-611 XXE — Düzeltme ve rapor cümlesi

Düzeltme: güvenilmeyen XML için `defusedxml`; lxml'de `resolve_entities=False`, `no_network=True`,
`load_dtd=False`; mümkünse XML yerine JSON.
Rapor örneği: "Satır 3: lxml ayrıştırıcısı `resolve_entities=True` ile kullanıcı XML'ini işliyor (CWE-611, OWASP A05)."
