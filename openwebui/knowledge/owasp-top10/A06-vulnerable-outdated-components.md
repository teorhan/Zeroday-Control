# OWASP A06:2021 — Vulnerable and Outdated Components (Zafiyetli ve Güncel Olmayan Bileşenler)

Anahtar kelimeler: A06, vulnerable components, güncel olmayan bağımlılık, requirements.txt, pip-audit, CVE, SBOM, sürüm sabitleme, hash pinning, supply chain, CWE-1104, CWE-1035
OWASP 2025 karşılığı: A03:2025 Software Supply Chain Failures (kapsamı genişletildi)

## A06 Vulnerable and Outdated Components — Tanım

Uygulamanın kullandığı kütüphane, framework veya çalışma ortamı sürümlerinde bilinen zafiyetlerin (CVE)
bulunmasıdır. Kod tamamen doğru yazılmış olsa bile eski bir PyYAML, Pillow, Django veya requests sürümü
uygulamayı açık hâle getirebilir. Desteklenmeyen Python sürümü (ör. Python 3.7) de bu kapsamdadır.

## A06 Vulnerable and Outdated Components — Python projesinde aranacaklar

- `requirements.txt` veya `pyproject.toml` içinde sürümü hiç sabitlenmemiş ya da çok eski bağımlılıklar.
- Bağımlılıkların hash ile doğrulanmaması (`pip install --require-hashes`).
- Bilinen zafiyetli API'lerin kullanımı: eski PyYAML'da `yaml.load` varsayılan Loader'ı, eski PyJWT'de `verify=False`.
- Bakımı bırakılmış paketler (son sürümü yıllar önce çıkmış).

## A06 Vulnerable and Outdated Components — Önleme ve kapsam notu

`pip-audit`, `safety` veya GitHub Dependabot ile düzenli tarama; SBOM üretimi (CycloneDX); kullanılmayan
bağımlılıkları kaldırma; resmi kaynaklardan ve imzalı paketlerden kurulum; sürüm sabitleme ve hash kontrolü.
Kapsam notu: Zeroday Guard tek bir Python dosyasını statik olarak inceler; bağımlılıkların CVE durumunu
SORGULAYAMAZ (çevrimdışı çalışır). Bu kategori için kullanıcıya pip-audit gibi bir araç önerilmelidir.
