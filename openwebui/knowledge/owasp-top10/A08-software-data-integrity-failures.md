# OWASP A08:2021 — Software and Data Integrity Failures (Yazılım ve Veri Bütünlüğü Hataları)

Anahtar kelimeler: A08, integrity failures, bütünlük, insecure deserialization, pickle, yaml.load, JWT imza, CI/CD, auto-update, imzasız güncelleme, CWE-502, CWE-347, CWE-494, CWE-829
OWASP 2025 karşılığı: A08:2025 Software or Data Integrity Failures

## A08 Integrity Failures — Tanım

Kodun veya verinin bütünlüğünün doğrulanmadan güvenilmesidir. 2021'de "Insecure Deserialization" bu kategoriye
dahil edildi. Örnekler: güvenilmeyen verinin `pickle` ile açılması, imzası doğrulanmayan JWT veya çerez,
imzasız otomatik güncelleme indirip çalıştırma, güvenilmeyen CDN'den bütünlük kontrolü (SRI) olmadan betik
yükleme, CI/CD hattına yetkisiz kod eklenebilmesi.

## A08 Integrity Failures — Python kodunda aranacaklar

- `pickle.loads`, `dill`, `marshal`, `joblib.load`, `yaml.load`/`unsafe_load` ile dış veri açma. Bkz. CWE-502 kartı.
- `jwt.decode(..., options={"verify_signature": False})`. Bkz. CWE-347 kartı.
- `urllib.request.urlretrieve(url)` ile indirilen dosyanın hash/imza kontrolü olmadan çalıştırılması (CWE-494).
- İstemci tarafında saklanan verinin (çerez, gizli form alanı) HMAC olmadan geri okunması.

## A08 Integrity Failures — Önleme

Güvenilmeyen veride yalnız veri biçimleri (JSON, `yaml.safe_load`); dijital imza ve HMAC doğrulaması
(`hmac.compare_digest`); bağımlılıkların güvenilir depodan ve hash ile kurulması; CI/CD'de kod incelemesi ve
erişim ayrımı; güncellemelerin imzalı olması.
