# OWASP A03:2021 — Injection (Enjeksiyon)

Anahtar kelimeler: A03, injection, enjeksiyon, SQL injection, command injection, code injection, eval, SSTI, XSS, LDAP, NoSQL injection, CWE-89, CWE-78, CWE-94, CWE-1336, CWE-79
OWASP 2025 karşılığı: A05:2025 Injection

## A03 Injection — Tanım

Güvenilmeyen verinin bir yorumlayıcıya (SQL motoru, işletim sistemi kabuğu, Python yorumlayıcısı, şablon
motoru, LDAP, NoSQL sorgusu, tarayıcı) KOD veya KOMUT parçası olarak ulaşmasıdır. Kök neden veri ile komutun
aynı metinde birleştirilmesidir. 2021'de Cross-Site Scripting (XSS, CWE-79) da bu kategoriye dahil edildi.

## A03 Injection — Python kodunda aranacaklar

- SQL: f-string/`+`/`%`/`.format` ile kurulan sorgunun `execute` çağrısına gitmesi. Bkz. CWE-89 kartı.
- Kabuk: `os.system`, `os.popen`, `subprocess(..., shell=True)` ile birleştirilmiş komut. Bkz. CWE-78 kartı.
- Python kodu: `eval`, `exec`, `compile`, dinamik `__import__`. Bkz. CWE-94 kartı.
- Şablon: kullanıcı verisinin `render_template_string` / `jinja2.Template` şablon metnine eklenmesi. Bkz. CWE-1336 kartı.
- NoSQL: `collection.find({"$where": user_input})` veya istekten gelen sözlüğün doğrudan sorgu olarak kullanılması.
- XSS: `Markup(user)`, `|safe` filtresi veya autoescape kapalıyken HTML üretimi.

## A03 Injection — Önleme

Veriyi komuttan ayıran güvenli API'ler kullan: bağlı SQL parametreleri, argüman listesi + `shell=False`, sabit
şablon + değişken, `ast.literal_eval`/`json`. Sunucu tarafı izin listesi doğrulaması yap. Kaçış (escape) son
çaredir ve yorumlayıcıya özgü olmalıdır. Statik analizde kaynaktan (source) tehlikeli işleme (sink) giden akışı izle.
