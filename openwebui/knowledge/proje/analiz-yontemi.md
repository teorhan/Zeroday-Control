# Zeroday Guard — Statik Güvenlik Analizi Yöntemi (Kaynak → Sink → Koruma)

Anahtar kelimeler: analiz yöntemi, source sink, kaynak, tehlikeli işlem, veri akışı, taint analysis, koruma, sanitizer, AST adayı, ZERODAY_AST_FACTS, nasıl incelenir

## Adım adım inceleme

1. **AST olgularını oku.** Mesajın sonundaki `ZERODAY_AST_FACTS` bloğu, Python AST ile bulunan tehlikeli
   işlemleri (sink) satır, fonksiyon ve olgularla listeler. Her aday bir inceleme noktasıdır, kesin açık değildir.
2. **Kaynağı (source) bul.** Tehlikeli işleme giden değer nereden geliyor? Dış kaynaklar: fonksiyon parametresi,
   `request.args/form/json/headers/cookies`, `input()`, `sys.argv`, `os.environ`, dosya/ağdan okunan veri,
   veritabanındaki kullanıcı içeriği. Sabitler ve uygulamanın ürettiği değerler dış kaynak değildir.
3. **Akışı izle.** Değer atamalar, string birleştirme, f-string, yardımcı fonksiyon dönüşleri üzerinden sink'e
   ulaşıyor mu? `query_is_dynamic`, `command_is_dynamic`, `url_is_dynamic` olguları AST'nin bu sorudaki tahminidir.
4. **Korumayı ara.** Bağlı parametre, argüman listesi + `shell=False`, izin listesi, kanonik yol + `is_relative_to`,
   `yaml.safe_load`, `filter="data"`, `usedforsecurity=False`, yetki dekoratörü. Koruma GERÇEKTEN kodda olmalı.
5. **Karar ver.** risk (akış görünür, koruma yok) / güvenli (koruma var veya dış veri yok) / belirsiz (kaynak
   veya koruma görünmüyor). Fonksiyon parametresi çağıran görünmese de dış veri olabilir; bu varsayım açıkça yazılır.
6. **Adaylar dışında genel bak.** AST kalıpları her riski kapsamaz: iş mantığı, IDOR, loglama, XSS, eksik hız sınırı.

## Olgu sözlüğü (facts)

`query_is_dynamic`: SQL metni sabit değil. `separate_parameters`: execute çağrısında ayrı parametre argümanı var.
`shell`: kabuk kullanılıyor. `argument_list`: komut liste olarak verilmiş. `guard_calls`: aynı fonksiyondaki
koruma çağrıları (resolve, is_relative_to, abort, check_permission). `input_checked`: URL'deki isimler aynı
fonksiyonda bir karşılaştırmada kontrol ediliyor. `safe_configuration`: güvenli ayar görüldü (filter='data',
resolve_entities=False, usedforsecurity=False). `literal_assignment`: gizli bilgi adına sabit metin atanmış.

## Sık yapılan hatalar

Sabit sorguyu SQL Injection saymak; oyun zarını CWE-338 saymak; `verify=False` geçen her çağrıyı TLS sanmak;
kodda olmayan bir giriş kontrolü gereksinimi uydurmak; yorumdaki "güvenli" ifadesine inanmak; satır numarasını
tahmin etmek. Bunlardan kaçınılır.
