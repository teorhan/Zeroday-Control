# Gerçek ölçümler — 27 Ekim 2026

Bu klasördeki sonuçlar mevcut **yerel `qwen2.5-coder:3b`** modeliyle ölçüldü.
Kaynak dosyalar çalıştırılmadı; test beklentileri ajanlara verilmedi.
Başarı değerleri üretilmedi veya hatalar başarı sayılmadı.

## Son durum: taze Qwen v5 ölçümü ve v6 son raporu

| Ölçüt | Eski | Taze gerçek Qwen v5 | Aynı ham kayıtlarda v6 son katman |
| --- | ---: | ---: | ---: |
| Katı CWE+satır aday TP/FN/FP | 1/19/4 | 16/4/4 | 18/2/4 |
| Katı aday yakalama | %5 | %80 | %90 |
| Katı, yalnız ajan destekli TP/FN/FP | 1/19/4 | 14/6/2 | 14/6/2 |
| Tür+satır aday TP/FN/FP | 2/18/3 | 18/2/2 | 20/0/2 |
| Tür+satır ajan destekli TP/FN/FP | 2/18/3 | 16/4/0 | 16/4/0 |
| Tamamlanan dosya | 39/40 | 40/40 | Aynı 40/40 kayıt |

**v6 yeni bir model çalıştırması değildir.** v5'teki gerçek Qwen kararları ve tur
geçmişi değiştirilmeden yalnız deterministik son rapor katmanı yeniden yürütüldü.
İlk turdaki kaynaklı risk, ikinci turdaki belirsizlikle kendiliğinden çürütülmüş
sayılmadı. İki ek kayıp **yalnızca belirsiz aday** olarak korundu; model destekli
sayı artırılmadı. Bu yüzden %100 aday yakalamayı doğrulanmış başarı gibi okumayın.

Yedi doğru tür+konum adayı en az bir turda doğrulayıcı tarafından reddedildi:
`case_009`, `011`, `013`, `015`, `025`, `027`, `033`. Üçü sonraki turda desteklendi;
iki Path Traversal ve iki zayıf rastgelelik adayı hâlâ belirsizdir. Son katmanda
hiçbir risk ailesi tamamen kaybolmadı; **dördünün doğrulaması tamamlanmadı**.

Katı ölçütteki iki FN/FP Code Injection'ın CWE-94/CWE-95 karşılığı farkıdır;
doğru kaynak satırları bulundu. Diğer iki yanlış aday `case_028.py` (oyun zarı için
random) ve `case_029.py` (geçici dosya örneğinde ek Path Traversal) olup belirsiz
durumdadır. Desteklenen tür+satır bulgularında FP yoktu. Bu küçük geliştirme
koleksiyonudur; bilinmeyen kod başarısı veya bütün açıkları bulma garantisi değildir.

- [Son önce/sonra karşılaştırması](final-v6-comparison.md) · [JSON](final-v6-comparison.json)
- [Son rapor katmanı](qwen3b-final-v6.md) · [Ham izleri koruyan JSON](qwen3b-final-v6.json)
- [Taze 40 dosyalık gerçek Qwen ölçümü](qwen3b-grounded-v5.md) · [JSON](qwen3b-grounded-v5.json)
- [İlk hata sınıflaması](failure-audit.md) · [Eski dosyalar/ham izler için bütünlük kontrolü](integrity-check.json)
- [v4 ara ölçümü](qwen3b-ast-v4.md) 31 katı FP üretti. Bu kötü sonuç da korundu;
  kaynakta kategoriye ait işlem dayanağını kontrol etme gereğini ortaya çıkardı.
- [Doğrulayıcı etiket denemesi](verifier-input-probe.json) ve
  [doğru/yanlış sorusu denemesi](verifier-boolean-probe.json) destek/ret etiketiyle
  gerekçenin çelişebildiğini gösterir; bunlar tam benchmark ölçümü değildir.

**78 otomatik test geçti.** Gerçek holdout, dış benchmark, büyük dosyada model
doğruluğu ve 7B modeli ölçülmedi. Aşağıdaki v3 ve önceki sonuçlar ara aşamalardır.

## Yeni aday tabanlı v3 ölçümü

Aynı 40 kaynak ve aynı beklentiler korunarak yeni rapor ayrı kaydedildi:

| Ölçüt | Önce | Sonra |
| --- | ---: | ---: |
| Katı CWE+satır aday yakalama | 1/20 (%5) | 18/20 (%90) |
| Katı yanlış pozitif | 4 | 7 |
| Tür+satır aday yakalama (aynı CWE ailesi) | 2/20 (%10) | 20/20 (%100) |
| Tür ölçütünde yanlış pozitif | 3 | 5 |
| Ajan destekli katı tespit | 1/20 | 0/20 |
| Tamamlanan dosya | 39/40 | 40/40 |

**Bu artış belirsiz adayların korunmasını ölçer; doğrulanmış başarı değildir.**
Yeni adayların tümü `Yetersiz kanıt` durumundadır. 20 doğru tür+konumdaki ham
doğrulayıcı ret kararı, koruma iddiası kaynak olgularıyla uyuşmadığı için belirsiz
aday olarak korundu. Model destekli otomatik doğrulama hâlâ çalışmış sayılmaz.

İki katı FN, `case_013.py` ve `case_015.py` dosyalarında CWE-94/CWE-95 farkıdır;
doğru risk türü ve kaynak satırı bulunmuştur. Bu farkı gizlemek için manifest veya
eski ölçüt değiştirilmedi. Güvenli dosyalarda yanlış aday çıkanlar `case_006.py`,
`case_008.py` ve `case_028.py` oldu. Ek Path Traversal iddiaları da tür ölçütünde FP sayıldı.

- [Her hata sınıfının sayımı ve olaylar](failure-audit.md) · [Ayrıntılı JSON](failure-audit.json)
- [Önce/sonra metrikler ve aşama kayıpları](ast-v3-comparison.md) · [JSON](ast-v3-comparison.json)
- [Yeni 40 dosyalık rapor](qwen3b-ast-v3.md) · [Ham karar izleriyle JSON](qwen3b-ast-v3.json)
- `ast-pilot-v3.*` ve `ast-pilot-v3-facts.*` ilk dört dosyadaki ara denemelerdir;
  tam koleksiyon veya bağımsız başarı ölçümü yerine kullanılmamalıdır.

**68 otomatik test geçti.** Önceki üç rapor, koleksiyon kaynakları ve beklentiler
hash/etiket karşılaştırmasıyla değişmemiş bulundu. Büyük dosya doğruluğu, gerçek
holdout, dış benchmark ve 7B gerçek model ölçümü yapılmadı. Aşağıdaki önceki
aşamaların sonuçları kendi dönemlerine aittir ve korunmuştur.

## Sonuçlar

| Aşama | Dosya | Tamamlanan | Beklenen açık | Eşleşen (TP) | Kaçırılan (FN) | Yanlış pozitif (FP) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| İlk tam geliştirme koleksiyonu | 40 | 39 | 20 | 1 | 19 | 4 |
| Korunan ilk sürüm örnekleri | 3 | 3 | 2 | 0 | 2 | 0 |
| Kod sunumu/eşleştirme düzeltmesi sonrası sınırlı kontrol | 8 | 8 | 4 | 0 | 4 | 0 |

Bu ölçümlerde aday ve ajan tarafından desteklenen TP/FP sayıları aynı çıktı.
İlk koleksiyonda CWE+satır ölçütüne göre tespit oranı **%5**, precision **%20**;
20 güvenli dosyanın birinde yanlış alarm vardı (**%5 dosya yanlış alarm oranı**).
Bir dosyanın doğrulama isteği bağlam bütçesini aştı ve dosya eksik sayıldı.

Son sekiz dosyada dört beklenen açık eşleşmedi. Yanlış pozitifin sıfır olması,
bu koşulda modelin iyi çalıştığı anlamına gelmez: sistem açıkları da kaçırmıştır.
Bazı adaylar uydurma/yanlış satır, alıntı veya CWE nedeniyle eşleşmemiştir;
detaylar JSON içindeki tur geçmişinde korunmuştur.

## Aşamaları nasıl okumalı?

- **40 dosyalık ölçüm:** AST ve parçalama eklenmiş, numaralı kaynak listesi JSON
  içinde verilmiş ve tam satır alıntısı aranmış sürüme aittir.
- **3 eski örnek:** Aynı aşamada ayrı kontrol edildi. Birim testlerinin geçmesi,
  gerçek modelin eski örnekleri doğru bulduğu anlamına gelmedi; iki açık kaçırıldı.
- **8 dosyalık kontrol:** Kaynak artık düz metin ve global satır numarası sütunuyla
  verildi. Eşleştirme, belirtilen satırdaki bire bir kısa kod parçalarını ve Markdown
  kod çerçevesini de kabul edecek şekilde düzeltildi; tekrarlama cezası ayarlandı.
  Bu, geliştirme koleksiyonundan seçilen dört güvenli/dört güvensiz dosyadır.
  Bu aşamadan sonra 40 dosyanın tamamı tekrar ölçülmedi.
- Farklı aşamaları veya farklı alt kümeleri doğrudan bir iyileşme yüzdesi gibi
  karşılaştırmayın. Bu dosyalar bağımsız bir benchmark başarısı iddiası değildir.

## Raporlar

- [40 dosyanın okunabilir raporu](qwen3b-corpus.md) · [Tam JSON](qwen3b-corpus.json)
- [Eski örneklerin okunabilir raporu](qwen3b-legacy.md) · [Tam JSON](qwen3b-legacy.json)
- [Son sınırlı kontrolün raporu](qwen3b-recheck.md) · [Tam JSON](qwen3b-recheck.json)

Her raporda dosya bazında tespitler, kaçırılanlar ve yanlış pozitifler ayrı listelenir.
JSON dosyalarında gerçek model bulguları, ajan değerlendirmeleri, programatik kanıt
kontrolleri, süreler, hatalar ve kaynak SHA-256 değerleri bulunur.

## Otomatik kontroller ve ölçülmeyen alanlar

- **51 otomatik test geçti.** Eski testlerin kapsamı korundu; bulgu şemasına yeni
  kanıt/CWE alanları eklendi. Arayüz, AST, aliaslar, çağrı ilişkileri, büyük dosyada
  satır kapsamı, tek tekrar sınırı, sahte kanıt reddi, kısmi hata ve ölçüm matematiği
  sahte yanıtlarla kontrol edildi.
- Güncellenen Streamlit sunucusu yerelde başlatıldı; HTTP 200 yanıtı alındı.
- Gerçek modelle büyük/parçalı dosyalardaki tespit başarısı, hocanın henüz
  sağlanmayan dosyaları ve bağımsız dış benchmark ölçülmedi.
- Model indirilmedi; ücretli veya harici LLM kullanılmadı. Commit/push yapılmadı.

## Değerlendirme

AST bağlamı, kaynak kanıtı kontrolü ve dürüst hata raporlaması hazırdır; fakat
**mevcut 3B modelinin tespit kalitesi hocanın bilinmeyen kodları için güvenilir
kabul edilemez**. Birim testleri yalnızca uygulama davranışını doğrular.
Yeni model/ayar seçimi sonrası aynı koleksiyon yeniden ölçülmeli ve ardından
talimatlar değiştirilmeden ayrı bir kişinin hazırladığı holdout dosyaları denenmelidir.
Önceden kurulu 7B modele geçiş bir ayarla mümkündür; bu çalışmada 7B ölçülmedi.
