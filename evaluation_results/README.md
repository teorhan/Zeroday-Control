# Gerçek ölçümler

## v7.1 — rag.zip: Ollama gömmesi (`nomic-embed-text`) ve bağımsız RAG uygulaması (2 Aralık 2026)

Hocanın teslim şartı gereği RAG artık Ollama'da gömülüyor: `nomic-embed-text` (274 MB, 768 boyut, digest
`0a109f422b47`). Ölçümler `zeroday_rag.py eval` ile Windows'ta ve Docker'da `ubuntu:24.04` / Python 3.12
üzerinde alındı; iki ortamda sayılar birebir aynı çıktı ([rag-cli-nomic-eval.json](rag-cli-nomic-eval.json)).

| Geri getirici (46 belge, 161 bölüm-parça) | Geliştirme (44) hit@1 / hit@3 / MRR | Holdout (20) hit@1 / hit@3 / hit@5 / MRR |
| --- | ---: | ---: |
| Yalnız dense (nomic, eş anlamlı genişletmeli sorgu) | 0.705 / 0.864 / 0.78 | 0.50 / 0.75 / 0.80 / 0.634 |
| Yalnız Türkçe BM25 (parça düzeyi) | 0.886 / 1.0 / 0.939 | 0.70 / 0.90 / 1.0 / 0.808 |
| **Hybrid, ağırlıklı RRF (dense 1, BM25 3)** — `ask` varsayılanı | 0.795 / 0.955 / 0.878 | **0.75 / 0.95 / 1.0 / 0.846** |
| Filtre içi RAG (bölüm düzeyi BM25, Open WebUI filtresi) | 0.909 / 1.0 / 0.951 | 0.70 / 0.90 / 1.0 / 0.808 |
| Open WebUI 0.13.5'in kendi araması, Ollama `nomic-embed-text` + hybrid ([owui-e2e-v7-nomic.md](owui-e2e-v7-nomic.md)) | 0.432 / 0.773 / 0.591 | — |

Open WebUI satırı, nomic ile MiniLM'e göre (hit@3 0.71) daha iyi; ancak Open WebUI sorguya `search_query:` öneki
ve eş anlamlı genişletme eklemediği için CLI'nin gerisinde kalıyor. Bu yüzden filtre içi Türkçe BM25 Open WebUI'de
de etkin kalır. Üç doğrulama sohbeti (SQLi satır 4/CWE-89/Risk, komut enjeksiyonu/Risk, zar sorusu "Hayır")
10–15 sn'de doğru yanıtlandı.

Nasıl bu noktaya gelindi (her adım geliştirme setinde karar verildi, holdout yalnız raporlandı):

1. 1000 karakterlik düz parçalar + nomic: dense holdout hit@3 **0.65**; eşit ağırlıklı RRF hybrid BM25'ten kötü
   (0.80 vs 1.0).
2. Sorgunun eş anlamlı sözlükle (çoğu İngilizce karşılık) genişletilmesi: dense holdout hit@3 0.65 → **0.80**.
3. BM25 ağırlığı 1 / 1.5 / 2 / 3 / 4 denendi; 4 geliştirme setine aşırı uyduğu için 3 seçildi.
4. `##` bölümlerine göre parçalama (Open WebUI'nin Markdown başlık bölücüsü gibi) + aranan metne belge
   başlığı ve anahtar kelimeler: hybrid holdout hit@1 0.60 → **0.75**, hit@3 0.90 → **0.95**. Bu adımdan sonra
   hybrid, holdout'ta tek başına BM25'i geçti.

Yanıt kalitesi (`ask`/`review`, `qwen2.5:3b`, temperature 0, seed 42; çıktılar TUTORIAL.md 5. bölümde):

- Soru-cevapta 3B model önce kod inceleme kuralını ("Özet:", "Karar:") soru-cevaba taşıdı ve pickle sorusunda
  yanlış öneri (`jsonpickle`) verdi. Kod incelemesine özel kurallar sistem talimatından olgu bloğuna taşındı,
  bağlam sorudan önce verildi (soru en sonda) ve parçalar bölüm düzeyine indirildi; zar ve pickle yanıtları
  doğrulandı. Kalan hatalar: `secrets.randint` uydurması, komut düzeltmesinde gereksiz `shlex.quote`.
- Kod incelemesi: SQLi ve komut enjeksiyonu doğru satır/CWE/Risk ile; güvenli parametreli sorgu `grounding.visible_protection`
  ipucuyla "Güvenli" (önce "Belirsiz" idi). LLM01 uyarısı artık modelden bağımsız durum satırında gösteriliyor.
- Model "Değerlendirme" alanını hangi sırada verilirse verilsin boş bıraktı; alan kaldırıldı, gerekçe AST'den gelir.

## v7 — `qwen2.5:3b` (genel amaçlı model) + OWASP sertleştirme (1 Aralık 2026)

Ders şartı gereği kod-özel `qwen2.5-coder:3b` yerine genel amaçlı `qwen2.5:3b` (digest `357c53fb659c`)
kullanıldı. Aynı 40 dosya, aynı manifest; manifest ve eski raporlar değiştirilmedi.

| Ölçüt (TP/FN/FP) | v6 coder (replay) | v7 ilk çalıştırma | v7 son (taze) |
| --- | ---: | ---: | ---: |
| Katı CWE+satır, aday | 18/2/4 | 18/2/11 | 18/2/9 |
| Katı CWE+satır, ajan destekli | 14/6/2 | 16/4/9 | **15/5/4** |
| Tür+satır, aday | 20/0/2 | 20/0/9 | 20/0/7 |
| Tür+satır, ajan destekli | 16/4/0 | 18/2/7 | **17/3/2** |
| Güvenli dosyada destekli yanlış alarm | %0 | %15 | **%0** |
| Tamamlanan | 40/40 | 40/40 | 40/40 (27 dk, CPU) |

- **İlk çalıştırma** genel modelin güvenli varyantları (ip doğrulamalı liste komutu, `is_relative_to`,
  `login_required`+`abort`, oyun zarı, `mktemp` yolu) "destekleniyor" işaretlediğini gösterdi.
- Üç AST tabanlı kural eklendi: (1) kategoriye özgü görünür koruma varken ajan desteği "Yetersiz kanıt"a
  iner (ret değil); (2) güvenlik bağlamı (token/parola/sıfırlama/OTP… adı) olmayan rastgelelik otomatik
  desteklenmez; (3) `tempfile.mktemp()` gibi uygulamanın ürettiği yollar path traversal adayı değildir.
  [Replay](qwen25-3b-v7-replay.md) (aynı ham kararlar) yalnız 1. kuralla destekli FP'yi 7→5 indirdi.
- **v7 son**: destekli bulgularda güvenli dosyada yanlış alarm yok. Kalan 2 destekli tür+satır FP,
  `case_037/039` dosyalarındaki yeni SSRF adaylarıdır: `requests.get(url)` gerçekten çağırandan gelen URL'yi
  çekiyor, ancak manifest bu dosyalarda yalnız TLS (CWE-295) bekliyor. Katı ölçütteki diğer 2 FP/FN
  CWE-94/CWE-95 etiket farkıdır.
- Model çağrıları deterministik değildir: iki taze çalıştırma arasında destekli TP 16↔15 oynadı
  (`case_009` Path Traversal, `case_033` erişim kontrolü belirsiz kaldı). Aday düzeyinde 20/20 tür+satır korunur.
- [v7 son rapor](qwen25-3b-v7-final.md) · [v7 ilk](qwen25-3b-v7.md) · [replay](qwen25-3b-v7-replay.md)
### RAG — gerçek Open WebUI 0.13.5 ölçümü ve filtre içi RAG

Belge düzeyinde: beklenen belge ilk k farklı belge içinde mi? Open WebUI satırları Docker'daki gerçek kurulumun
`/api/v1/retrieval/query/collection` uç noktasıyla ölçüldü ([owui-e2e-v7.md](owui-e2e-v7.md)).

| Geri getirici (46 belge) | Soru seti | hit@1 | hit@3 | hit@5 |
| --- | --- | ---: | ---: | ---: |
| Open WebUI, varsayılan gömme (MiniLM) + hybrid, ham soru | geliştirme (44) | 0.48 | 0.71 | 0.80 |
| Open WebUI + varsayılan sorgu üretimi (sohbetteki yol)* | geliştirme | 0.49 | 0.71 | 0.76 |
| Open WebUI + İngilizce sorgu şablonu* | geliştirme | 0.51 | 0.76 | 0.78 |
| **Filtre içi RAG** (Türkçe uyumlu BM25 + eş anlamlılar) | geliştirme (44) | **0.91** | **1.00** | 1.00 |
| **Filtre içi RAG** | **holdout (20, ayarlamada kullanılmadı)** | **0.70** | **0.90** | 1.00 |

\* 48 belgelik ilk sürümde ölçüldü (merkez belgeler henüz çıkarılmamıştı).

- Open WebUI'de reranker yokken BM25 yalnız aday havuzunu genişletir; son sıralamayı gömme modeli yapar
  (`RerankCompressor` kaynak koduyla doğrulandı). İngilizce MiniLM Türkçe sorularda zayıf kaldı.
- `qwen2.5:3b` gömme modeli olarak kullanılamadı: Ollama 0.40.19 `501: ... Start it with --embeddings` döndürdü.
- Her konuya değinen iki merkez belge (indeks, yanıt formatı) aramayı kirlettiği için bilgi tabanından çıkarıldı.
- Geliştirme sorularını ve eş anlamlı sözlüğünü aynı kişi hazırladı; holdout satırı daha gerçekçi tahmindir.
- Yanıt doğruluğu: gerçek Open WebUI sohbetinde üç doğrulama sorusu doğru yanıtlandı (SQLi satır 4/CWE-89/Risk,
  komut enjeksiyonu + LLM01 uyarısı, zar sorusu "Hayır"). 3B model "Değerlendirme" alanını bazen boş bırakıyor.
- Open WebUI akış denemeleri (filtre + RAG + sistem talimatı, gerçek model):
  [v1](webui-smoke-qwen25-3b-v1.md) şablon yer tutucularını kopyaladı ve zar sorusunu yanlış yanıtladı;
  yanıt iskeleti, LLM01 yorum tespiti, iki kipli talimat ve SSS belgesi sonrası [v4](webui-smoke-qwen25-3b-v4.md)'te
  SQLi/komut enjeksiyonu doğru satır+CWE+düzeltmeyle, zar sorusu "Hayır" olarak yanıtlandı. v4'te LLM01 uyarı
  cümlesi bu kez yazılmadı (v3'te yazılmıştı); 3B model talimata her çalıştırmada uymuyor.

# Önceki ölçümler — 27 Ekim 2026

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
