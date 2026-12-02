# Mini ZeroDay Detector

**Offline Agentic AI Security Scanner** — Gazi Üniversitesi Bilgisayar Mühendisliği
ders projesi için basit, dört kişilik ekip çalışmasına uygun Python prototipi.

Yüklenen Python dosyasında olası güvenlik açıklarını araştırır. Yerel Qwen modeli,
iki ayrı sistem talimatıyla Security Analyzer ve Security Verifier görevlerini
üstlenir. Bu proje yeni bir zero-day açığını keşfetmeyi veya bütün açıkları
bulmayı garanti etmez.

Ders teslimi `rag.zip` ve içindeki rehberdir: `qwen2.5:3b` modeli, `nomic-embed-text` ile Ollama'da gömülen
`openwebui/knowledge/` RAG bilgi tabanı, bağımsız RAG uygulaması (`zeroday_rag.py`) ve aynı AST motorundan
üretilen Open WebUI filtresi. Rehber: [openwebui/TUTORIAL.md](openwebui/TUTORIAL.md). Bu belge motorun ve
Streamlit sürümünün ayrıntılarını anlatır.

## Teknolojiler ve gereksinimler

- Python **3.11 veya üzeri**
- Streamlit (`requirements.txt` dosyasında tanımlı tek doğrudan bağımlılık)
- Kurulu ve çalışan Ollama, `http://localhost:11434`
- Önceden indirilmiş `qwen2.5:3b` modeli (genel amaçlı; kod-özel "coder" modeller kullanılmaz)
- Diğer işlemler için yalnızca Python standart kütüphanesi

## Windows PowerShell ile kurulum

Proje klasöründe terminal açın. `python --version` ile Python sürümünüzü kontrol edin.
Birden fazla sürüm varsa aşağıdaki `py -3.11` komutunda kurulu 3.11+ sürümünüzü seçin.

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

PowerShell etkinleştirmeyi engellerse sanal ortamın Python'unu doğrudan kullanın:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m streamlit run app.py
```

Bağımlılık kurulumu normalde internet gerektirir. İnternetsiz kurulum için uygun
Windows/Python sürümüne ait tüm bağımlılık paketlerini önceden `wheels` klasörüne
hazırlayıp şu komutu kullanabilirsiniz:

```powershell
python -m pip install --no-index --find-links .\wheels -r requirements.txt
```

Uygulama model indirmez. Ollama masaüstü uygulamasını açın; servis zaten
çalışıyorsa ikinci bir servis başlatmayın. Masaüstü servisi çalışmıyorsa ayrı bir
PowerShell penceresinde `ollama serve` çalıştırabilirsiniz. Yerel modeli kontrol edin:

```powershell
ollama list
Invoke-RestMethod http://localhost:11434/api/tags
```

Listede `qwen2.5:3b` bulunmalı. Model bulunamazsa uygulama açıklayıcı hata
gösterir; yeniden indirme yapmaz.

## Uygulamayı başlatma

Bu bilgisayarda hazırlanan `.venv` ortamıyla doğrudan çalıştırmak için VS Code'da
**Terminal → New Terminal** açıp şu komutları sırayla çalıştırın:

```powershell
cd <proje klasörü>
.\.venv\Scripts\python.exe -m streamlit run app.py
```

Başka bir bilgisayarda
önce yukarıdaki kurulum adımlarıyla o bilgisayara ait sanal ortamı oluşturun.
Analiz için **Ollama uygulaması da açık olmalı**; mevcut modeli tekrar indirmeniz gerekmez.

Sanal ortam etkinken:

```powershell
python -m streamlit run app.py
```

Tarayıcıda `http://127.0.0.1:8501` adresini açın. `.py` dosyası yükleyin, kaynak
kodu görüntüleyin ve **Analiz Et** düğmesine basın. Analiz yerel donanıma göre
birkaç dakika sürebilir. Sonuçları JSON veya TXT olarak indirin.

Uygulamayı durdurmak için çalıştığı terminalde **Ctrl+C** tuşlarına basın.
“Port kullanımda” hatası alırsanız farklı bir portla başlatabilirsiniz:

```powershell
.\.venv\Scripts\python.exe -m streamlit run app.py --server.port 8502
```

Bu durumda tarayıcıda `http://127.0.0.1:8502` adresini açın.

## Ajan akışı

1. Dosya boyutu, karakter kodlaması ve Python sözdizimi kontrol edilir.
2. **AST ön analizi** fonksiyonları, sınıfları, başlangıç/bitiş satırlarını,
   importları/aliasları, parametreleri, çağrıları, bazı girdi okumalarını ve
   atama ilişkilerini çıkarır. Aynı dosyadaki olası çağrı ilişkileri yardımcı bağlamdır.
3. Küçük dosya tek parçada; büyük dosya fonksiyon/sınıf ve ifade sınırları
   tercih edilerek incelenir. Global satır numaraları korunur. İlgili importlar,
   modül sabitleri ve doğrudan çağrılan yerel fonksiyonlar bütçe elverdiğince eklenir.
4. **AST aday üretimi** dinamik SQL, kabuk/alt süreç, eval/exec, nesne yükleme,
   dinamik dosya yolları ve sabit gizli bilgiler gibi işlemleri konumlandırır.
   Rastgelelik, geçici dosya, web handler ve TLS seçenekleri de yardımcı adaydır.
   Dosya, fonksiyon, gerçek satır, kaynak alıntısı ve sezgisel olgular Python'dan gelir.
   Adayın varlığı açık olduğu anlamına gelmez; güvenli işlemler de aday olabilir.
5. **Security Analyzer** her aday için yalnızca risk/güvenli/belirsiz kararı,
   kısa gerekçe ve varsa koruma türü üretir. Satır, kod alıntısı veya CWE üretmez.
   Adaylar boş olsa da her parçada ayrıca **genel güvenlik incelemesi** yapılır;
   böylece tarama AST kalıplarıyla sınırlanmaz. Genel bulguda bildirilen satır,
   aynı fonksiyonda/ilişkili ifadede tek bir uygun aday varsa o adaya sabitlenir;
   belirsiz bir konuma yakındaki rastgele işlem atanmaz.
6. **Python kaynak kanıtını oluşturur.** Modelin yeniden yazdığı kod kullanılmaz.
   Geriye dönük alıntılarda Markdown veya `1 |`/`line 1:` öneki ancak kalan kod
   belirtilen kaynakta bire bir geçiyorsa biçim olarak kaldırılabilir. Değişken veya
   tırnaklar düzeltilerek uydurma kanıt geçerli hale getirilmez.
7. **Security Verifier** bir adayın risk gerekçesini orijinal kod ve AST olgularıyla
   bağımsız karşılaştırır. Modelin ileri sürdüğü koruma kaynakla çelişirse karar
   `Yetersiz kanıt` olur; otomatik desteklenen açık yapılmaz. Örneğin ayrı parametre
   argümanı olmayan çağrıya "bağlı parametre var" denmesi ret için yeterli değildir.
   Son protokolde modelden `support/reject` etiketi değil, mevcut işlemin riskli
   olup olmadığı için `true/false/null` istenir. Önerilen düzeltme, CWE ve risk
   derecesi bu soruya gönderilmez; model mevcut kodu, önerilen yamayla karıştırmaz.
8. Doğrulayıcı isterse veya şüpheli/yetersiz/reddedilmiş aday varsa ilk ajana
   geri bildirim verilir. **Her parça için en fazla bir yeniden analiz ve doğrulama**
   yapılır; sabit bir mesaj gösterimi değildir, karar doğrulama sonucuna bağlıdır.
9. CWE, risk ve genel düzeltme şablonu `taxonomy.py` tablosundan alınır. Belirsiz
   kategoriye CWE zorlanmaz. Aynı dosya/satır/tür tekrarları birleştirilir; JSON'da
   ham model kararları, uygulanan karar, olgu çelişkileri ve tur geçmişi korunur.
10. **Son işlem-tür dayanağı kontrolü** bilinen bir kategori iddiasını gerçek
    AST işlemiyle eşleştirir. Mevcut SQL satırı tek başına "geçici dosya açığı"
    kanıtı değildir. Eşleşmeyen genel iddia silinmez; kaynak dayanağı doğrulanamayan
    ayrı bölümde saklanır. `other` kategorisi bu kalıp listesiyle kapatılmaz.
    Kaynaklı bir adayda ajanlar çelişiyorsa ve ret için görülebilir koruma yoksa
    sonuç desteklenen değil, `Yetersiz kanıt` olarak korunabilir.
    Sabit sorgu/komutun bu enjeksiyon iddiasını refüt etmesi, kodun başka bir
    sorunu olmadığını göstermez. Son kontrolden önceki uygulanan durum
    `pre_grounding_status`, ham model yanıtı ise turdaki `verification_trace` ile korunur.

İki ajan da aynı yerel Ollama modelini farklı talimatlarla kullanır. Promptlarda
test dosyalarının beklenen cevapları veya sabit örnek cevaplar bulunmaz.

`Destekleniyor`, ikinci ajanın statik kanıtı yeterli bulduğu anlamına gelir;
çalıştırılarak kanıtlandığı anlamına gelmez. Her bulgu “Olası güvenlik açığı”
olarak sunulur. `Şüpheli` ve `Yetersiz kanıt` belirsizliği korur; `Reddedildi`
ve kaynak kanıtı eşleşmeyen adaylar arayüzde ayrı bölümde gösterilir.
Her adayda tür, CWE (uygunsa), risk, dosya, global satır, gerçek kaynak kanıtı,
neden, önerilen düzeltme, kaynak eşleşme kontrolü ve ajan doğrulaması bulunur.
Belirsizlik sürerse uyarı gösterilir. Analiz hatasız tamamlanıp bulgu yoksa:

> Güvenlik açığı tespit edilemedi; bu sonuç kodun tamamen güvenli olduğunu garanti etmez.

Bozuk JSON, eksik alan, geçersiz risk/satır ve eksik doğrulama yanıtları kullanıcıya
hata olarak gösterilir. Hatalı parça raporda ve analiz kapsamında ayrıca görünür;
diğer parçalar incelenmeye devam eder. Başarısız/kısmi analiz temiz sonuç olarak sunulmaz.

### Merkezi CWE tablosu

| Tür | Varsayılan CWE | OWASP 2021 |
| --- | --- | --- |
| SQL Injection | CWE-89 | A03 |
| Command Injection | CWE-78 | A03 |
| Path Traversal | CWE-22 | A01 |
| Code Injection | CWE-94 | A03 |
| Güvensiz deserialization | CWE-502 | A08 |
| Sabit gizli bilgi | CWE-798 | A07 |
| Güvenlik amaçlı zayıf rastgelelik | CWE-338 | A02 |
| Güvensiz geçici dosya | CWE-377 | A04 |
| Eksik erişim kontrolü | CWE-862 | A01 |
| TLS doğrulamasının kapatılması | CWE-295 | A02 |
| SSRF (v7) | CWE-918 | A10 |
| Zayıf kriptografik özet (v7) | CWE-328 | A02 |
| Server-Side Template Injection (v7) | CWE-1336 | A03 |
| Güvensiz arşiv çıkarma / Zip Slip (v7) | CWE-22 | A01 |
| Debug modu (v7) | CWE-489 | A05 |
| XXE (v7) | CWE-611 | A05 |
| JWT imza doğrulamasının atlanması (v7) | CWE-347 | A08 |

Tablo, OWASP eşlemesi, risk tanımları ve genel düzeltme şablonları `taxonomy.py` içindedir.
Belirsiz `other` kategorisine CWE zorlanmaz. Eski CWE-95 beklentileri değiştirilmedi;
CWE-94/CWE-95 yalnız ek tür metriğinde aynı aile kabul edilir.

## Dosya boyutu ve bağlam sınırı

- Tek `.py` dosyası: en fazla **256 KB ve 8000 satır**; en fazla 128 parça.
- Parçanın numaralı kaynak listesi için 4000 UTF-8 bayt, ilgili kaynak bağlamı
  için 1600 bayt hedeflenir. Bunlar diskteki dosya boyutuyla aynı değildir.
- Fonksiyon/sınıf tek başına sığmıyorsa ifade veya satır sınırından bölünür;
  satırlar atlanmaz. Yapının bölündüğü ve ilişkinin eksik kalabileceği bildirilir.
- AST özeti, ilişkili kod veya tekrar geri bildirimi kısaltılırsa uyarı gösterilir.
  Tek satır bile sığmıyorsa dosyanın küçültülmesi istenir.
- Sistem mesajı, kaynak, şema ve geri bildirim için konservatif UTF-8 bayt
  bütçesi uygulanır; ayrıca çıktı ve mesaj biçimi için alan bırakılır.
  Bu bir tokenizer veya tam bağlam garantisi değildir.
- Parça başına en fazla 32 AST adayı işlenir; daha fazlasında parça eksik/hatalı
  olarak raporlanır. Genel inceleme en fazla 4 ek aday üretir.
- Her AST değerlendirmesi/doğrulaması kısa yanıtla sınırlıdır (400 çıktı token'ı);
  genel inceleme 1000 token ile sınırlıdır. Bir dosyada çok aday varsa süre uzar.
- Raporun kapsam bilgisi işlenen parça/satır sayısını gösterir; tüm risklerin
  bulunduğu veya parçalar arası veri akışının eksiksiz çözüldüğü anlamına gelmez.

## Offline çalışma ve güvenlik

- Kaynak kod yalnızca yerel Ollama `/api/chat` adresine gönderilir. Model kontrolü
  `/api/tags` üzerinden yapılır. Bulut API'si, ücretli servis veya çevrimiçi LLM yoktur.
- Ollama adresi varsayılan olarak localhost'tur; arayüzden değiştirilemez. Docker için
  `OLLAMA_URL` ortam değişkeni verilebilir ama yalnız `http` şemalı `localhost`, `127.0.0.1`,
  `::1`, `host.docker.internal` ve `ollama` ana makineleri kabul edilir (kullanıcı adı/parola,
  sorgu veya yol içeren adresler reddedilir). Sistem proxy ayarları kullanılmaz ve HTTP yönlendirmeleri reddedilir.
- Yüklenen dosya diske kaydedilmez, içe aktarılmaz ve çalıştırılmaz. `ast.parse`
  yalnızca sözdizimi ağacı oluşturur. `exec`, `eval` veya subprocess ile kod yürütülmez.
- Kaynaktaki talimatlar ajanlara güvenilmeyen veri olarak verilir. Modele araç veya
  komut çalıştırma yetkisi verilmez. Talimat enjeksiyonu yine de sonuçları yanıltabilir.
- Streamlit kullanım istatistikleri kapalıdır; sunucu yalnızca `127.0.0.1` üzerinde
  dinler. Analiz için dış bağlantı, otomatik indirme veya güncelleme yapılmaz.
- Model ve bağımlılıklar kurulduktan sonra internet kapalıyken uygulama kullanılabilir.
  Tarayıcı, yerel Streamlit ve Ollama servisleri çalışıyor olmalıdır.
- Sabit gizli değerler (parola, API anahtarı, token) JSON/TXT raporlarında ve Open WebUI
  filtresinin modele eklediği olgularda `ab***` biçiminde maskelenir. Raporlar yine de kaynak
  satırları içerir; paylaşırken dikkat edin.

### OWASP sertleştirmesi (v7)

| OWASP | Risk | Uygulanan önlem | Dosya |
| --- | --- | --- | --- |
| LLM01 | Prompt injection | Kaynak her istekte tahmin edilemeyen sınır etiketi (`<<U…:SOURCE>>`) içinde verilir. Veri akışı kategorilerinde modelin AST ile doğrulanamayan "ilgisiz işlem/güvenlik dışı kullanım" muafiyeti adayı düşüremez; aday belirsiz kalır. | `source_context.py`, `consistency.py` |
| LLM02 | Hassas bilgi ifşası | Raporlarda sabit gizli değer maskeleme | `risk_candidates.py`, `pipeline.py` |
| LLM03 | Tedarik zinciri | Kullanılan modelin Ollama manifest digest değeri rapora yazılır | `ollama_client.py` |
| LLM05 | Hatalı çıktı işleme | Model metni düz metin gösterilir; JSON şeması + Python doğrulaması (mevcut) | `app.py`, `analyzer.py` |
| LLM10 | Sınırsız tüketim | Tarama başına süre (1800 sn) ve model çağrısı (400) bütçesi; aşılırsa sonuç eksik sayılır. Aşırı iç içe ifadelerde ayrıştırıcının `MemoryError` hatası kontrollü hataya çevrilir. | `ollama_client.py`, `pipeline.py` |
| A01–A10 | Kapsam | SSRF, zayıf hash, SSTI, Zip Slip, debug, XXE, JWT kategorileri; ek komut/kod API'leri; aday başına O(n²) koruma taraması kaldırıldı | `risk_candidates.py`, `taxonomy.py` |
| — | Kanıt | Model alıntısı satır satır eşleşmeli; "x" gibi anlamsız parçalar kanıt sayılmaz | `evidence.py` |

## 3B'den 7B'ye geçiş

7B modelinin **önceden yerelde kurulu olması** gerekir. Ders teslimi CPU ve küçük model
şartı nedeniyle 3B ile yapılır; 7B yalnız karşılaştırma içindir. Aynı terminalde:

```powershell
$env:OLLAMA_MODEL = "qwen2.5:7b"
python -m streamlit run app.py
```

Alternatif olarak yalnızca `config.py` içindeki varsayılanı değiştirin. Varsayılana
dönmek için ortam değişkenini kaldırıp uygulamayı yeniden başlatın:

```powershell
Remove-Item Env:OLLAMA_MODEL -ErrorAction SilentlyContinue
```

## Dosyalar ve ekip iş bölümü

| Dosya | Sorumluluk |
| --- | --- |
| `app.py` | Türkçe Streamlit arayüzü ve indirme |
| `analyzer.py` | Birinci ajan, bulgu şeması ve kontrolü |
| `verifier.py` | İkinci ajan ve doğrulama kontrolü |
| `pipeline.py` | Tekrar kararı, girdi kontrolü, rapor |
| `ollama_client.py` | Yerel HTTP ve JSON hata yönetimi |
| `config.py` | Model ve sınırlar |
| `source_context.py` | AST özeti, anlamlı parçalar ve sınırlı ilgili bağlam |
| `evidence.py` | Kaynak alıntısı eşleştirme ve tekrar birleştirme |
| `evaluate.py` | Yerel manifestten ölçüm; hiçbir örnek çalıştırılmaz |
| `risk_candidates.py` | Hafif AST işlem adayları ve sınırlı yerel ilişki çözümlemesi |
| `taxonomy.py` | Merkezi tür/CWE/risk/düzeltme ve genel risk tanımları |
| `consistency.py` | Modelin koruma iddiasını mevcut AST olgularıyla karşılaştırma |
| `grounding.py` | Son raporda kategori/işlem dayanağı ve çözülemeyen ajan çelişkileri |
| `audit_failures.py` | Önceki kayıtların neden sınıflaması; modele bağlanmaz |
| `compare_evaluations.py` | Aynı kaynak/beklentilerde eski/yeni ölçüm karşılaştırması |
| `replay_finalization.py` | Kayıtlı gerçek model kararlarıyla yalnız son rapor katmanını yeniden yürütme |
| `build_openwebui.py` | AST motorundan tek dosyalık Open WebUI filtresi ve model JSON'u üretme |
| `knowledge_retrieval.py` | Filtre içi RAG: bölüm bazlı, Türkçe uyumlu BM25, eş anlamlılar, kategori → CWE kartı |
| `rag_eval.py` | Bilgi tabanının geri getirme ölçümü (filter / BM25 / dense / hybrid, hit@k, MRR) |
| `webui_smoke.py` | Open WebUI akışını (filtre + RAG + sistem talimatı) Docker olmadan gerçek yerel modelle deneme |
| `owui_e2e.py` | Çalışan bir Open WebUI'ye TUTORIAL adımlarını API ile uygulayıp gerçek geri getirme ve sohbeti ölçme |
| `openwebui/` | Teslim paketi kaynağı: TUTORIAL.md, bilgi tabanı, filtre, model tanımı, RAG soru seti, örnekler |
| `openwebui/cli/zeroday_rag.py` | Bağımsız RAG uygulaması: Ollama ile gömme (nomic-embed-text), hybrid arama, soru-cevap, kod incelemesi, ölçüm |
| `build_rag_zip.py` | Teslim dosyası `rag.zip`'i kaynaklardan aynı içerikle üretir (`--check` ile denetler) |
| `LICENSE` | MIT lisansı |
| `tests/` | Statik örnekler ve sahte yanıtlı otomatik testler |

Dört kişi arayüz/rapor, analiz ajanı, doğrulama/akış ve bağlantı/testler
alanlarını paylaşabilir.

## Testler

```powershell
python -m unittest discover -s tests -p "test_*.py" -v
```

Otomatik testlerde gerçek model çağrılmaz. JSON hataları, eksik model, bağlantı
hatası, satır/risk kontrolü, doğrulama kapsamı, yeniden inceleme sınırı ve temiz
sonuç test edilir. Eğitim örnekleri yalnızca metin olarak okunur ve ayrıştırılır.

Arayüzde elle denemek için sırayla `safe_example.py`, `sql_injection_example.py`
ve `command_injection_example.py` dosyalarını yükleyin. İlk örnekte parametreli
SQL kullanılır; diğer ikisinde SQL birleştirme ve kullanıcı girdisiyle kabuk komutu
riskleri vardır. **Güvensiz örnekleri çalıştırmayın.** Modelin bu örnekleri doğru
bulması ayrıca yerel modelle kontrol edilmelidir; sahte yanıt testleri modelin
tespit başarısını ölçmez.

### Ayrı beklentilerle değerlendirme

`tests/corpus/` içinde 10 kategori × 4 biçimden oluşan **40 Python dosyası** vardır.
Her kategoride açık içeren, güvenli, birden fazla fonksiyon kullanan ve yanlış
alarmı sınayan örnek bulunur. Beklentiler ayrı `manifest.json` dosyasındadır;
`evaluate.py` kaynak kodu taradıktan sonra karşılaştırır. Manifest, kategori ve
beklenen satırlar LLM'e gönderilmez. Dosyalar yalnızca okunur ve AST ile ayrıştırılır;
Flask, YAML veya requests gibi örnek importları uygulamanın bağımlılıkları değildir.

Sanal ortam etkin değilken de çalıştırabilirsiniz:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -p "test_*.py" -v
.\.venv\Scripts\python.exe evaluate.py --manifest tests/corpus/manifest.json --output evaluation_results/my-evaluation.json
```

Önceki ölçümü koruyarak **yeni aday akışını** ölçmek ve karşılaştırmak için:

```powershell
.\.venv\Scripts\python.exe compare_evaluations.py --after evaluation_results/my-evaluation.json --output evaluation_results/my-comparison.json
```

Eski `qwen3b-corpus.json` dosyasını değiştirmeyin. Karşılaştırma aracı kaynak
SHA-256 değerleri ve beklentiler farklıysa karşılaştırmayı reddeder. Hata incelemesi
`audit_failures.py` ile ayrı `failure-audit.json/.md` dosyalarına yazılır.

İkinci komut **gerçek yerel modeli** çağırır; uzun sürebilir. Yalnızca ilk 4 dosya
için `--limit 4` eklenebilir; sonuç yalnızca o alt kümeyi ölçer. Otomatik birim
testleri gerçek modele ihtiyaç duymaz. `mode: injected_scanner` sahte tarayıcıyla
ölçümü, `mode: local_model` gerçek model çağrılı ölçümü belirtir.

Ölçüm kuralları:

- Bir aday, beklenen **CWE ve satır aralığı** eşleşirse TP; eşleşmeyen beklenen FN;
  eşleşmeyen raporlanmış aday FP sayılır. Eşleştirme bire birdir; tekrarlar TP artırmaz.
- Tespit oranı = TP / (TP + FN), precision = TP / (TP + FP). Payda sıfırsa değer
  `null` olur; uydurma %100 gösterilmez.
- `candidate_metrics`, kaynak kanıtı eşleşen tüm reddedilmemiş adayları sayar;
  `supported_metrics` yalnızca doğrulayıcının `Destekleniyor` dediği adayları sayar.
  Şüpheli adayları kesin doğrulanmış gibi göstermez.
- Güvenli dosya yanlış alarm oranı, yanlış alarm çıkan güvenli dosya sayısının
  başarıyla tamamlanan güvenli dosya sayısına bölümüdür; CWE bazlı FP sayısından ayrıdır.
- Hatalı/eksik analizlerde bulunamayan beklenenler FN sayılır. Hatalar ve
  tamamlanma sayıları ayrıca saklanır; hatalı negatif dosyalar güvenli kabul edilmez.
- CWE veya satır yanlışsa doğru risk ailesi tahmin edilse de eşleşme sayılmaz.
  Bu katı kuralın ayrıntıları raporda görülebilir; etiketler insan denetimi gerektirir.

Yeni ölçümde eski katı CWE+satır puanı **aynen korunur**. Ek olarak:

- `general_type_metrics`: dosyada doğru risk ailesi, satır şartı olmadan.
- `exact_type_line_metrics`: doğru tür ve beklenen tam satır aralığı.
- `supported_type_line_metrics`: aynı ölçüt, yalnızca ajan destekli bulgular.
- CWE-94/CWE-95 gibi aileler yalnız ek tür ölçütünde birleştirilir. Manifest veya
  eski puan değiştirilmez. CWE'siz/belirsiz kategoriye zorla doğru etiket verilmez.
- Ham modelde fark edilen ancak nihai rapora geçmeyenler, hiç belirtilmeyen türler,
  yanlış tür ve satır iddiaları, doğru kaynaklı adaya rağmen retler ayrı kaydedilir.
- `Yetersiz kanıt`/`Şüpheli` adayların tespit oranı, modelin desteklediği oranla
  karıştırılmamalıdır. Bir ret gerekçesinin çürütülmesi, açığın kanıtlanması değildir.

JSON çıktısında her dosyanın SHA-256 değeri, süresi, bulunan/kaçırılan açıkları,
yanlış pozitifleri, hataları ve tam ajan raporu yer alır. Aynı adla `.md` uzantılı
okunabilir özet de oluşturulur. Çıkış kodu `0` taramaların
tamamlandığını, `2` en az bir taramanın eksik kaldığını belirtir; `0` tüm açıkların
tespit edildiği anlamına gelmez.

Korunan eski örnekler ve sınırlı yeniden kontrol için:

```powershell
.\.venv\Scripts\python.exe evaluate.py --manifest tests/legacy_manifest.json --output evaluation_results/legacy-new.json
.\.venv\Scripts\python.exe evaluate.py --manifest tests/recheck_manifest.json --root tests/corpus --output evaluation_results/recheck-new.json
```

Yeniden kontrol, geliştirme koleksiyonundan seçilen dört güvenli/dört güvensiz
dosyayı kapsar; bağımsız veya görülmemiş bir test değildir. Farklı aşamalardaki
ölçümler ve eksikler [evaluation_results/README.md](evaluation_results/README.md)
dosyasında açıklanır. Var olan JSON/Markdown ölçümü varsayılan olarak korunur;
yeni çalıştırmada yeni bir çıktı adı seçin. Yalnız bilinçli değiştirmek için
`--overwrite` kullanılabilir. Önceki ölçümlerin adlarını tekrar kullanmayın.

Bu koleksiyon **geliştirme koleksiyonudur**, bağımsız bir benchmark veya hocanın
görülmemiş testi değildir. Gerçek değerlendirme için [tests/holdout/README.md](tests/holdout/README.md)
adımlarını kullanın. Etiketleri bilinmeyen dosyada oran hesaplanamaz. Yerel bir
harici Python benchmark'ı aynı manifest biçimi ve `--root` ile kullanılabilir;
otomatik indirme veya harici koleksiyona özel dönüştürücü eklenmedi.

### Son sürüm — v7.1 rag.zip teslim paketi (2 Aralık 2026)

- Hocanın şartı: `rag.zip` + Ollama / Ubuntu WSL'de RAG'ın nasıl gömüleceğini anlatan, örnek çalıştırmalı bir
  rehber; GitHub üzerinden tek link; README'de grup no, üyeler ve MIT lisansı.
- `rag.zip` (`build_rag_zip.py` ile üretilir, test içerik senkronunu denetler): bilgi tabanı, `zeroday_rag.py`,
  filtre, model tanımı, soru setleri, örnekler ve [TUTORIAL.md](openwebui/TUTORIAL.md).
- `zeroday_rag.py`: yalnız Python standart kütüphanesi; Ollama `nomic-embed-text` ile gömme, eş anlamlı sorgu
  genişletme, Türkçe BM25 ile ağırlıklı RRF hybrid, `qwen2.5:3b` ile soru-cevap ve kod incelemesi, `eval`.
  Holdout'ta hit@3 **0.95**. Ubuntu 24.04 (Python 3.12) ve Python 3.9 container'larında uçtan uca çalıştırıldı.
- Open WebUI gömmesi de Ollama + `nomic-embed-text`'e geçti; gerçek Open WebUI 0.13.5 ölçümü:
  [owui-e2e-v7-nomic.md](evaluation_results/owui-e2e-v7-nomic.md).
- **149 otomatik test geçti** (20 yeni: zip senkronu, CLI adres güvenliği, hybrid sıralama, filtre regresyonları).
- Düzeltilen hata: ayrıştırılamayan kodda filtre `build_fact_block` 2 değer döndürüp `inlet`'i çökertiyordu.
- Yanıt kalitesi: iki kipli talimat sadeleşti, bağlam sorudan önce verilir, güvenli korumalar AST ön
  değerlendirmesiyle işaretlenir, LLM01 uyarısı durum satırında, sıcaklık 0 + seed 42. Ayrıntı:
  [evaluation_results/README.md](evaluation_results/README.md).

### Önceki sürüm — v7 Open WebUI teslimi ve OWASP sertleştirme (1 Aralık 2026)

- **129 otomatik test geçti** (Streamlit arayüz testleri dahil, atlanan yok). Streamlit yerelde başlatıldı,
  HTTP 200 alındı. Teslim paketi Docker'daki gerçek **Open WebUI 0.13.5** üzerinde TUTORIAL.md adımlarıyla
  (API üzerinden, `owui_e2e.py`) kuruldu; model JSON'u gerçek Import uç noktasından geçti, filtre ve bilgi
  tabanı çalıştı, üç doğrulama sohbeti doğru yanıtlandı.
- RAG: Open WebUI'nin varsayılan gömme modeliyle Türkçe sorularda ilk 3 isabeti %71–73'te kaldı; ek indirme
  gerektirmeyen **filtre içi RAG** (`knowledge_retrieval.py`) eklendi: holdout soru setinde ilk 3 isabeti %90.
- Model `qwen2.5:3b` (genel amaçlı, CPU). Taze 40 dosyalık ölçümde ajan destekli tür+satır **17/20**,
  güvenli dosyalarda destekli yanlış alarm **%0**; aday düzeyinde 20/20. Ayrıntı ve v6 karşılaştırması:
  [evaluation_results/README.md](evaluation_results/README.md).
- Open WebUI paketi: 46 belgelik bilgi tabanı (OWASP Top 10, OWASP LLM Top 10 2025, 16 CWE kartı,
  7 cheat sheet, SSS/yanlış alarmlar, proje belgeleri), AST + filtre içi RAG filtresi, model JSON'u, kurulum talimatı.
  Bu sürümde gömme için Open WebUI'nin imajda gelen varsayılan modeli kullanılıyordu; v7.1'de Ollama +
  `nomic-embed-text`'e geçildi.
- Bilinen sınırlar: 3B model yanıt biçimine her zaman uymaz; ölçüm koleksiyonu geliştirme setidir.

### Önceki sürüm — v6 rapor katmanı (27 Ekim 2026)

- **78 otomatik test geçti.** İki ajan, Streamlit arayüzü, yerel Qwen 3B ve 7B ayar
  desteği korundu; yeni ağır bağımlılık eklenmedi.
- Önceki katı CWE+satır oranı **1/20 (%5)** idi. Son taze Qwen ölçümünde
  **16/20 (%80) aday**, **14/20 (%70) ajan destekli** eşleşti; katı FP **4** oldu.
- Tür ailesi+satır ölçütünde taze çalışmada **18/20 aday**, **16/20 ajan destekli**
  bulgu vardı. Desteklenen tür+satır bulgularında FP **0**; belirsiz adaylarda **2 FP** vardı.
- İlk turda kaydedilen gerçek işlem adayının ikinci turdaki belirsizlikle
  kaybolmasını önleyen son düzeltme, **aynı 40 gerçek Qwen kaydı üzerinde** yeniden
  yürütüldü. Bu yeni bir Qwen çağrısı değildir; `mode` açıkça replay olarak kaydedildi.
  Modelin ham yanıtları ve desteklenen bulgu sayısı değişmedi.
- Son raporda katı aday oranı **18/20 (%90)**, tür+satır aday oranı **20/20 (%100)**;
  ajan destekli tür+satır oranı **16/20 (%80)** olarak kaldı. **100% aday yakalama,
  100% doğrulama veya görülmemiş kodlarda başarı iddiası değildir.**
- Katı ölçütteki iki CWE farkı, doğru satırda raporlanan Code Injection'ın merkezi
  CWE-94 ile korunmuş CWE-95 manifest etiketinin farkıdır. Manifest değiştirilmedi.
- Ajanlar arasında yedi beklenen bulguda en az bir tur ret çelişkisi görüldü.
  Üçü sonraki turda desteklendi; dördü yalnızca belirsiz aday olarak korundu.
- Tam doğrulanmayan riskler: iki Path Traversal ve iki güvenlik amaçlı rastgelelik
  örneği. Belirsiz yanlış adaylar: `case_028.py` (zar) ve `case_029.py` (ek Path Traversal).
  Ayrıca kaynak işlem dayanağı eşleşmeyen genel iddialar ayrı bölümde saklanır.
- [Son karşılaştırma](evaluation_results/final-v6-comparison.md),
  [son rapor](evaluation_results/qwen3b-final-v6.md),
  [taze gerçek Qwen ölçümü](evaluation_results/qwen3b-grounded-v5.md),
  [ilk hata sınıflaması](evaluation_results/failure-audit.md) ve
  [bütünlük kontrolü](evaluation_results/integrity-check.json) ayrı dosyalardadır.
- Gerçek holdout, bağımsız dış benchmark, büyük dosyalarda model doğruluğu ve
  7B modeli ölçülmedi. Kaynak eşleştirmesi, tam veri akışı veya istismar ispatı değildir.

Son deterministik katmanı yeniden yürütmek için yeni çıktı adı seçin:

```powershell
.\.venv\Scripts\python.exe replay_finalization.py --input evaluation_results/qwen3b-grounded-v5.json --output evaluation_results/replayed-new.json
.\.venv\Scripts\python.exe compare_evaluations.py --after evaluation_results/replayed-new.json --output evaluation_results/replayed-comparison-new.json
```

### Ara aday tabanlı sürüm v3 — gerçek ölçüm (27 Ekim 2026)

- **68 otomatik test geçti.** Önceki testlerin kapsamı korundu.
- Aynı 40 dosya ve aynı manifestle, katı CWE+satır **aday yakalama** oranı
  **%5 (1/20) → %90 (18/20)**; katı yanlış pozitif **4 → 7** oldu.
- Ek tür+satır ölçütünde 20/20 aday eşleşti, 5 yanlış pozitif kaldı. Katı ölçütteki
  iki FN ve iki FP, merkezi CWE-94 ile korunmuş CWE-95 etiketlerinin farkından gelir;
  kaynakta doğru Code Injection satırları bulunmuştu. Eski puan veya manifest değiştirilmedi.
- **Ajan destekli tespit: 0/20.** Yeni sonuçtaki adaylar `Yetersiz kanıt` durumundadır.
  Bu nedenle %90/%100 değerleri doğrulanmış güvenlik başarısı değildir. Belirsiz
  adayları kaybetmemek, otomatik doğrulama anlamına gelmez.
- Doğrulayıcının 20 doğru tür+konum adayı için ham ret kararı, dayanaksız koruma
  iddiası nedeniyle belirsiz aday olarak korundu; nihai tür metriğinde kayıp 0.
- 20 güvenli dosyanın 3'ünde yanlış aday raporlandı (%15 dosya yanlış alarm oranı).
  Kodun kaynak kanıtı eşleştiğinde bile risk yorumunun yanlış olabileceği görüldü.
- Eski raporların hash'leri, 40 kaynak dosyanın SHA-256 değerleri ve beklentiler
  kontrol edildi; hepsi değişmeden kaldı. 40/40 analiz tamamlandı.
- [Önceki hataların sınıflaması](evaluation_results/failure-audit.md),
  [önce/sonra karşılaştırması](evaluation_results/ast-v3-comparison.md) ve
  [yeni tam ölçüm](evaluation_results/qwen3b-ast-v3.md) ayrı dosyalardadır.
- Gerçek holdout/bağımsız benchmark, büyük dosyada model doğruluğu ve 7B modeli
  ölçülmedi. Bu küçük geliştirme koleksiyonundan bilinmeyen kod başarısı çıkarılamaz.

### Önceki güçlendirilmiş sürüm kontrolleri (27 Ekim 2026)

- **51 otomatik test geçti.** Mevcut testlerin kapsamı korundu; AST, parça kapsamı,
  kanıt eşleşmesi, kısmi hata, arayüz ve ölçüm doğruluğu testleri eklendi.
- Gerçek Qwen 3B ile ilk 40 dosyalık ölçüm: 20 beklenen açıktan **1 TP / 19 FN**,
  **4 FP**; 39/40 dosya tamamlandı. Tespit oranı %5'tir (CWE+satır ölçütü).
- Korunan üç eski örnekte iki beklenen açık eşleşmedi. Son sunum/eşleştirme
  düzeltmesi sonrası seçilmiş sekiz dosyada dört beklenen açık eşleşmedi;
  yanlış pozitif yoktu. Bu son aşamada 40 dosyanın tamamı yeniden ölçülmedi.
- **Uygulama altyapısının testleri geçse de 3B modelinin mevcut tespit başarısı
  güvenilir kabul edilemez.** Gerçek model sonuçları birim testlerinden ayrıdır.
- Büyük dosya parçalama sahte yanıtlı testlerle kontrol edildi; gerçek modelle
  büyük dosya başarısı, hocanın henüz sağlanmayan dosyaları ve dış benchmark ölçülmedi.
- Ayrıntılı aşamalar, bulunan/kaçırılan açıklar ve yanlış alarmlar:
  [Ölçüm raporları](evaluation_results/README.md).

### İlk sürüm kontrolleri (27 Ekim 2026)

- Proje içindeki `.venv` ortamı Python 3.12 ile hazırlandı, Streamlit kuruldu.
- 21 otomatik test geçti; arayüz testleri Streamlit kurulu değilse atlanır.
- Yerel Streamlit sunucusu başlatıldı ve HTTP 200 yanıtı alındı.
- Önceden kurulu `qwen2.5-coder:3b` ile üç örnek dosya statik olarak analiz edildi.
  Güvenli örnekte bulgu yoktu; SQL ve komut enjeksiyonu örneklerinde aday bulgular
  ve koşullu yeniden inceleme üretildi. Doğrulayıcı sonuçları şüpheli işaretledi.
- Modelin bazı satır ve düzeltme önerileri hatalı olabildi. Bu deneme tespit
  doğruluğuna ilişkin bir başarı ölçümü değildir; öneriler elle kontrol edilmelidir.
  Talimat değişiklikleriyle yapılan ek denemelerde açık içeren örneklerin
  kaçırıldığı da görüldü; 3B model sonuçları kesin kabul edilmemelidir.
- Model indirilmedi; commit veya push yapılmadı.

## Bilinen sınırlılıklar

- Yalnızca tek Python dosyası; 256 KB/8000 satır ve bağlam/parça sınırları geçerlidir.
- Küçük yerel model yanlış pozitif/negatif üretebilir. İki ajan aynı modeli
  kullandığından benzer hatalar yapabilir; insan incelemesinin yerini almaz.
- JSON şeması desteği olan bir Ollama sürümü gerekir. Donanım/bellek yetersizliği
  veya 180 saniyelik istek süresi aşımı hata üretebilir.
- Model bağlamı 16384 token olarak istenir. Eski genel çağrı üst sınırı 3072 token'dır;
  kesilmiş yanıt hata olarak raporlanır.
- AST incelemesi ağır bir statik analiz motoru değildir; alias gölgeleme, çalışma
  zamanında oluşturulan kod, tam taint analizi ve dinamik çağrılar çözülemez.
  Sabit bir AST dikkat noktası kendi başına güvenlik bulgusu değildir.
- Yerel isim/atama/tek dönüşlü yardımcı fonksiyon çözümlemesi sınırlıdır; dallanma,
  döngüler, alias gölgeleme, dinamik çağrı ve çok dosyalı akış için ispat üretmez.
  Modelin koruma iddiası çözülemiyorsa aday belirsiz kalabilir; yanlış alarm artabilir.
- Risk ve düzeltmeler merkezi genel şablonlardır; bağlama özgü güvenli bir yama
  üretildiği anlamına gelmez. Model gerekçeleri bazen İngilizce dönebilir.
- Kaynak kanıtının eşleşmesi alıntının gerçekten var olduğunu doğrular; açık
  mantığının veya önerilen düzeltmenin doğru olduğunu doğrulamaz.
- AST işlem eşleştirmesi kapsam dışı alias, özel API veya dinamik çağrılarda
  gerçek bir genel bulguyu da ayrı inceleme bölümüne alabilir. Bu bölüm güvenli
  kod kararı değildir; insan incelemesi gerekir. Görülen guard çağrıları da tam
  kontrol/veri akışı ispatı değildir.
- Dinamik çalışma, bağımlılık analizi, çok dosyalı veri akışı ve gerçek istismar
  doğrulaması kapsam dışındadır. Hiçbir örnek kod analiz sırasında çalıştırılmaz.
- Hazırlanan yerel koleksiyonun etiketleri sınırlı varsayımlara dayanır; dışarıdan
  bağımsız bir Python benchmark'ı bu geliştirme sırasında indirilmedi veya ölçülmedi.
