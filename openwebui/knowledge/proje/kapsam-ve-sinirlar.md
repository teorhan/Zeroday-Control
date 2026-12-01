# Zeroday Guard — Proje Kapsamı, Mimari ve Sınırlılıklar

Anahtar kelimeler: Zeroday Guard nedir, Mini ZeroDay Detector, proje amacı, mimari, Ollama, qwen2.5:3b, Open WebUI, filter, RAG, sınırlılıklar, çevrimdışı, CPU, Gazi Üniversitesi Secure Coding

## Proje nedir

Zeroday Guard (Mini ZeroDay Detector), Gazi Üniversitesi Bilgisayar Mühendisliği Secure Coding dersi için
geliştirilmiş, tamamen yerel ve çevrimdışı çalışan bir Python güvenlik kod inceleme asistanıdır. Kaynak kod
buluta gönderilmez; analiz yerel Ollama üzerindeki küçük genel amaçlı `qwen2.5:3b` modeliyle CPU'da yapılır.
Amaç yeni zero-day keşfetmek değil, bilinen zafiyet sınıflarını (OWASP Top 10, CWE) kanıta dayalı olarak
işaretlemek ve geliştiriciye güvenli düzeltme önermektir.

## Mimari

İki teslim biçimi vardır. (1) Open WebUI: Zeroday Guard modeli = `qwen2.5:3b` + sistem talimatı + bu bilgi
tabanı (RAG) + "Zeroday AST Ön Analizi" filtresi. Filtre kullanıcının gönderdiği Python kodunu çalıştırmadan
`ast.parse` ile tarar, tehlikeli işlemleri satır/CWE/OWASP olgularıyla mesaja ekler; model bu olgular ve
bilgi tabanıyla değerlendirme yazar. (2) Streamlit uygulaması: dosya yükleme, iki ajanlı akış (Security
Analyzer → Security Verifier → gerekirse tek yeniden inceleme), deterministik kanıt eşleştirme ve son dayanak
(grounding) katmanı, JSON/TXT rapor.

## Neden küçük model + RAG + AST

CPU üzerinde 3B parametreli model hızlı çalışır ama satır numarası, CWE ve kod alıntısı uydurabilir. Bu yüzden
kesin olgular (satır, kod, CWE) deterministik AST'den, alan bilgisi (zafiyet tanımı, güvenli örnek, yanlış
alarm ayrımı) RAG bilgi tabanından gelir; model yalnız değerlendirme ve açıklama üretir.

## Sınırlılıklar

Tek dosya ve statik analiz; çalışma zamanı davranışı, çok dosyalı veri akışı ve bağımlılık CVE'leri incelenmez.
AST kalıpları alias gölgeleme, dinamik çağrı ve karmaşık akışlarda eksik kalabilir. Küçük model yanlış pozitif
ve yanlış negatif üretebilir; sonuçlar "olası" bulgudur ve insan incelemesi gerektirir. Geliştirme
koleksiyonundaki ölçümler bilinmeyen kod için başarı garantisi değildir.
