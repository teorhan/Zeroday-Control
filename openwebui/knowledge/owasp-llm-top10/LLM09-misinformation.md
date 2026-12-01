# OWASP LLM09:2025 — Misinformation (Yanlış Bilgi / Halüsinasyon)

Anahtar kelimeler: LLM09, misinformation, halüsinasyon, hallucination, uydurma satır, uydurma CWE, uydurma paket, aşırı güven, overreliance, kanıta dayalı yanıt
Kategori: OWASP Top 10 for LLM Applications 2025

## LLM09 Misinformation — Tanım

Modelin inandırıcı görünen ama yanlış bilgi üretmesi ve kullanıcıların buna aşırı güvenmesidir. Güvenlik kod
incelemesinde tipik halüsinasyonlar: kodda olmayan bir satırı alıntılamak, yanlış satır numarası vermek,
yanlış CWE atamak, var olmayan bir kütüphane veya fonksiyon önermek (paket halüsinasyonu saldırganlarca
kaydedilebilir), güvenli kodu açık ilan etmek (yanlış pozitif) veya açığı kaçırıp "kod güvenli" demek (yanlış negatif).

## LLM09 Misinformation — Kod incelemesinde nasıl davranılır

Her bulgu koddaki somut bir ifadeye ve satıra dayandırılır; AST olgularındaki satır ve kod alıntısı kullanılır,
satır numarası tahmin edilmez. Emin olunmayan durumda "belirsiz" denir. "Kod tamamen güvenli" denmez; bunun
yerine "incelenen kalıplarda açık bulunamadı; bu garanti değildir" denir. Önerilen düzeltmeler gerçek, standart
kütüphane veya yaygın paketlerle verilir.

## LLM09 Misinformation — Bu projedeki azaltımlar

Satır, kod alıntısı ve CWE Python AST'den ve merkezi tablodan gelir; modelin alıntısı kaynakla birebir
eşleşmezse reddedilir. İkinci bir doğrulayıcı ajan bulguları bağımsız kontrol eder. Bulgular "olası" olarak
sunulur ve geliştirme koleksiyonunda ölçülen başarı oranları ile sınırlılıklar açıkça raporlanır.
