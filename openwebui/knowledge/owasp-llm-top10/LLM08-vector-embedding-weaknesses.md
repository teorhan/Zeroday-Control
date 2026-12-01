# OWASP LLM08:2025 — Vector and Embedding Weaknesses (Vektör ve Gömme Zayıflıkları)

Anahtar kelimeler: LLM08, vector database, embedding, gömme, RAG güvenliği, erişim kontrolü, bilgi tabanı izolasyonu, embedding inversion, çok kiracılı, bge-m3, chunk
Kategori: OWASP Top 10 for LLM Applications 2025

## LLM08 Vector and Embedding Weaknesses — Tanım

RAG sistemlerinde vektör veritabanı ve gömme (embedding) süreçlerindeki zayıflıklardır: farklı yetkideki
kullanıcıların belgelerinin aynı vektör deposunda erişim kontrolü olmadan karışması, gömmelerden özgün metnin
geri çıkarılması (embedding inversion), bilgi tabanına zararlı/talimat içeren belge eklenmesi (dolaylı prompt
injection), çelişkili belgelerin modeli yanıltması.

## LLM08 Vector and Embedding Weaknesses — Önlemler

Bilgi tabanlarını yetki seviyesine göre ayır ve izinli erişim uygula; belgeleri yüklemeden önce doğrula;
belgelerdeki talimat benzeri metinleri veri olarak ele al; geri getirme (retrieval) kayıtlarını logla;
belge kaynağını yanıtta göster.

## LLM08 Vector and Embedding Weaknesses — Bu projedeki durum

Zeroday Guard'ın bilgi tabanı yalnız herkese açık güvenlik bilgisi (OWASP, CWE, güvenli kodlama örnekleri)
içerir; kişisel veya gizli veri yoktur. Open WebUI'de bilgi tabanı yalnız Zeroday Guard modeline bağlanır;
model başka bilgi tabanlarında arama yapmaz. Kullanıcının sohbete yapıştırdığı kod bilgi tabanına eklenmez.
Her belge bölümü kendi CWE/OWASP etiketini taşıdığı için geri getirilen parça bağlamsız kalmaz.
