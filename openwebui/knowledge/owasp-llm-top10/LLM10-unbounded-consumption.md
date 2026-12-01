# OWASP LLM10:2025 — Unbounded Consumption (Sınırsız Kaynak Tüketimi)

Anahtar kelimeler: LLM10, unbounded consumption, kaynak tüketimi, DoS, denial of wallet, bağlam sınırı, token sınırı, zaman aşımı, rate limit, CPU
Kategori: OWASP Top 10 for LLM Applications 2025

## LLM10 Unbounded Consumption — Tanım

Bir LLM uygulamasının kullanıcıların sınırsız sayıda veya çok büyük istek göndermesine izin vermesidir: hizmet
dışı bırakma (DoS), bulut maliyetinin şişirilmesi (denial of wallet), modelin çıktılarıyla kopyalanması (model
extraction). Uzun bağlam, çok sayıda paralel istek ve sonsuz ajan döngüleri tipik nedenlerdir. CPU üzerinde
çalışan yerel modellerde tek bir büyük istek bile sistemi dakikalarca meşgul edebilir.

## LLM10 Unbounded Consumption — Önlemler

Girdi boyutu sınırı; istek başına zaman aşımı; kullanıcı başına hız sınırı; toplam token ve çağrı bütçesi;
ajan döngülerinde en fazla tekrar sayısı; kuyruk ve eşzamanlılık sınırı; izleme ve uyarı.

## LLM10 Unbounded Consumption — Bu projedeki azaltımlar

Streamlit tarayıcısında dosya en fazla 256 KB / 8000 satır, 128 parça, parça başına 32 AST adayı ile
sınırlıdır. Her model isteği 180 sn zaman aşımına, her tarama toplam süre (varsayılan 1800 sn) ve model çağrısı
(varsayılan 400) bütçesine tabidir; bütçe dolarsa kalan parçalar "analiz edilmedi" olarak raporlanır, sonuç
güvenli sayılmaz. Her parça için en fazla bir yeniden inceleme yapılır. Open WebUI filtresi 64 KB üzerindeki
kodu analiz etmez ve modele en fazla 15 aday gönderir. Aşırı iç içe ifadeler ayrıştırıcıyı çökertmeden
kontrollü hatayla reddedilir.
