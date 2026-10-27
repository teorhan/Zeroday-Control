# Aynı 40 dosyada önce/sonra karşılaştırması

Önce: `qwen3b-corpus.json` · Sonra: `qwen3b-grounded-v5.json`

Kaynak SHA-256 değerleri ve beklenen etiketler bire bir aynı olduğu kontrol edildi.

| Ölçüt | Önce TP/FN/FP | Sonra TP/FN/FP | Önce / sonra oran |
| --- | --- | --- | --- |
| Eski katı CWE+satır | 1/19/4 | 16/4/4 | %5.0 / %80.0 |
| Katı ölçütte ajan destekli | 1/19/4 | 14/6/2 | %5.0 / %70.0 |
| Dosyada doğru tür (satır şartı yok) | 2/18/3 | 18/2/2 | %10.0 / %90.0 |
| Doğru tür ve satır aralığı | 2/18/3 | 18/2/2 | %10.0 / %90.0 |
| Tür+satır, yalnız ajan destekli | 2/18/3 | 16/4/0 | %10.0 / %80.0 |

Aday düzeyi Şüpheli/Yetersiz kanıt durumlarını da kapsar; ajan destekli sütunu ayrıdır. Koruma gerekçesi doğrulanamayan model retleri belirsiz aday olarak korunur; otomatik doğrulanmış açık yapılmaz. Bu durumlar puanı artırsa da kesin başarı olarak sunulmaz.

CWE-94 ve CWE-95 gibi aynı aile kodları yalnız ek tür metriğinde birleştirilir. Eski katı ölçüt, eski kayıtlar ve manifest değiştirilmedi.

## Önce: aşama kayıpları

- Modelin fark edip nihai tür+satır raporuna geçmeyen beklenenler: 6
- Ham risk yanıtında türü belirtilmeyen beklenenler: 12
- Ham doğru türde satır hataları: 2
- Beklenen konumda yanlış tür iddiaları: 4
- En az bir turda doğru tür+konum+kanıta rağmen uygulanan retler: 0
- Ham doğrulayıcıda doğru tür+konum+kanıta rağmen retler: 0
- Kaynak olgusu kontrolüyle belirsiz aday olarak korunan retler: 0

## Sonra: aşama kayıpları

- Modelin fark edip nihai tür+satır raporuna geçmeyen beklenenler: 2
- Ham risk yanıtında türü belirtilmeyen beklenenler: 0
- Ham doğru türde satır hataları: 0
- Beklenen konumda yanlış tür iddiaları: 8
- En az bir turda doğru tür+konum+kanıta rağmen uygulanan retler: 7
- Ham doğrulayıcıda doğru tür+konum+kanıta rağmen retler: 7
- Kaynak olgusu kontrolüyle belirsiz aday olarak korunan retler: 0

## Son ölçümde genel olarak kaçırılan beklenenler

- case_011.py: CWE-22 (9–9)
- case_027.py: CWE-338 (5–5)

## Son ölçümde modelin fark edip raporlanmayanları

- case_011.py: CWE-22 (9–9)
- case_027.py: CWE-338 (5–5)

Büyük dosya model başarısı, gerçek holdout dosyaları ve 7B modeli bu ölçümde test edilmedi. Ham kararlar, kaynak kontrolü ve tamamlanma hataları ayrı JSON raporlarında korunur.
