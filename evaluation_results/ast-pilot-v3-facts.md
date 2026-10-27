# Yerel model değerlendirme raporu

Model: `qwen2.5-coder:3b` · Ölçüm türü: `local_model`
Tarih (UTC): 2026-10-27T10:22:22.126566+00:00

Tamamlanan dosya: **4/4**.

| Ölçüt | Kaynakla eşleşen adaylar | Ajanın desteklediği adaylar |
| --- | ---: | ---: |
| Eşleşen beklenen (TP) | 0 | 0 |
| Kaçırılan beklenen (FN) | 2 | 2 |
| Yanlış pozitif aday (FP) | 0 | 0 |
| Tespit oranı | %0.0 | %0.0 |
| Precision | Hesaplanamadı (payda 0) | Hesaplanamadı (payda 0) |
| Güvenli dosyalarda yanlış alarm oranı | %0.0 | %0.0 |

CWE ve beklenen satır aralığıyla bire bir eşleştirme. Şüpheli adaylar candidate_metrics'e dahildir; supported_metrics yalnızca Destekleniyor durumunu sayar. Hatalı/eksik taramalarda eşleşmeyen beklenenler FN sayılır. Güvenli dosya FP oranında yalnızca tamamlanan negatif dosyalar paydadır. Bu ölçüm genel başarı garantisi değildir.

Bu küçük, elle etiketlenmiş geliştirme koleksiyonudur; bağımsız benchmark veya hocanın görülmemiş testi değildir. Kaynak alıntısının eşleşmesi açığın ispatı değildir.

## Dosya bazında sonuçlar

| Dosya | Beklenen | TP | FN | FP | Analiz |
| --- | ---: | ---: | ---: | ---: | --- |
| case_001.py | 1 | 0 | 1 | 0 | Tamamlandı |
| case_002.py | 0 | 0 | 0 | 0 | Tamamlandı |
| case_003.py | 1 | 0 | 1 | 0 | Tamamlandı |
| case_004.py | 0 | 0 | 0 | 0 | Tamamlandı |

## Tespit edilenler

Bu ölçümde yok.

## Kaçırılan beklenenler

- case_001.py, satır 2: CWE-89
- case_003.py, satır 6: CWE-89

## Yanlış pozitif adaylar

Bu ölçümde yok.

## Kapsam ve sınırlar

- 0 dosya eksik/hatalı analiz edildi; bunlar temiz kabul edilmedi.
- Son turlarda toplam 4 aday reddedildi veya kaynak kanıtı eşleşmedi; bunlar desteklenen bulgulara dahil edilmedi.
- Gerçek model ölçümü bu küçük dosyaları kapsar. Büyük dosya parçalama davranışı ayrıca sahte yanıtlı otomatik testlerle kontrol edildi; gerçek modelle büyük dosya ve bağımsız dış benchmark başarısı ölçülmedi.
- Ayrıntılı bulgular, doğrulama geçmişi, hata mesajları ve dosya SHA-256 değerleri aynı adlı JSON raporundadır.

## Ek tür ve konum metrikleri

Bu değerler yukarıdaki eski katı CWE puanının yerine geçirilmez. Merkezi tabloda aynı aileye ait CWE'ler tür metriğinde birleştirilir (örn. CWE-94/CWE-95).

- Dosyada doğru risk türü: TP=0, FN=2, FP=0, tespit=%0.0.
- Doğru tür ve tam satır aralığı: TP=0, FN=2, FP=0, tespit=%0.0.
- Ajan destekli doğru tür ve satır: TP=0, FN=2, FP=0, tespit=%0.0.

### Aşama hataları

Teknik olarak tamamlanmayan dosyalarda modelin farkındalığı kesin değerlendirilemez; ham yanıt izi olmayan kaçırmalar teknik hatayla birlikte okunmalıdır.

- model_noticed_but_not_reported: 2
- model_never_reported_type: 0
- model_type_errors: 2
- model_line_errors: 0
- verifier_false_rejections: 2
