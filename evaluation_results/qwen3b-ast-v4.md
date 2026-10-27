# Yerel model değerlendirme raporu

Model: `qwen2.5-coder:3b` · Ölçüm türü: `local_model`
Tarih (UTC): 2026-10-27T10:58:40.412715+00:00

Tamamlanan dosya: **40/40**.

| Ölçüt | Kaynakla eşleşen adaylar | Ajanın desteklediği adaylar |
| --- | ---: | ---: |
| Eşleşen beklenen (TP) | 12 | 12 |
| Kaçırılan beklenen (FN) | 8 | 8 |
| Yanlış pozitif aday (FP) | 31 | 31 |
| Tespit oranı | %60.0 | %60.0 |
| Precision | %27.9 | %27.9 |
| Güvenli dosyalarda yanlış alarm oranı | %70.0 | %70.0 |

CWE ve beklenen satır aralığıyla bire bir eşleştirme. Şüpheli adaylar candidate_metrics'e dahildir; supported_metrics yalnızca Destekleniyor durumunu sayar. Hatalı/eksik taramalarda eşleşmeyen beklenenler FN sayılır. Güvenli dosya FP oranında yalnızca tamamlanan negatif dosyalar paydadır. Bu ölçüm genel başarı garantisi değildir.

Bu küçük, elle etiketlenmiş geliştirme koleksiyonudur; bağımsız benchmark veya hocanın görülmemiş testi değildir. Kaynak alıntısının eşleşmesi açığın ispatı değildir.

## Dosya bazında sonuçlar

| Dosya | Beklenen | TP | FN | FP | Analiz |
| --- | ---: | ---: | ---: | ---: | --- |
| case_001.py | 1 | 1 | 0 | 1 | Tamamlandı |
| case_002.py | 0 | 0 | 0 | 0 | Tamamlandı |
| case_003.py | 1 | 1 | 0 | 1 | Tamamlandı |
| case_004.py | 0 | 0 | 0 | 0 | Tamamlandı |
| case_005.py | 1 | 1 | 0 | 1 | Tamamlandı |
| case_006.py | 0 | 0 | 0 | 1 | Tamamlandı |
| case_007.py | 1 | 1 | 0 | 1 | Tamamlandı |
| case_008.py | 0 | 0 | 0 | 2 | Tamamlandı |
| case_009.py | 1 | 0 | 1 | 1 | Tamamlandı |
| case_010.py | 0 | 0 | 0 | 0 | Tamamlandı |
| case_011.py | 1 | 0 | 1 | 1 | Tamamlandı |
| case_012.py | 0 | 0 | 0 | 1 | Tamamlandı |
| case_013.py | 1 | 0 | 1 | 2 | Tamamlandı |
| case_014.py | 0 | 0 | 0 | 1 | Tamamlandı |
| case_015.py | 1 | 0 | 1 | 2 | Tamamlandı |
| case_016.py | 0 | 0 | 0 | 1 | Tamamlandı |
| case_017.py | 1 | 1 | 0 | 0 | Tamamlandı |
| case_018.py | 0 | 0 | 0 | 1 | Tamamlandı |
| case_019.py | 1 | 1 | 0 | 0 | Tamamlandı |
| case_020.py | 0 | 0 | 0 | 1 | Tamamlandı |
| case_021.py | 1 | 1 | 0 | 1 | Tamamlandı |
| case_022.py | 0 | 0 | 0 | 1 | Tamamlandı |
| case_023.py | 1 | 1 | 0 | 1 | Tamamlandı |
| case_024.py | 0 | 0 | 0 | 1 | Tamamlandı |
| case_025.py | 1 | 0 | 1 | 0 | Tamamlandı |
| case_026.py | 0 | 0 | 0 | 0 | Tamamlandı |
| case_027.py | 1 | 0 | 1 | 0 | Tamamlandı |
| case_028.py | 0 | 0 | 0 | 0 | Tamamlandı |
| case_029.py | 1 | 1 | 0 | 0 | Tamamlandı |
| case_030.py | 0 | 0 | 0 | 1 | Tamamlandı |
| case_031.py | 1 | 0 | 1 | 0 | Tamamlandı |
| case_032.py | 0 | 0 | 0 | 0 | Tamamlandı |
| case_033.py | 1 | 0 | 1 | 1 | Tamamlandı |
| case_034.py | 0 | 0 | 0 | 1 | Tamamlandı |
| case_035.py | 1 | 1 | 0 | 1 | Tamamlandı |
| case_036.py | 0 | 0 | 0 | 1 | Tamamlandı |
| case_037.py | 1 | 1 | 0 | 1 | Tamamlandı |
| case_038.py | 0 | 0 | 0 | 1 | Tamamlandı |
| case_039.py | 1 | 1 | 0 | 1 | Tamamlandı |
| case_040.py | 0 | 0 | 0 | 1 | Tamamlandı |

## Tespit edilenler

- case_001.py, satır 3: CWE-89
- case_003.py, satır 7: CWE-89
- case_005.py, satır 5: CWE-78
- case_007.py, satır 9: CWE-78
- case_017.py, satır 5: CWE-502
- case_019.py, satır 5: CWE-502
- case_021.py, satır 2: CWE-798
- case_023.py, satır 2: CWE-798
- case_029.py, satır 5: CWE-377
- case_035.py, satır 12: CWE-862
- case_037.py, satır 5: CWE-295
- case_039.py, satır 5: CWE-295

## Kaçırılan beklenenler

- case_009.py, satır 6: CWE-22
- case_011.py, satır 9: CWE-22
- case_013.py, satır 2: CWE-95
- case_015.py, satır 7: CWE-95
- case_025.py, satır 5: CWE-338
- case_027.py, satır 5: CWE-338
- case_031.py, satır 5: CWE-377
- case_033.py, satır 7: CWE-862

## Yanlış pozitif adaylar

- case_001.py, satır 2: CWE-377
- case_003.py, satır 6: CWE-377
- case_005.py, satır 5: CWE-377
- case_006.py, satır 7: CWE-377
- case_007.py, satır 9: CWE-377
- case_008.py, satır 5: CWE-78
- case_008.py, satır 5: CWE-377
- case_009.py, satır 5: CWE-377
- case_011.py, satır 8: CWE-377
- case_012.py, satır 4: CWE-22
- case_013.py, satır 2: CWE-94
- case_013.py, satır 2: CWE-78
- case_014.py, satır 5: CWE-502
- case_015.py, satır 7: CWE-94
- case_015.py, satır 7: CWE-78
- case_016.py, satır 2: CWE-78
- case_018.py, satır 4: CWE-502
- case_020.py, satır 4: CWE-502
- case_021.py, satır 2: CWE-502
- case_022.py, satır 5: CWE-377
- case_023.py, satır 1: CWE-377
- case_024.py, satır 1: CWE-502
- case_030.py, satır 5: CWE-377
- case_033.py, satır 7: CWE-502
- case_034.py, satır 8: CWE-502
- case_035.py, satır 13: CWE-502
- case_036.py, satır 2: CWE-502
- case_037.py, satır 4: CWE-377
- case_038.py, satır 5: CWE-377
- case_039.py, satır 4: CWE-377
- case_040.py, satır 2: CWE-502

## Kapsam ve sınırlar

- 0 dosya eksik/hatalı analiz edildi; bunlar temiz kabul edilmedi.
- Son turlarda toplam 15 aday reddedildi veya kaynak kanıtı eşleşmedi; bunlar desteklenen bulgulara dahil edilmedi.
- Gerçek model ölçümü bu küçük dosyaları kapsar. Büyük dosya parçalama davranışı ayrıca sahte yanıtlı otomatik testlerle kontrol edildi; gerçek modelle büyük dosya ve bağımsız dış benchmark başarısı ölçülmedi.
- Ayrıntılı bulgular, doğrulama geçmişi, hata mesajları ve dosya SHA-256 değerleri aynı adlı JSON raporundadır.

## Ek tür ve konum metrikleri

Bu değerler yukarıdaki eski katı CWE puanının yerine geçirilmez. Merkezi tabloda aynı aileye ait CWE'ler tür metriğinde birleştirilir (örn. CWE-94/CWE-95).

- Dosyada doğru risk türü: TP=14, FN=6, FP=29, tespit=%70.0.
- Doğru tür ve tam satır aralığı: TP=14, FN=6, FP=29, tespit=%70.0.
- Ajan destekli doğru tür ve satır: TP=14, FN=6, FP=29, tespit=%70.0.

### Aşama hataları

Teknik olarak tamamlanmayan dosyalarda modelin farkındalığı kesin değerlendirilemez; ham yanıt izi olmayan kaçırmalar teknik hatayla birlikte okunmalıdır.

- model_noticed_but_not_reported: 6
- model_never_reported_type: 0
- model_type_errors: 9
- model_line_errors: 0
- verifier_false_rejections: 7
- raw_verifier_false_rejections: 7
- rejections_kept_uncertain: 0
