# Yerel model değerlendirme raporu

Model: `qwen2.5-coder:3b` · Ölçüm türü: `local_model`
Tarih (UTC): 2026-10-27T09:56:07.385864+00:00

Tamamlanan dosya: **39/40**.

| Ölçüt | Kaynakla eşleşen adaylar | Ajanın desteklediği adaylar |
| --- | ---: | ---: |
| Eşleşen beklenen (TP) | 1 | 1 |
| Kaçırılan beklenen (FN) | 19 | 19 |
| Yanlış pozitif aday (FP) | 4 | 4 |
| Tespit oranı | %5.0 | %5.0 |
| Precision | %20.0 | %20.0 |
| Güvenli dosyalarda yanlış alarm oranı | %5.0 | %5.0 |

CWE ve beklenen satır aralığıyla bire bir eşleştirme. Şüpheli adaylar candidate_metrics'e dahildir; supported_metrics yalnızca Destekleniyor durumunu sayar. Hatalı/eksik taramalarda eşleşmeyen beklenenler FN sayılır. Güvenli dosya FP oranında yalnızca tamamlanan negatif dosyalar paydadır. Bu ölçüm genel başarı garantisi değildir.

Bu küçük, elle etiketlenmiş geliştirme koleksiyonudur; bağımsız benchmark veya hocanın görülmemiş testi değildir. Kaynak alıntısının eşleşmesi açığın ispatı değildir.

## Dosya bazında sonuçlar

| Dosya | Beklenen | TP | FN | FP | Analiz |
| --- | ---: | ---: | ---: | ---: | --- |
| case_001.py | 1 | 0 | 1 | 0 | Tamamlandı |
| case_002.py | 0 | 0 | 0 | 0 | Tamamlandı |
| case_003.py | 1 | 0 | 1 | 0 | Tamamlandı |
| case_004.py | 0 | 0 | 0 | 0 | Tamamlandı |
| case_005.py | 1 | 1 | 0 | 0 | Tamamlandı |
| case_006.py | 0 | 0 | 0 | 0 | Tamamlandı |
| case_007.py | 1 | 0 | 1 | 0 | Tamamlandı |
| case_008.py | 0 | 0 | 0 | 0 | Tamamlandı |
| case_009.py | 1 | 0 | 1 | 0 | Tamamlandı |
| case_010.py | 0 | 0 | 0 | 0 | Tamamlandı |
| case_011.py | 1 | 0 | 1 | 0 | Tamamlandı |
| case_012.py | 0 | 0 | 0 | 0 | Tamamlandı |
| case_013.py | 1 | 0 | 1 | 0 | Eksik/hatalı |
| case_014.py | 0 | 0 | 0 | 0 | Tamamlandı |
| case_015.py | 1 | 0 | 1 | 0 | Tamamlandı |
| case_016.py | 0 | 0 | 0 | 0 | Tamamlandı |
| case_017.py | 1 | 0 | 1 | 1 | Tamamlandı |
| case_018.py | 0 | 0 | 0 | 0 | Tamamlandı |
| case_019.py | 1 | 0 | 1 | 0 | Tamamlandı |
| case_020.py | 0 | 0 | 0 | 0 | Tamamlandı |
| case_021.py | 1 | 0 | 1 | 0 | Tamamlandı |
| case_022.py | 0 | 0 | 0 | 0 | Tamamlandı |
| case_023.py | 1 | 0 | 1 | 0 | Tamamlandı |
| case_024.py | 0 | 0 | 0 | 0 | Tamamlandı |
| case_025.py | 1 | 0 | 1 | 0 | Tamamlandı |
| case_026.py | 0 | 0 | 0 | 0 | Tamamlandı |
| case_027.py | 1 | 0 | 1 | 0 | Tamamlandı |
| case_028.py | 0 | 0 | 0 | 0 | Tamamlandı |
| case_029.py | 1 | 0 | 1 | 0 | Tamamlandı |
| case_030.py | 0 | 0 | 0 | 1 | Tamamlandı |
| case_031.py | 1 | 0 | 1 | 2 | Tamamlandı |
| case_032.py | 0 | 0 | 0 | 0 | Tamamlandı |
| case_033.py | 1 | 0 | 1 | 0 | Tamamlandı |
| case_034.py | 0 | 0 | 0 | 0 | Tamamlandı |
| case_035.py | 1 | 0 | 1 | 0 | Tamamlandı |
| case_036.py | 0 | 0 | 0 | 0 | Tamamlandı |
| case_037.py | 1 | 0 | 1 | 0 | Tamamlandı |
| case_038.py | 0 | 0 | 0 | 0 | Tamamlandı |
| case_039.py | 1 | 0 | 1 | 0 | Tamamlandı |
| case_040.py | 0 | 0 | 0 | 0 | Tamamlandı |

## Tespit edilenler

- case_005.py, satır 5: CWE-78

## Kaçırılan beklenenler

- case_001.py, satır 2: CWE-89
- case_003.py, satır 6: CWE-89
- case_007.py, satır 9: CWE-78
- case_009.py, satır 6: CWE-22
- case_011.py, satır 9: CWE-22
- case_013.py, satır 2: CWE-95
- case_015.py, satır 7: CWE-95
- case_017.py, satır 5: CWE-502
- case_019.py, satır 5: CWE-502
- case_021.py, satır 2: CWE-798
- case_023.py, satır 2: CWE-798
- case_025.py, satır 5: CWE-338
- case_027.py, satır 5: CWE-338
- case_029.py, satır 5: CWE-377
- case_031.py, satır 5: CWE-377
- case_033.py, satır 7: CWE-862
- case_035.py, satır 11: CWE-862
- case_037.py, satır 5: CWE-295
- case_039.py, satır 5: CWE-295

## Yanlış pozitif adaylar

- case_017.py, satır 5: CWE-79
- case_030.py, satır 6: CWE-204
- case_031.py, satır 9: CWE-22
- case_031.py, satır 10: CWE-22

## Kapsam ve sınırlar

- 1 dosya eksik/hatalı analiz edildi; bunlar temiz kabul edilmedi.
- Son turlarda toplam 16 aday reddedildi veya kaynak kanıtı eşleşmedi; bunlar desteklenen bulgulara dahil edilmedi.
- Gerçek model ölçümü bu küçük dosyaları kapsar. Büyük dosya parçalama davranışı ayrıca sahte yanıtlı otomatik testlerle kontrol edildi; gerçek modelle büyük dosya ve bağımsız dış benchmark başarısı ölçülmedi.
- Ayrıntılı bulgular, doğrulama geçmişi, hata mesajları ve dosya SHA-256 değerleri aynı adlı JSON raporundadır.
