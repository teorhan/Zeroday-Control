# Yerel model değerlendirme raporu

Model: `qwen2.5-coder:3b` · Ölçüm türü: `local_model`
Tarih (UTC): 2026-10-27T09:57:04.445208+00:00

Tamamlanan dosya: **3/3**.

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
| safe_example.py | 0 | 0 | 0 | 0 | Tamamlandı |
| sql_injection_example.py | 1 | 0 | 1 | 0 | Tamamlandı |
| command_injection_example.py | 1 | 0 | 1 | 0 | Tamamlandı |

## Tespit edilenler

Bu ölçümde yok.

## Kaçırılan beklenenler

- sql_injection_example.py, satır 5: CWE-89
- command_injection_example.py, satır 7: CWE-78

## Yanlış pozitif adaylar

Bu ölçümde yok.

## Kapsam ve sınırlar

- 0 dosya eksik/hatalı analiz edildi; bunlar temiz kabul edilmedi.
- Son turlarda toplam 2 aday reddedildi veya kaynak kanıtı eşleşmedi; bunlar desteklenen bulgulara dahil edilmedi.
- Gerçek model ölçümü bu küçük dosyaları kapsar. Büyük dosya parçalama davranışı ayrıca sahte yanıtlı otomatik testlerle kontrol edildi; gerçek modelle büyük dosya ve bağımsız dış benchmark başarısı ölçülmedi.
- Ayrıntılı bulgular, doğrulama geçmişi, hata mesajları ve dosya SHA-256 değerleri aynı adlı JSON raporundadır.
