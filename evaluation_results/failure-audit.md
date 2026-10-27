# Önceki başarısızlıkların incelemesi

Her kaçırılan beklenen açık ve ham yanlış alarm üretilen her güvenli dosya bir olaydır. Turlar birleştirilir; aynı güvenli dosyadaki birden fazla iddia ayrı olay sayılmaz. Birincil sınıflar ayrık, ikincil bayraklar örtüşebilir. Tür, açık adından (belirsizse CWE ailesinden) okunur. İç düşünce veya ispat değil, saklanan yanıtların muhafazakâr sınıflamasıdır. Eski HTTP ham metinleri yoktur; ayrıştırılmış bulgu/tur kayıtları ve hatalar kullanıldı. Yanlış ek tür iddiaları JSON tur geçmişinde korunur; beklenen hatayı ikinci kez saydırmaz.

| Hata sınıfı | 40 dosyalık ölçüm | 3 eski örnek | 8 dosyalık kontrol |
| --- | ---: | ---: | ---: |
| Model güvenlik açığını kaydedilmiş yanıtta belirtmedi / türü yanlış tanıdı | 11 | 1 | 2 |
| Doğru tür, yanlış satır | 2 | 0 | 0 |
| Doğru tür, yanlış biçimlendirilmiş veya uydurulmuş kanıt | 4 | 0 | 2 |
| Doğru tür, yanlış CWE | 1 | 0 | 0 |
| Doğrulayıcı doğru kaynaklı adayı reddetti veya yeniden incelemede kaybettirdi | 0 | 1 | 0 |
| Güvenli dosyada model yanlış alarmı | 10 | 0 | 4 |
| JSON/bağlam/bağlantı gibi teknik hata | 1 | 0 | 0 |

Aşağıda birincil nedenler listelenir. Örtüşen CWE/biçim/satır bayrakları ve ilgili orijinal adaylar failure-audit.json içindedir. Kod alıntısının bozuk olması tek başına bağımsız doğrulama ajanının mantıksal hata yaptığı şeklinde sayılmadı.

## qwen3b-corpus.json

SHA-256: `9733f4e8f919d709290dbfbabcff99939c5cd9162f2ad4f218dc50f4952efea3`

- case_001.py: Model güvenlik açığını kaydedilmiş yanıtta belirtmedi / türü yanlış tanıdı
- case_002.py: Güvenli dosyada model yanlış alarmı
- case_003.py: Doğru tür, yanlış satır
- case_006.py: Güvenli dosyada model yanlış alarmı
- case_007.py: Doğru tür, yanlış biçimlendirilmiş veya uydurulmuş kanıt
- case_008.py: Güvenli dosyada model yanlış alarmı
- case_009.py: Model güvenlik açığını kaydedilmiş yanıtta belirtmedi / türü yanlış tanıdı
- case_011.py: Model güvenlik açığını kaydedilmiş yanıtta belirtmedi / türü yanlış tanıdı
- case_013.py: JSON/bağlam/bağlantı gibi teknik hata
- case_015.py: Model güvenlik açığını kaydedilmiş yanıtta belirtmedi / türü yanlış tanıdı
- case_016.py: Güvenli dosyada model yanlış alarmı
- case_017.py: Doğru tür, yanlış CWE
- case_019.py: Doğru tür, yanlış biçimlendirilmiş veya uydurulmuş kanıt
- case_020.py: Güvenli dosyada model yanlış alarmı
- case_021.py: Doğru tür, yanlış biçimlendirilmiş veya uydurulmuş kanıt
- case_022.py: Güvenli dosyada model yanlış alarmı
- case_023.py: Model güvenlik açığını kaydedilmiş yanıtta belirtmedi / türü yanlış tanıdı
- case_024.py: Güvenli dosyada model yanlış alarmı
- case_025.py: Model güvenlik açığını kaydedilmiş yanıtta belirtmedi / türü yanlış tanıdı
- case_027.py: Doğru tür, yanlış biçimlendirilmiş veya uydurulmuş kanıt
- case_029.py: Model güvenlik açığını kaydedilmiş yanıtta belirtmedi / türü yanlış tanıdı
- case_030.py: Güvenli dosyada model yanlış alarmı
- case_031.py: Model güvenlik açığını kaydedilmiş yanıtta belirtmedi / türü yanlış tanıdı
- case_033.py: Model güvenlik açığını kaydedilmiş yanıtta belirtmedi / türü yanlış tanıdı
- case_034.py: Güvenli dosyada model yanlış alarmı
- case_035.py: Doğru tür, yanlış satır
- case_037.py: Model güvenlik açığını kaydedilmiş yanıtta belirtmedi / türü yanlış tanıdı
- case_038.py: Güvenli dosyada model yanlış alarmı
- case_039.py: Model güvenlik açığını kaydedilmiş yanıtta belirtmedi / türü yanlış tanıdı
## qwen3b-legacy.json

SHA-256: `e063872b172f7e7b8b2d68a013a75c45fe2577a88b7421e99c5493ff13cd0058`

- sql_injection_example.py: Doğrulayıcı doğru kaynaklı adayı reddetti veya yeniden incelemede kaybettirdi
- command_injection_example.py: Model güvenlik açığını kaydedilmiş yanıtta belirtmedi / türü yanlış tanıdı
## qwen3b-recheck.json

SHA-256: `b936b9743d6c32847c646d1ad26b35747e91ad592b46c5d8a26e750dbbcec6dc`

- case_001.py: Doğru tür, yanlış biçimlendirilmiş veya uydurulmuş kanıt
- case_002.py: Güvenli dosyada model yanlış alarmı
- case_005.py: Model güvenlik açığını kaydedilmiş yanıtta belirtmedi / türü yanlış tanıdı
- case_006.py: Güvenli dosyada model yanlış alarmı
- case_013.py: Model güvenlik açığını kaydedilmiş yanıtta belirtmedi / türü yanlış tanıdı
- case_014.py: Güvenli dosyada model yanlış alarmı
- case_017.py: Doğru tür, yanlış biçimlendirilmiş veya uydurulmuş kanıt
- case_018.py: Güvenli dosyada model yanlış alarmı
