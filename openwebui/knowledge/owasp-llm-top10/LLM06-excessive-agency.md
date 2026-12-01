# OWASP LLM06:2025 — Excessive Agency (Aşırı Yetki / Özerklik)

Anahtar kelimeler: LLM06, excessive agency, aşırı yetki, tool calling, function calling, ajan, en az yetki, least privilege, insan onayı, human in the loop
Kategori: OWASP Top 10 for LLM Applications 2025

## LLM06 Excessive Agency — Tanım

LLM tabanlı bir ajana gereğinden fazla işlev (araç), izin veya özerklik verilmesidir. Model hatalı veya
manipüle edilmiş bir çıktı ürettiğinde bu yetkiler zarara dönüşür: e-posta gönderme, dosya silme, veritabanına
yazma, kod çalıştırma, para transferi. Üç alt neden: aşırı işlevsellik (gereksiz araçlar), aşırı izin (aracın
geniş yetkili hesapla çalışması), aşırı özerklik (insan onayı olmadan yüksek etkili eylem).

## LLM06 Excessive Agency — Önlemler

Ajana yalnız gereken en dar araçları ver; araçları en az yetkili kimlikle çalıştır; yüksek etkili eylemlerde
insan onayı iste; araç girdilerini doğrula; ajan eylemlerini logla ve hız sınırı uygula.

## LLM06 Excessive Agency — Bu projedeki durum

Zeroday Guard'daki iki ajan (Security Analyzer ve Security Verifier) yalnız JSON karar üretir; araç çağırma,
dosya yazma, ağ erişimi veya kod çalıştırma yetkileri yoktur. Open WebUI tarafında AST analizi model tarafından
çağrılan bir araç (tool) değil, her mesajda deterministik çalışan bir filtredir; model filtreyi farklı
argümanlarla tetikleyemez. Filtre yalnız `ast.parse` kullanır, kodu çalıştırmaz.
