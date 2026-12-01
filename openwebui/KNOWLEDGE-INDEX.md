# Zeroday Guard Bilgi Tabanı — İndeks ve Kategori Haritası (repo belgesi; bilgi tabanına yüklenmez)

Anahtar kelimeler: indeks, kategori, CWE, OWASP Top 10, secure coding, Python güvenlik incelemesi, index, mapping

## Bilgi tabanının amacı

Bu bilgi tabanı, Python kaynak kodunu statik olarak inceleyen Zeroday Guard asistanı için hazırlanmıştır.
Her belge tek bir konuyu anlatır: CWE kartları (cwe/ klasörü) bir zafiyetin nasıl tanınacağını, güvensiz
ve güvenli Python örneklerini ve yanlış alarm durumlarını verir. OWASP Top 10 2021 belgeleri (owasp-top10/)
kategorileri CWE kartlarına bağlar. OWASP LLM Top 10 2025 belgeleri (owasp-llm-top10/) yapay zekâ
asistanının kendi risklerini anlatır. Cheat sheet belgeleri (cheatsheets/) savunma kalıplarını özetler.
Proje belgeleri (proje/) yanıt biçimini ve analiz yöntemini tanımlar.

## Kategori → CWE → OWASP eşlemesi

| Kategori | CWE | OWASP 2021 | Varsayılan risk |
| --- | --- | --- | --- |
| SQL Injection | CWE-89 | A03 Injection | Yüksek |
| Command Injection (OS komut enjeksiyonu) | CWE-78 | A03 Injection | Yüksek |
| Code Injection (eval/exec) | CWE-94 | A03 Injection | Yüksek |
| Server-Side Template Injection (SSTI) | CWE-1336 | A03 Injection | Yüksek |
| Path Traversal ve Zip Slip | CWE-22 | A01 Broken Access Control | Yüksek |
| Eksik erişim kontrolü | CWE-862 | A01 Broken Access Control | Yüksek |
| Zayıf rastgelelik | CWE-338 | A02 Cryptographic Failures | Orta |
| Zayıf kriptografik özet (MD5/SHA-1) | CWE-328 | A02 Cryptographic Failures | Orta |
| TLS doğrulamasının kapatılması | CWE-295 | A02 Cryptographic Failures | Yüksek |
| Güvensiz geçici dosya | CWE-377 | A04 Insecure Design | Orta |
| Debug modu açık | CWE-489 | A05 Security Misconfiguration | Orta |
| XML External Entity (XXE) | CWE-611 | A05 Security Misconfiguration | Yüksek |
| Sabit gizli bilgi (hardcoded secret) | CWE-798 | A07 Identification and Authentication Failures | Yüksek |
| Güvensiz deserialization (pickle, yaml.load) | CWE-502 | A08 Software and Data Integrity Failures | Yüksek |
| JWT imza doğrulamasının atlanması | CWE-347 | A08 Software and Data Integrity Failures | Yüksek |
| Server-Side Request Forgery (SSRF) | CWE-918 | A10 SSRF | Yüksek |

## Belgeler nasıl kullanılır

Kod incelemesinde önce ZERODAY_AST_FACTS bloğundaki adaylara bakılır. Her adayın kategorisi için ilgili
CWE kartı okunur: "Nasıl tanınır" bölümü riski, "Yanlış alarm" bölümü güvenli durumları ayırt etmeyi
sağlar. Yanıt biçimi Zeroday Guard sistem talimatında (openwebui/model/system-prompt.md) tanımlıdır. Bilgi tabanında olmayan bir
konu için tahmin yürütülmez; "bilgi tabanında bulunamadı" denir ve genel güvenli kodlama ilkesi belirtilir.
