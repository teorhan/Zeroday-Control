# OWASP LLM07:2025 — System Prompt Leakage (Sistem Talimatı Sızıntısı)

Anahtar kelimeler: LLM07, system prompt leakage, sistem talimatı sızıntısı, gizli talimat, prompt'ta parola, yetki kuralları prompt'ta
Kategori: OWASP Top 10 for LLM Applications 2025

## LLM07 System Prompt Leakage — Tanım

Sistem talimatının (system prompt) kullanıcı tarafından elde edilebilmesi ve bu talimatta güvenlik için
gizli kalması gereken bilgilerin bulunmasıdır. Asıl risk talimatın görünmesi değil, talimatın GÜVENLİK
KONTROLÜ olarak kullanılmasıdır: API anahtarı, veritabanı adresi, "admin kullanıcılara şunu göster" gibi yetki
kuralları sistem talimatına yazılmamalıdır. Sistem talimatı sızdırılabilir varsayılmalıdır.

## LLM07 System Prompt Leakage — Önlemler

Kimlik bilgilerini ve bağlantı bilgilerini sistem talimatına koyma; yetki ve erişim kontrollerini modelin
dışında, deterministik kodda uygula; talimata yalnız davranış ve biçim kuralları yaz; hassas işlem kararlarını
modele bırakma.

## LLM07 System Prompt Leakage — Bu projedeki durum

Zeroday Guard'ın sistem talimatı yalnız inceleme yöntemi ve yanıt biçimini içerir; gizli bilgi, anahtar veya
yetki kuralı içermez ve depoda açık olarak durur. Kullanıcı talimatı isterse gösterilmesinde güvenlik sakıncası
yoktur. Kritik kontroller (yerel Ollama adresi kısıtı, maskeleme, bütçe) Python kodunda uygulanır.
