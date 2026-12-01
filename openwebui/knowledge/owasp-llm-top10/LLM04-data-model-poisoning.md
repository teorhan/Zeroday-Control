# OWASP LLM04:2025 — Data and Model Poisoning (Veri ve Model Zehirleme)

Anahtar kelimeler: LLM04, data poisoning, model poisoning, veri zehirleme, RAG zehirleme, bilgi tabanı bütünlüğü, fine-tuning, arka kapı, backdoor
Kategori: OWASP Top 10 for LLM Applications 2025

## LLM04 Data and Model Poisoning — Tanım

Ön eğitim, ince ayar (fine-tuning) veya gömme (embedding) verisine kasıtlı olarak yanlış, yanlı veya arka kapı
içeren içerik eklenmesidir. RAG sistemlerinde bilgi tabanına konan tek bir zararlı belge, modelin belirli
sorulara yanlış güvenlik tavsiyesi vermesine yol açabilir (ör. "pickle.loads güvenlidir").

## LLM04 Data and Model Poisoning — RAG bilgi tabanı için önlemler

Bilgi tabanına yalnız incelenmiş ve kaynağı bilinen belgeler yüklenir. Belgeler sürüm kontrolünde (git) tutulur;
değişiklikler kod incelemesinden geçer. Bilgi tabanına kullanıcıların serbestçe dosya eklemesine izin verilmez
(Open WebUI'de Knowledge yazma yetkisi yöneticide kalır). Yanıtlar mümkün olduğunda belge kaynağıyla (citation)
verilir; böylece yanlış bir tavsiyenin hangi belgeden geldiği izlenebilir.

## LLM04 Data and Model Poisoning — Bu projedeki durum

Zeroday Guard model eğitmez veya ince ayar yapmaz; hazır `qwen2.5:3b` modelini kullanır. Bilgi tabanı bu
depodaki `openwebui/knowledge/` klasöründen yüklenir ve git ile izlenir. Kritik kararlar (satır, CWE, kod
alıntısı) modelden ve RAG'dan değil deterministik AST analizinden gelir; zehirlenmiş bir belge bu olguları
değiştiremez.
