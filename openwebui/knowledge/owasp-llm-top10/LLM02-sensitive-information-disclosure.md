# OWASP LLM02:2025 — Sensitive Information Disclosure (Hassas Bilgi İfşası)

Anahtar kelimeler: LLM02, sensitive information disclosure, hassas bilgi sızıntısı, PII, gizli anahtar, rapor maskeleme, secret masking, eğitim verisi sızıntısı, CWE-532
Kategori: OWASP Top 10 for LLM Applications 2025

## LLM02 Sensitive Information Disclosure — Tanım

LLM uygulamasının kişisel veri, kimlik bilgisi, gizli anahtar, iş sırrı veya sistem bilgisini yanıtlarında,
loglarında veya üçüncü taraf servislere giden isteklerde açığa çıkarmasıdır. Kaynak: eğitim verisine karışmış
gizli bilgi, bağlama konan belgeler, kullanıcıların sohbete yapıştırdığı kod ve yapılandırma.

## LLM02 Sensitive Information Disclosure — Kod incelemesinde nasıl davranılır

Kodda sabit bir parola, API anahtarı veya token bulunduğunda bulgu raporlanır ama değerin TAMAMI yanıtta
tekrar yazılmaz; yalnız ilk iki karakter ve `***` gösterilir (ör. `sk***`). Kullanıcıya anahtarın sızmış
kabul edilip iptal edilmesi (rotate) önerilir.

## LLM02 Sensitive Information Disclosure — Bu projedeki azaltımlar

Kaynak kod yalnız yerel Ollama servisine gönderilir; bulut LLM API'si yoktur ve Ollama adresi localhost /
host.docker.internal ile sınırlıdır. Streamlit raporlarında ve Open WebUI filtresinin modele eklediği AST
olgularında sabit gizli değerler otomatik maskelenir. Yüklenen dosya diske kaydedilmez. İndirilen raporlar yine
de kaynak satırları içerebileceğinden paylaşılırken dikkat edilmelidir.
