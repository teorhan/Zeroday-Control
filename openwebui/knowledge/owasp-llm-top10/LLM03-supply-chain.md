# OWASP LLM03:2025 — Supply Chain (Tedarik Zinciri)

Anahtar kelimeler: LLM03, supply chain, tedarik zinciri, model digest, manifest, sha256, ollama pull, GGUF, LoRA, Hugging Face, model kartı, bağımlılık sabitleme
Kategori: OWASP Top 10 for LLM Applications 2025

## LLM03 Supply Chain — Tanım

LLM uygulamasının kullandığı modelin, adaptörlerin (LoRA), veri setlerinin, eklentilerin ve yazılım
bağımlılıklarının güvenilmez veya değiştirilmiş olmasıdır. Örnekler: arka kapı eklenmiş bir model dosyası,
aynı ad altında değiştirilen model, pickle tabanlı model dosyasının yüklenirken kod çalıştırması, bakımı
bırakılmış veya zafiyetli Python paketi, güvenilmeyen bir Open WebUI eklentisi.

## LLM03 Supply Chain — Ollama'da model bütünlüğü

`ollama pull` bir modeli OCI uyumlu katmanlar (layer) hâlinde indirir. Önce bir manifest indirilir; manifest
her katmanın SHA-256 özetini (digest) listeler. Her katman indirildikten sonra özeti doğrulanır ("verifying
sha256 digest"); uyuşmazsa kurulum reddedilir. `ollama list` çıktısındaki ID ve `/api/tags` yanıtındaki
`digest` alanı modelin içeriğini tanımlar. Aynı adla farklı içerik gelirse digest değişir.

## LLM03 Supply Chain — Bu projedeki azaltımlar

Zeroday Guard her taramada kullanılan modelin digest değerini rapora yazar; böylece hangi model içeriğiyle
sonuç üretildiği izlenebilir. Uygulama model indirmez. GGUF biçimi pickle değildir. Tek doğrudan Python
bağımlılığı Streamlit'tir; sürüm aralığı sabitlenmiştir. Open WebUI filtresi yalnız Python standart
kütüphanesini kullanır (pydantic Open WebUI'de hazırdır) ve ek paket kurmaz.
