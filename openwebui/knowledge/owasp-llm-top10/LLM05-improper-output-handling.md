# OWASP LLM05:2025 — Improper Output Handling (Hatalı Çıktı İşleme)

Anahtar kelimeler: LLM05, improper output handling, model çıktısı, XSS, markdown injection, JSON şeması, doğrulama, çıktıyı çalıştırma, eval(model_output)
Kategori: OWASP Top 10 for LLM Applications 2025

## LLM05 Improper Output Handling — Tanım

Model çıktısının doğrulanmadan başka bir bileşene verilmesidir: HTML olarak tarayıcıda gösterilmesi (XSS),
SQL sorgusu veya kabuk komutu olarak çalıştırılması, `eval` edilmesi, dosya yolu olarak kullanılması.
Model çıktısı güvenilmeyen kullanıcı girdisi gibi ele alınmalıdır; çünkü prompt injection ile saldırgan
kontrolünde olabilir.

## LLM05 Improper Output Handling — Python kodunda aranacaklar

`eval(llm_response)`, `subprocess.run(llm_response, shell=True)`, `cursor.execute(llm_sql)`,
`Markup(llm_html)`, `st.markdown(llm_text, unsafe_allow_html=True)` gibi kullanımlar; model çıktısının şema
doğrulaması olmadan JSON olarak ayrıştırılıp alanlarına güvenilmesi.

## LLM05 Improper Output Handling — Bu projedeki azaltımlar

Streamlit arayüzünde model metinleri `st.text` ve `st.code` ile düz metin olarak gösterilir; HTML/Markdown
yorumlanmaz. Model yanıtları Ollama'nın JSON şeması kısıtıyla üretilir ve Python'da tür, enum, satır aralığı
yeniden doğrulanır; geçersiz yanıt hata olarak raporlanır. Modelin önerdiği kod veya düzeltme hiçbir zaman
çalıştırılmaz. Önerilen düzeltmeler "elle kontrol edin" uyarısıyla sunulur.
