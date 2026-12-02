# Zeroday Guard — Ollama + RAG ile Çevrimdışı Python Güvenlik İncelemesi

Python kodunu **çalıştırmadan** inceleyen, CPU'da çalışan yerel bir güvenlik asistanı. Üç parçadan oluşur:
`qwen2.5:3b` dil modeli (Ollama), OWASP/CWE tabanlı bir RAG bilgi tabanı (`nomic-embed-text` ile gömülür)
ve kodu `ast.parse` ile tarayıp satır, CWE ve OWASP olgularını modele veren bir AST ön analizi.

## Grup bilgileri

| | |
| --- | --- |
| Ders | Secure Coding — Gazi Üniversitesi, 2026–2027 Güz |
| Grup No | Grup 2 |
| Lisans | [MIT](LICENSE) |

| Ad Soyad | Öğrenci No |
| --- | --- | 
| Bedirhan Yigit | 22118080025 |
| Taha Emre Orhan | 22118080051 |
| Mehmet Mete Köksal | 24118080026  | 

## Teslim

| Dosya | İçerik |
| --- | --- |
| **[rag.zip](rag.zip)** | RAG teslim paketi: 46 belgelik bilgi tabanı, RAG uygulaması (`zeroday_rag.py`), Open WebUI filtresi ve model tanımı, soru setleri, örnekler |
| **[openwebui/TUTORIAL.md](openwebui/TUTORIAL.md)** | Zip içindeki rehber: Ollama ve Ubuntu WSL'de RAG'ın nasıl gömüleceği ve çalıştırılacağı (how to implement), gerçek örnek çıktılar, Open WebUI kurulumu |

Gereken modeller: `qwen2.5:3b` (1.9 GB) ve `nomic-embed-text` (274 MB). Kod-özel (coder) veya büyük model
kullanılmaz; GPU gerekmez.

## Hızlı başlangıç (Ubuntu / WSL)

```bash
ollama pull qwen2.5:3b && ollama pull nomic-embed-text
unzip rag.zip && cd rag
python3 zeroday_rag.py index                                   # bilgi tabanını Ollama ile göm
python3 zeroday_rag.py ask "pickle.loads neden tehlikelidir?"  # RAG ile soru-cevap
python3 zeroday_rag.py review examples/sql_injection.py        # AST + RAG ile kod incelemesi
```

Open WebUI (Docker) kurulumu için: [TUTORIAL.md › 6](openwebui/TUTORIAL.md#6-aynı-ragı-open-webuide-kullanma-docker).

## Nasıl çalışır?

```
 soru ──► eş anlamlı genişletme ──► nomic-embed-text (Ollama) ──► kosinüs ─┐
     └──► Türkçe BM25 ──────────────────────────────────────────────────────┴► ağırlıklı RRF ──► ilk 3 bölüm ─┐
 kod  ──► ast.parse (çalıştırılmaz) ──► 17 kategori aday ──► CWE kartı + LLM01 / gizli değer kontrolü ───────┤
                                                                                                           ▼
                                                    qwen2.5:3b (CPU) ──► Risk / Güvenli / Belirsiz + düzeltme + kaynak
```

Ayrıntılı akış şemaları: [docs/mimari-akis.md](docs/mimari-akis.md). Etkileşimli bağımlılık grafiği:
[graphify-out/graph.html](graphify-out/graph.html).

## Sonuçlar

| Ölçüm | Sonuç |
| --- | --- |
| RAG geri getirme, hybrid (holdout: ayarda kullanılmayan 20 soru) | hit@1 0.75 · hit@3 0.95 · hit@5 1.0 |
| Kod tarama (Streamlit, 40 dosyalık koleksiyon) | 20 açığın 17'si doğru tür ve satırla; güvenli dosyalarda destekli yanlış alarm %0 |
| OWASP LLM Top 10 önlemleri | LLM01 prompt injection tespiti, LLM02 gizli değer maskeleme, LLM03 model digest, LLM05 düz metin çıktı, LLM10 süre/çağrı bütçesi |

Ayrıntılar: [evaluation_results/README.md](evaluation_results/README.md) ve [projebilgisi.md](projebilgisi.md).

## Depo yapısı

| Yol | Açıklama |
| --- | --- |
| `openwebui/knowledge/` | RAG bilgi tabanı (OWASP Top 10, OWASP LLM Top 10 2025, CWE kartları, cheat sheet'ler) |
| `openwebui/cli/zeroday_rag.py` | Bağımsız RAG uygulaması (yalnız Python standart kütüphanesi) |
| `openwebui/functions/zeroday_ast_filter.py` | Open WebUI filtresi (üretilir: `build_openwebui.py`) |
| `openwebui/model/` | Open WebUI model tanımı ve sistem talimatı |
| `taxonomy.py`, `risk_candidates.py`, `source_context.py`, `grounding.py`, `knowledge_retrieval.py` | AST motoru ve geri getirme (filtre ile CLI'nin ortak kaynağı) |
| `app.py`, `pipeline.py`, `analyzer.py`, `verifier.py` | Streamlit iki ajanlı tarayıcı |
| `build_openwebui.py`, `build_rag_zip.py` | Teslim dosyalarını kaynaktan üretir |
| `rag_eval.py`, `owui_e2e.py`, `evaluate.py` | Ölçüm araçları |
| `tests/` | Birim testleri (model gerektirmez) |

## Ek: Streamlit sürümü

Aynı motorun iki ajanlı (Analyzer → Verifier) dosya yükleme arayüzü. Python 3.11 veya üzeri gerekir.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m streamlit run app.py          # http://127.0.0.1:8501
```

Bir `.py` dosyası yükleyip **Analiz Et**'e basın. Örnek olarak `tests/sql_injection_example.py`
kullanılabilir. **Örnek dosyaları doğrudan çalıştırmayın, yalnız uygulamaya yükleyin.**
"Yetersiz kanıt" kesin tespit değildir. Bulgu çıkmaması da kodun güvenli olduğunu garanti etmez.

## Geliştirici komutları

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -p "test_*.py"   # model gerektirmez
.\.venv\Scripts\python.exe build_openwebui.py                              # filtre + model JSON'u yeniden üret
.\.venv\Scripts\python.exe build_rag_zip.py                                # rag.zip'i yeniden üret
.\.venv\Scripts\python.exe openwebui\cli\zeroday_rag.py eval               # RAG geri getirme ölçümü
```

`taxonomy.py`, `grounding.py`, `source_context.py`, `risk_candidates.py`, `knowledge_retrieval.py`,
`openwebui/src/filter_body.py` veya bilgi tabanı değişirse önce `build_openwebui.py`, sonra
`build_rag_zip.py` çalıştırılmalıdır. Testler güncel olmayan dosyaları yakalar.

## Lisans

[MIT](LICENSE) © 2026 Bedirhan Yigit, Taha Emre Orhan, Mehmet Mete Köksal — Zeroday-Control, Grup 2
