# Mini ZeroDay Detector (Zeroday Guard) — Çalıştırma

Python dosyalarını yerel yapay zekâ ile inceleyen güvenlik analizi uygulaması.

> **Ders teslimi (Ollama + Open WebUI + RAG):** kurulum talimatı [openwebui/INSTALL.md](openwebui/INSTALL.md).
> Model: `qwen2.5:3b` (genel amaçlı, CPU), gömme: Open WebUI varsayılanı + BM25 hybrid (ek indirme yok), bilgi tabanı: `openwebui/knowledge/` (46 belge) + filtre içi Türkçe uyumlu RAG,
> AST ön analiz filtresi: `openwebui/functions/zeroday_ast_filter.py`. Bu README aynı motorun
> Streamlit sürümünü anlatır.

## Gerekenler

- Python 3.11 veya üzeri
- Kurulu ve açık Ollama uygulaması
- Ollama'da önceden kurulmuş `qwen2.5:3b` modeli (`ollama pull qwen2.5:3b`)

Uygulama model indirmez. Farklı bir yerel model için `OLLAMA_MODEL` ortam değişkenini kullan.

## 1. Projeyi aç

VS Code'da proje klasörünü aç. **Terminal → New Terminal** seç.
Komutları `app.py` dosyasının bulunduğu klasörde çalıştır.

## 2. İlk kurulum

**Bu bilgisayarda `.venv` hazırsa bu adımı atla.** Başka bir bilgisayarda
ilk kez çalıştırıyorsan:

```powershell
python --version
```

Sürüm 3.11 veya üzeri olmalı. Ardından:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Paketlerin ilk kurulumu internet gerektirebilir. Model ve bağımlılıklar kurulduktan
sonra analiz internet olmadan çalışır.

## 3. Uygulamayı başlat

Ollama'yı aç ve terminalde çalıştır:

```powershell
.\.venv\Scripts\python.exe -m streamlit run app.py
```

Tarayıcıda [http://127.0.0.1:8501](http://127.0.0.1:8501) adresini aç.

## 4. Analiz yap

1. Uygulamaya bir `.py` dosyası yükle.
2. **Analiz Et** düğmesine bas ve işlemin tamamlanmasını bekle.
3. Bulguları ve doğrulama durumlarını incele; istersen JSON/TXT raporunu indir.

Denemek için `tests/safe_example.py`, `tests/sql_injection_example.py` veya
`tests/command_injection_example.py` dosyasını yükleyebilirsin.
**Örnek dosyaları doğrudan çalıştırma; sadece uygulamaya yükle.**

Sonuçlar olası riskleri gösterir. “Yetersiz kanıt” kesin tespit değildir;
bulgu çıkmaması da kodun tamamen güvenli olduğunu garanti etmez.

## Durdurma ve sık karşılaşılan sorunlar

- **Durdurmak için:** Uygulamanın çalıştığı terminalde **Ctrl+C** kullan.
- **Ollama bağlantı hatası:** Ollama'nın açık ve modelin kurulu olduğunu kontrol et.
- **Port kullanımda:** Açık uygulamayı kullan veya farklı portla başlat:

```powershell
.\.venv\Scripts\python.exe -m streamlit run app.py --server.port 8502
```

Bu durumda adres [http://127.0.0.1:8502](http://127.0.0.1:8502) olur.

## Geliştirici komutları

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -p "test_*.py"   # model gerektirmez
.\.venv\Scripts\python.exe build_openwebui.py                              # filtre + model JSON'u yeniden üret
.\.venv\Scripts\python.exe rag_eval.py --modes bm25                        # RAG geri getirme ölçümü
.\.venv\Scripts\python.exe webui_smoke.py                                  # Open WebUI akışını gerçek modelle dene
```

`taxonomy.py`, `source_context.py`, `risk_candidates.py` veya `openwebui/src/filter_body.py` değişirse
`build_openwebui.py` çalıştırılmalıdır; testler üretilmiş dosyanın güncel olmadığını yakalar.

Projenin yapısı, test sonuçları ve teknik ayrıntılar: [projebilgisi.md](projebilgisi.md).
