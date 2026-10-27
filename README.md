# Mini ZeroDay Detector — Çalıştırma

Python dosyalarını yerel yapay zekâ ile inceleyen güvenlik analizi uygulaması.

## Gerekenler

- Python 3.11 veya üzeri
- Kurulu ve açık Ollama uygulaması
- Ollama'da önceden kurulmuş `qwen2.5-coder:3b` modeli

Mevcut modelin yeniden indirilmesi gerekmez. Uygulama model indirmez.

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

Projenin yapısı, test sonuçları ve teknik ayrıntılar: [projebilgisi.md](projebilgisi.md).
