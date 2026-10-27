# Önceden görülmemiş kodlar

Hocanın veya başka bir kişinin sağladığı `.py` dosyalarını bu klasöre koyun.
Dosyalar yalnızca metin olarak okunur; import edilmez veya çalıştırılmaz.
Kişisel kaynak dosyaları ve gerçek beklenti manifesti Git'e dahil edilmez.

Etiketler biliniyorsa `manifest.template.json` dosyasını `manifest.json` adıyla
kopyalayın ve `cases` listesine her dosya için bir kayıt ekleyin:

```json
{
  "file": "ornek.py",
  "expected": [
    {"cwe": "CWE-89", "start_line": 12, "end_line": 14}
  ]
}
```

Güvenli bir dosyada `expected: []` kullanın. Beklentileri ayrı bir kişi belirlesin;
ajan talimatlarını bu dosyalara bakarak ayarlamayın. Beklentiler bilinmiyorsa
arayüzde analiz yapılabilir ancak tespit oranı hesaplanamaz; boş expected yazarak
bilinmeyen dosyayı güvenli kabul etmeyin.

Proje kökünden:

```powershell
.\.venv\Scripts\python.exe evaluate.py --manifest tests/holdout/manifest.json --output evaluation_results/holdout.json
```

Test koleksiyonu otomatik indirilmez. Yerel harici bir Python koleksiyonu için aynı
manifest biçimini oluşturup `--root "C:\yerel\koleksiyon"` kullanabilirsiniz.
Her benchmark'ın etiket biçimi farklı olabilir; dönüştürme ve etiket doğruluğu
elle kontrol edilmelidir.
