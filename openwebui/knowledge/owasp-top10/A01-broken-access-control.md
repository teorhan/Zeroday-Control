# OWASP A01:2021 — Broken Access Control (Bozuk Erişim Kontrolü)

Anahtar kelimeler: A01, broken access control, erişim kontrolü, yetkilendirme, IDOR, path traversal, zip slip, CORS, force browsing, CWE-22, CWE-862, CWE-639, CWE-284
OWASP 2025 karşılığı: A01:2025 Broken Access Control (SSRF bu kategoriye taşındı)

## A01 Broken Access Control — Tanım

Kullanıcının yetkisi dışındaki veriye veya işleve erişebilmesidir. OWASP 2021 listesinde birinci sıradadır;
test edilen uygulamaların büyük çoğunluğunda bir erişim kontrolü zafiyeti bulunmuştur. Tipik biçimler:
yetki kontrolü olmayan yönetici uç noktası, başka kullanıcının kaydına ID değiştirerek erişim (IDOR),
dosya yolunda `../` ile izinli dizinden çıkma, URL'yi doğrudan yazarak gizli sayfaya erişim, yalnız istemci
tarafında yapılan yetki kontrolü, JWT/çerez değiştirerek rol yükseltme.

## A01 Broken Access Control — Python kodunda aranacaklar

- Hassas Flask/FastAPI/Django uç noktalarında `login_required`, `Depends(get_current_user)`, `permission_required`
  veya satır içi `abort(403)` kontrolü var mı? Bkz. CWE-862 kartı.
- Kayıt ID'si istekten alınıyorsa kaydın oturumdaki kullanıcıya ait olduğu kontrol ediliyor mu? (IDOR, CWE-639)
- Dosya yolu istekten kuruluyorsa kanonik yol + kök içi kontrol var mı? Bkz. CWE-22 kartı.
- Arşiv çıkarma (`extractall`) üye yollarını doğruluyor mu? Bkz. CWE-22 Zip Slip bölümü.

## A01 Broken Access Control — Önleme

Varsayılan olarak reddet (deny by default); yetki kontrollerini sunucu tarafında tek bir merkezi mekanizmada
uygula; kayıt sahipliğini doğrula; dizin listelemeyi kapat; erişim kontrolü hatalarını logla; API'lerde hız
sınırı uygula. Bu bilgi tabanındaki ilgili kartlar: CWE-862 (eksik yetki), CWE-22 (path traversal ve zip slip).
