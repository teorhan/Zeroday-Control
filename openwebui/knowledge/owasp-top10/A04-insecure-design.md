# OWASP A04:2021 — Insecure Design (Güvensiz Tasarım)

Anahtar kelimeler: A04, insecure design, güvensiz tasarım, tehdit modelleme, threat modeling, yarış koşulu, race condition, rate limit, iş mantığı hatası, tempfile.mktemp, CWE-377, CWE-362, CWE-840
OWASP 2025 karşılığı: A06:2025 Insecure Design

## A04 Insecure Design — Tanım

2021'de eklenen bu kategori, uygulama "doğru kodlansa" bile tasarımda eksik olan güvenlik kontrollerini anlatır.
Kusurlu uygulama (implementation) ile kusurlu tasarım farklıdır: tasarımda hiç düşünülmemiş bir kontrol, mükemmel
kodlamayla eklenemez. Örnekler: brute-force'a karşı hız sınırı olmayan giriş/şifre sıfırlama akışı, "gizli soru"
ile hesap kurtarma, sınırsız ücretsiz kaynak tüketimi, iş akışı adımlarının atlanabilmesi, paylaşılan dizinde
tahmin edilebilir geçici dosya adları ve yarış koşulları.

## A04 Insecure Design — Python kodunda aranacaklar

- `tempfile.mktemp()` ile ad üretip sonra dosya açma (TOCTOU). Bkz. CWE-377 kartı.
- `os.path.exists(p)` kontrolünden sonra `open(p)`: kontrol ile kullanım arasında yarış.
- Giriş, OTP doğrulama veya şifre sıfırlama uç noktalarında deneme sayısı/hız sınırı olmaması.
- Tek kullanımlık olması gereken token'ların süresiz ve tekrar kullanılabilir olması.
- Fiyat, miktar gibi değerlerin istemciden alınıp sunucuda yeniden hesaplanmaması.

## A04 Insecure Design — Önleme

Tehdit modelleme yap; güvenli tasarım kalıplarını ve hazır güvenli bileşenleri kullan; kötüye kullanım
senaryolarını (misuse case) test et; kaynak tüketimini sınırla; atomik işlemler kullan (`NamedTemporaryFile`,
`mkstemp`, veritabanı işlemleri). Not: bu bilgi tabanının statik aracı tasarım hatalarının yalnız küçük bir
kısmını (ör. mktemp) kalıpla bulabilir; çoğu tasarım kusuru insan incelemesi gerektirir.
