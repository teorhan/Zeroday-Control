# CWE-862 — Eksik Erişim Kontrolü (Missing Authorization)

Anahtar kelimeler: missing authorization, eksik yetki kontrolü, Flask route, FastAPI endpoint, login_required, IDOR, admin endpoint, current_user, permission, abort(403), CWE-284, CWE-306, CWE-639
OWASP: A01:2021 Broken Access Control | Varsayılan risk: Yüksek

## CWE-862 Eksik Erişim Kontrolü — Nasıl tanınır

Dışarıdan erişilebilen bir web uç noktası (`@app.route`, `@app.post`, `@router.delete`) hassas bir işlem
yapıyor ama işlemi yapan kullanıcının kimliğini ve yetkisini sunucu tarafında kontrol etmiyorsa risk vardır.
Hassas işlemler: kullanıcı silme, rol değiştirme, başka kullanıcının kaydını okuma/güncelleme, para transferi,
yönetici paneli, dosya silme. IDOR (CWE-639): `/invoice/<id>` uç noktası `id` değerinin oturumdaki kullanıcıya
ait olduğunu kontrol etmeden kaydı döndürür. Yetki kontrolü yalnız arayüzde (butonu gizlemek) yapılıyorsa yetersizdir.

## CWE-862 Eksik Erişim Kontrolü — Güvensiz ve güvenli Python örneği

```python
@app.post("/admin/users/<int:user_id>/delete")
def delete_user(user_id):
    db.delete_user(user_id)                       # CWE-862: kim çağırıyor kontrol edilmiyor
    return "ok"
```

```python
from flask_login import login_required, current_user
@app.post("/admin/users/<int:user_id>/delete")
@login_required
def delete_user(user_id):
    if not current_user.is_admin:
        abort(403)
    db.delete_user(user_id)
    return "ok"
```

## CWE-862 Eksik Erişim Kontrolü — Yanlış alarm (güvenli sayılan durumlar)

Herkese açık olması amaçlanan uç noktalar (ana sayfa, sağlık kontrolü `/health`, giriş/kayıt formu, ürün
listesi) yetki kontrolü gerektirmez. Yetki, uygulama genelinde bir `before_request` kancası, ara katman
(middleware), blueprint seviyesinde dekoratör veya yardımcı fonksiyonla (`check_permission`) sağlanıyor
olabilir; bu durumda tek fonksiyona bakarak "eksik" denmemeli, görünür koruma araştırılmalıdır.
Kodda görünmeyen bir kimlik doğrulama gereksinimi UYDURULMAMALIDIR.

## CWE-862 Eksik Erişim Kontrolü — Düzeltme ve rapor cümlesi

Düzeltme: her hassas uç noktada sunucu tarafında kimlik (authentication) ve yetki (authorization) kontrolü,
kayıt sahipliği kontrolü (`record.owner_id == current_user.id`), varsayılan olarak reddet (deny by default).
Rapor örneği: "Satır 1-4: kullanıcı silen uç noktada kimlik/yetki kontrolü görünmüyor (CWE-862, OWASP A01)."
