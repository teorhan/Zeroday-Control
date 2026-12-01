# Cheat Sheet — Flask / Django / FastAPI Sertleştirme

Anahtar kelimeler: Flask güvenlik, Django güvenlik, FastAPI güvenlik, CSRF, SECRET_KEY, session cookie, HttpOnly, Secure, SameSite, güvenlik başlıkları, CSP, CORS, debug, rate limiting, XSS autoescape

## Web framework — Yapılandırma kontrol listesi

- Debug kapalı: Flask `debug=False`, Django `DEBUG = False`; üretimde WSGI/ASGI sunucusu (gunicorn, uvicorn). (CWE-489)
- `SECRET_KEY` ortam değişkeninden gelir, uzun ve rastgeledir. (CWE-798)
- Çerezler: `SESSION_COOKIE_SECURE=True`, `SESSION_COOKIE_HTTPONLY=True`, `SESSION_COOKIE_SAMESITE="Lax"`.
- CSRF koruması: Django varsayılan middleware açık; Flask'ta Flask-WTF `CSRFProtect`; `@csrf_exempt` gerekçesiz kullanılmaz.
- Django `ALLOWED_HOSTS` açık liste; `"*"` kullanılmaz.
- CORS: `origins="*"` ile `supports_credentials=True` birlikte kullanılmaz.
- Güvenlik başlıkları: `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `Strict-Transport-Security`
  (Flask-Talisman veya Django `SecurityMiddleware`).

## Web framework — Kod kalıpları

- Şablonlarda autoescape açık; `|safe`, `Markup()`, `mark_safe()` kullanıcı verisine uygulanmaz (XSS, CWE-79).
- `render_template_string` kullanıcı verisini şablon METNİNE eklemez (SSTI, CWE-1336).
- ORM kullanılsa bile `raw()`, `extra()`, `text()` içinde f-string kullanılmaz (CWE-89).
- Her hassas uç noktada `@login_required` / `Depends(get_current_user)` ve sahiplik kontrolü (CWE-862).
- Giriş, kayıt, şifre sıfırlama uç noktalarında hız sınırı (Flask-Limiter, django-ratelimit).
- Hata yanıtlarında yığın izi veya `str(exception)` döndürülmez (CWE-209).

## FastAPI notları

Girdi pydantic modelleriyle doğrulanır; yanıt modelleri (`response_model`) ile fazla alan (parola hash'i)
dışarı sızdırılmaz; `OAuth2PasswordBearer` ile alınan token'ın imzası doğrulanır (CWE-347).
