"""Gözden geçirilebilir tür/CWE tablosu. Kategori bilinmiyorsa CWE zorlanmaz."""

TYPES = {
    "sql_injection": ("SQL Injection", "CWE-89", "Yüksek", "Sorgu metnini sabit tutun ve sürücünün bağlı parametrelerini kullanın."),
    "command_injection": ("Command Injection", "CWE-78", "Yüksek", "Kabuk yerine sabit program ve doğrulanmış argüman listesi kullanın; shell=False seçin."),
    "path_traversal": ("Path Traversal", "CWE-22", "Yüksek", "Yolu kanonikleştirin ve izinli kök içinde kaldığını doğrulayın; sembolik bağlantı/yarış koşullarını değerlendirin."),
    "code_injection": ("Code Injection", "CWE-94", "Yüksek", "Güvenilmeyen metni eval/exec ile çalıştırmayın; sınırlı bir veri ayrıştırıcısı veya izinli işlem tablosu kullanın."),
    "unsafe_deserialization": ("Güvensiz deserialization", "CWE-502", "Yüksek", "Güvenilmeyen veride nesne çalıştırabilen yükleyici yerine JSON veya güvenli veri yükleyicisi kullanın."),
    "hardcoded_secret": ("Sabit gizli bilgi", "CWE-798", "Yüksek", "Gerçek kimlik bilgisini koddan çıkarın, güvenli yapılandırmadan alın ve açığa çıktıysa döndürün."),
    "weak_randomness": ("Güvenlik amaçlı zayıf rastgelelik", "CWE-338", "Orta", "Güvenlik belirteçleri için secrets veya kriptografik rastgelelik kullanın."),
    "unsafe_file": ("Güvensiz geçici dosya", "CWE-377", "Orta", "Dosyayı atomik oluşturan TemporaryFile/NamedTemporaryFile/mkstemp yöntemlerini kullanın."),
    "access_control": ("Eksik erişim kontrolü", "CWE-862", "Yüksek", "Hassas işlemin sunucu tarafındaki kimlik ve yetki kontrollerini uygulayın."),
    "tls_verification": ("TLS sertifika doğrulamasının kapatılması", "CWE-295", "Yüksek", "Sertifika doğrulamasını açın ve gerekiyorsa güvenilen CA deposunu yapılandırın."),
}

GUIDANCE = {
    "sql_injection": "String interpolation (including f-strings and percent formatting) does NOT escape SQL. Binding means a constant query plus a SEPARATE parameters argument. Dynamic SQL may still be safe if all inserted parts are trusted/allowlisted; inspect the source.",
    "command_injection": "A shell parses metacharacters in dynamic command text. A fixed executable with an argument list and shell=False avoids shell parsing; inspect validation and who controls executable/arguments.",
    "path_traversal": "A dynamic path is not itself a flaw: establish external control and whether canonical containment/allowlisting prevents escape from the permitted base.",
    "code_injection": "eval/exec can execute caller-supplied Python. Restricting globals is not by itself a sandbox. Literal data parsing is different from executing expressions.",
    "unsafe_deserialization": "pickle/dill and unsafe YAML loading can execute code during loading of untrusted data. JSON, yaml.safe_load and serialization-only dumps are different operations.",
    "hardcoded_secret": "Distinguish an actual embedded credential used for access from a field label, public identifier or placeholder.",
    "weak_randomness": "Predictable random is a risk for security tokens/password resets, not for games or simulations. Trace the purpose through local callers.",
    "unsafe_file": "Generating a temporary filename and opening it later creates a race. Atomic temporary file creation avoids this specific race.",
    "access_control": "Establish a sensitive externally accessible operation and inspect decorators/helper authorization and inline guards. A library helper alone does not imply a missing access control flaw.",
    "tls_verification": "Disabling server certificate verification in an HTTPS client removes peer authentication. A similarly named unrelated option does not establish this risk.",
}

# Bu aile tablosu değerlendirmede tür metriği içindir; eski katı CWE puanı değiştirilmez.
CWE_FAMILY = {row[1]: key for key, row in TYPES.items()}
CWE_FAMILY.update({"CWE-95": "code_injection", "CWE-259": "hardcoded_secret",
                   "CWE-321": "hardcoded_secret", "CWE-330": "weak_randomness",
                   "CWE-284": "access_control", "CWE-306": "access_control"})


def category_from_name(name):
    text = name.casefold()
    patterns = {
        "sql_injection": ("sql injection", "sql enjeks"),
        "command_injection": ("command injection", "komut enjeks"),
        "path_traversal": ("path traversal", "dizin geçiş", "yol geçiş"),
        "code_injection": ("code injection", "kod enjeks", "eval", "exec kullan"),
        "unsafe_deserialization": ("deserial", "nesne yükleme"),
        "hardcoded_secret": ("hardcoded", "embedded credentials", "sabit gizli", "sabit kimlik"),
        "weak_randomness": ("weak randomness", "zayıf rastgele"),
        "unsafe_file": ("unsafe file", "güvensiz geçici"),
        "access_control": ("access control", "erişim kontrol", "yetki kontrol"),
        "tls_verification": ("tls", "certificate", "sertifika"),
    }
    matches = [key for key, words in patterns.items() if any(word in text for word in words)]
    # Birçok türü birlikte sayan etiket doğru bir tür teşhisi sayılmaz.
    if "/" in text and "injection" in text:
        return None
    return matches[0] if len(matches) == 1 else None


def finding_category(finding):
    if finding.get("category") in TYPES:
        return finding["category"]
    return category_from_name(finding.get("name", "")) or CWE_FAMILY.get(finding.get("cwe"))
