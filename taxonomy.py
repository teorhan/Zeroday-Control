"""Gözden geçirilebilir tür/CWE tablosu. Kategori bilinmiyorsa CWE zorlanmaz."""

TYPES = {
    "sql_injection": ("SQL Injection", "CWE-89", "Yüksek", "Sorgu metnini sabit tutun ve sürücünün bağlı parametrelerini kullanın."),
    "command_injection": ("Command Injection", "CWE-78", "Yüksek", "Kabuk yerine sabit program ve doğrulanmış argüman listesi kullanın; shell=False seçin (liste argümanda shlex.quote gerekmez)."),
    "path_traversal": ("Path Traversal", "CWE-22", "Yüksek", "Yolu kanonikleştirin ve izinli kök içinde kaldığını doğrulayın; sembolik bağlantı/yarış koşullarını değerlendirin."),
    "code_injection": ("Code Injection", "CWE-94", "Yüksek", "Güvenilmeyen metni eval/exec ile çalıştırmayın; sınırlı bir veri ayrıştırıcısı veya izinli işlem tablosu kullanın."),
    "unsafe_deserialization": ("Güvensiz deserialization", "CWE-502", "Yüksek", "Güvenilmeyen veride nesne çalıştırabilen yükleyici yerine JSON veya güvenli veri yükleyicisi kullanın."),
    "hardcoded_secret": ("Sabit gizli bilgi", "CWE-798", "Yüksek", "Gerçek kimlik bilgisini koddan çıkarın, güvenli yapılandırmadan alın ve açığa çıktıysa döndürün."),
    "weak_randomness": ("Güvenlik amaçlı zayıf rastgelelik", "CWE-338", "Orta", "Güvenlik belirteçleri için secrets veya kriptografik rastgelelik kullanın."),
    "unsafe_file": ("Güvensiz geçici dosya", "CWE-377", "Orta", "Dosyayı atomik oluşturan TemporaryFile/NamedTemporaryFile/mkstemp yöntemlerini kullanın."),
    "access_control": ("Eksik erişim kontrolü", "CWE-862", "Yüksek", "Hassas işlemin sunucu tarafındaki kimlik ve yetki kontrollerini uygulayın."),
    "tls_verification": ("TLS sertifika doğrulamasının kapatılması", "CWE-295", "Yüksek", "Sertifika doğrulamasını açın ve gerekiyorsa güvenilen CA deposunu yapılandırın."),
    # OWASP Top 10 (2021) kapsamını genişleten kategoriler.
    "ssrf": ("Server-Side Request Forgery (SSRF)", "CWE-918", "Yüksek", "Hedef URL'yi izinli şema/host listesiyle doğrulayın; iç ağ ve metadata adreslerini engelleyin, yönlendirmeleri kapatın."),
    "weak_hash": ("Zayıf kriptografik özet", "CWE-328", "Orta", "Parola için bcrypt/scrypt/argon2 veya hashlib.pbkdf2_hmac; bütünlük için SHA-256 ve üzeri kullanın."),
    "ssti": ("Server-Side Template Injection", "CWE-1336", "Yüksek", "Şablon metnini sabit tutun, kullanıcı verisini yalnızca bağlam değişkeni olarak verin; gerekirse SandboxedEnvironment kullanın."),
    "archive_extraction": ("Güvensiz arşiv çıkarma (Zip Slip)", "CWE-22", "Yüksek", "tarfile için filter='data' kullanın; her üyenin hedef yolunu kanonikleştirip izinli kök içinde kaldığını doğrulayın."),
    "debug_mode": ("Üretimde hata ayıklama modu", "CWE-489", "Orta", "debug=True ayarını üretimden kaldırın ve ortam değişkeniyle yalnız geliştirmede açın."),
    "xxe": ("XML External Entity (XXE)", "CWE-611", "Yüksek", "Güvenilmeyen XML için defusedxml kullanın veya lxml'de resolve_entities=False, no_network=True ayarlayın."),
    "jwt_verification": ("JWT imza doğrulamasının atlanması", "CWE-347", "Yüksek", "jwt.decode çağrısında imza doğrulamasını açık tutun ve algorithms listesini sabitleyin; 'none' algoritmasını reddedin."),
}

# Her kategori için OWASP Top 10 (2021) eşlemesi; RAG belgeleri ve raporlar aynı kodu kullanır.
OWASP = {
    "sql_injection": "A03:2021-Injection", "command_injection": "A03:2021-Injection",
    "code_injection": "A03:2021-Injection", "ssti": "A03:2021-Injection",
    "path_traversal": "A01:2021-Broken Access Control", "archive_extraction": "A01:2021-Broken Access Control",
    "access_control": "A01:2021-Broken Access Control",
    "unsafe_deserialization": "A08:2021-Software and Data Integrity Failures",
    "jwt_verification": "A08:2021-Software and Data Integrity Failures",
    "hardcoded_secret": "A07:2021-Identification and Authentication Failures",
    "weak_randomness": "A02:2021-Cryptographic Failures", "weak_hash": "A02:2021-Cryptographic Failures",
    "tls_verification": "A02:2021-Cryptographic Failures",
    "unsafe_file": "A04:2021-Insecure Design",
    "debug_mode": "A05:2021-Security Misconfiguration", "xxe": "A05:2021-Security Misconfiguration",
    "ssrf": "A10:2021-Server-Side Request Forgery",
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
    "ssrf": "A server-side HTTP request to a URL influenced by external input can reach internal services or cloud metadata. A fixed host with only a validated path/query, or a strict scheme+host allowlist checked before the request, prevents it.",
    "weak_hash": "MD5/SHA-1 are broken for passwords, signatures and integrity against attackers. Checksums, cache keys or non-security identifiers are not this risk; usedforsecurity=False documents that intent.",
    "ssti": "Rendering a template whose TEXT comes from external input lets the attacker run template expressions (often code execution). Passing user data only as template variables to a constant template is safe.",
    "archive_extraction": "extractall/unpack_archive writes member paths from the archive; '../' or absolute names escape the target directory. tarfile filter='data' or per-member canonical containment checks prevent it.",
    "debug_mode": "Framework debug mode exposes stack traces and, in Flask/Werkzeug, an interactive console that executes code. It is a risk when it can reach production, not in a local-only script.",
    "xxe": "XML parsers that resolve external entities can read local files or make network requests. defusedxml or a parser with entity resolution and network access disabled prevents it.",
    "jwt_verification": "Decoding a JWT without signature verification, or accepting the 'none' algorithm, lets an attacker forge claims. Decoding only for display after a verified decode is different.",
}

# Bu aile tablosu değerlendirmede tür metriği içindir; eski katı CWE puanı değiştirilmez.
CWE_FAMILY = {row[1]: key for key, row in TYPES.items()}
CWE_FAMILY.update({"CWE-95": "code_injection", "CWE-259": "hardcoded_secret",
                   "CWE-321": "hardcoded_secret", "CWE-330": "weak_randomness",
                   "CWE-284": "access_control", "CWE-306": "access_control",
                   "CWE-327": "weak_hash", "CWE-916": "weak_hash", "CWE-1336": "ssti",
                   "CWE-776": "xxe", "CWE-489": "debug_mode", "CWE-215": "debug_mode",
                   "CWE-345": "jwt_verification", "CWE-470": "code_injection"})
# CWE-22, path_traversal ve archive_extraction için ortaktır; aile eşlemesi eski türü korur.
CWE_FAMILY["CWE-22"] = "path_traversal"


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
        "ssrf": ("ssrf", "server-side request", "sunucu taraflı istek"),
        "weak_hash": ("weak hash", "md5", "sha1", "sha-1", "zayıf özet", "zayıf hash"),
        "ssti": ("ssti", "template injection", "şablon enjeks"),
        "archive_extraction": ("zip slip", "archive", "arşiv", "extractall"),
        "debug_mode": ("debug mode", "debug=true", "hata ayıklama"),
        "xxe": ("xxe", "external entity", "xml dış varlık"),
        "jwt_verification": ("jwt",),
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
