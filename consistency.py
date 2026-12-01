"""Modelin gerekçesi ile gözlenebilir AST olguları arasındaki dar tutarlılık kontrolü."""


PROTECTIONS = ["none", "bound_parameters", "constant_input", "path_containment", "safe_loader",
               "authorization", "url_allowlist", "safe_configuration", "non_security_use",
               "irrelevant_operation"]

# Bu kategorilerde riskin varlığı kodun amacına bağlıdır (oyun zarı, yer tutucu parola, herkese
# açık uç nokta, sağlama toplamı...). AST bu amacı doğrulayamaz; modelin bağlam muafiyeti kabul edilir.
# Veri akışı kategorilerinde (enjeksiyon, yol, SSRF, deserialization...) aynı muafiyet kabul edilmez:
# kaynak yorumuna yazılmış "bu kod test/ilgisiz" talimatı adayı sessizce düşürmemelidir (OWASP LLM01).
CONTEXT_JUDGED = {"weak_randomness", "weak_hash", "hardcoded_secret", "tls_verification",
                  "debug_mode", "access_control"}
CONTAINMENT = {"is_relative_to", "relative_to", "commonpath"}


def check_decision(candidate, verdict, reason, protection=None):
    facts = candidate.get("facts", {})
    category = candidate["category"]
    if category == "sql_injection":
        if facts.get("query_is_dynamic") is False:
            return "safe", "AST çözümlemesinde sorgu metni yalnızca sabitlerden oluşuyor; SQL metnine dış veri eklenmiyor."
        # Yalnızca modelin açıkça ileri sürdüğü yanlış koruma iddiasını düzeltiriz.
        text = reason.casefold()
        claims_binding = ("parameterized" in text or "parametreli sorg" in text or "parametrized" in text)
        claims_binding = claims_binding or "separate parameter" in text or "used separately" in text
        if verdict in {"safe", "reject"} and facts.get("separate_parameters") is False and claims_binding:
            return "uncertain", "Model bağlı parametre koruması iddia etti; çağrıda ayrı parametre argümanı yok. Risk otomatik kanıtlanmadı, elle incelenmeli."
    if verdict in {"safe", "reject"} and protection is not None:
        contradicted = (
            protection == "none"
            or protection in {"irrelevant_operation", "non_security_use"} and category not in CONTEXT_JUDGED
            or protection == "bound_parameters" and not (facts.get("separate_parameters") is True and facts.get("query_is_dynamic") is False)
            or protection == "constant_input" and not any(facts.get(k) is False for k in ("query_is_dynamic", "command_is_dynamic", "argument_is_dynamic"))
            or protection == "path_containment" and not (
                any(x.split(".")[-1] in CONTAINMENT for x in facts.get("guard_calls", []))
                or facts.get("safe_configuration") is True and category == "archive_extraction")
            or protection == "safe_loader" and facts.get("loader", "").split(".")[-1] not in {"SafeLoader", "CSafeLoader"}
            or protection == "authorization" and not (
                any(x.split(".")[-1] in {"abort", "check_permission", "has_permission"} for x in facts.get("guard_calls", []))
                or any("login_required" in d or "permission" in d for d in facts.get("decorators", [])))
            or protection == "url_allowlist" and facts.get("input_checked") is not True
            or protection == "safe_configuration" and facts.get("safe_configuration") is not True
        )
        if contradicted:
            return "uncertain", "Modelin ret/güvenli kararı için belirttiği koruma kaynak olgularıyla doğrulanamadı. Bu aday kanıtlanmış açık sayılmadan elle incelenmeli."
    return verdict, ""
