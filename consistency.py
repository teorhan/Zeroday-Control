"""Modelin gerekçesi ile gözlenebilir AST olguları arasındaki dar tutarlılık kontrolü."""


PROTECTIONS = ["none", "bound_parameters", "constant_input", "path_containment", "safe_loader",
               "authorization", "non_security_use", "irrelevant_operation"]


def check_decision(candidate, verdict, reason, protection=None):
    facts = candidate.get("facts", {})
    if candidate["category"] == "sql_injection":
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
            or protection == "bound_parameters" and not (facts.get("separate_parameters") is True and facts.get("query_is_dynamic") is False)
            or protection == "constant_input" and not any(facts.get(k) is False for k in ("query_is_dynamic", "command_is_dynamic", "argument_is_dynamic"))
            or protection == "path_containment" and not any(x.split(".")[-1] in {"is_relative_to", "relative_to", "commonpath"} for x in facts.get("guard_calls", []))
            or protection == "safe_loader" and facts.get("loader", "").split(".")[-1] not in {"SafeLoader", "CSafeLoader"}
            or protection == "authorization" and not (facts.get("guard_calls") or any("login_required" in d or "permission" in d for d in facts.get("decorators", [])))
        )
        if contradicted:
            return "uncertain", "Modelin ret/güvenli kararı için belirttiği koruma kaynak olgularıyla doğrulanamadı. Bu aday kanıtlanmış açık sayılmadan elle incelenmeli."
    return verdict, ""
