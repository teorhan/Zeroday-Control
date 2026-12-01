"""Son rapor için işlem-tür dayanağı. Model çıktısı değiştirilmez, ayrı karar kaydedilir."""

from taxonomy import TYPES

AUTHORIZATION_GUARDS = {"abort", "check_permission", "has_permission"}


def visible_protection(candidate):
    facts = candidate["facts"]
    category = candidate["category"]
    if category == "sql_injection":
        return facts.get("query_is_dynamic") is False
    if category == "command_injection":
        fixed = facts.get("command_is_dynamic") is False and not any(c in candidate["code"] for c in ("$", "%", "`"))
        return fixed or (
            facts.get("shell") is False and facts.get("argument_list") is True)
    if category == "path_traversal":
        return any(c.split(".")[-1] in {"is_relative_to", "relative_to", "commonpath"} for c in facts.get("guard_calls", []))
    if category == "unsafe_deserialization":
        return facts.get("loader", "").split(".")[-1] in {"SafeLoader", "CSafeLoader"}
    if category == "access_control":
        return (any(c.split(".")[-1] in AUTHORIZATION_GUARDS for c in facts.get("guard_calls", []))
                or any("login_required" in d or "permission" in d for d in facts.get("decorators", [])))
    if category == "ssrf":
        return facts.get("input_checked") is True
    if category in {"archive_extraction", "xxe", "weak_hash"}:
        return facts.get("safe_configuration") is True
    return False


def ground_finding(finding, candidates):
    result = dict(finding)
    # Eski doğrudan API uyumluluk sonuçlarına yeni protokol uygulanmaz.
    if finding.get("origin") not in {"ast_candidate", "general_review"}:
        return result
    candidate = next((c for c in candidates if c["candidate_id"] == finding.get("candidate_id")
                      and c["category"] == finding.get("category") and c["line"] == finding["line"]), None)
    result["pre_grounding_status"] = finding["verification_status"]
    result["operation_supported"] = candidate is not None or finding.get("category") not in TYPES
    if not result["operation_supported"]:
        result["verification_status"] = "Yetersiz kanıt"
        result["grounding_reason"] = ("Kod alıntısı mevcut, ancak ileri sürülen kategori için AST işlem dayanağı eşleştirilemedi. "
            "Bu, kodun güvenli olduğunu ispatlamaz: kalıp dışı/alias içeren gerçek bir risk de olabilir; genel iddia ayrı incelemeye saklandı.")
        result["verification_reason"] = result["grounding_reason"]
        return result
    if candidate:
        facts = candidate["facts"]
        # Bunlar yalnızca ilgili enjeksiyon kategorisinin metnine dış veri eklenmediğini gösterir;
        # aynı kodun başka bir güvenlik sorunu olmadığı iddia edilmez.
        constant_injection = (candidate["category"] == "sql_injection" and facts.get("query_is_dynamic") is False
                              or candidate["category"] == "command_injection" and facts.get("command_is_dynamic") is False
                              and not any(c in candidate["code"] for c in ("$", "%", "`")))
        if constant_injection:
            result["verification_status"] = "Reddedildi"
            result["grounding_reason"] = "İlgili sorgu/komut metni statik çözümlemede sabit; bu enjeksiyon iddiası için dış veri dayanağı yok."
            result["verification_reason"] = result["grounding_reason"]
        elif finding["verification_status"] in {"Destekleniyor", "Şüpheli"} and visible_protection(candidate):
            # Ajanlar risk dese de AST, bu kategoriye özgü bir korumayı (bağlı parametre, liste+shell=False,
            # kök içi kontrol, yetki dekoratörü, güvenli ayar) aynı fonksiyonda görüyor. Çelişki otomatik
            # destek sayılmaz; koruma eksik olabileceği için de reddedilmez — elle incelemeye bırakılır.
            result["verification_status"] = "Yetersiz kanıt"
            result["grounding_reason"] = ("Ajanlar risk bildirdi ancak kaynakta bu kategoriye özgü görünür bir koruma var. "
                "Koruma tam olmayabilir; çelişki otomatik destek sayılmadı, elle incelenmeli.")
            result["verification_reason"] = result["grounding_reason"]
        elif (finding["verification_status"] in {"Destekleniyor", "Şüpheli"} and candidate["category"] == "weak_randomness"
              and facts.get("security_context") is False):
            result["verification_status"] = "Yetersiz kanıt"
            result["grounding_reason"] = ("Rastgele değerin fonksiyonu, çağıranları veya atandığı ad güvenlik amacına "
                "(token, parola, sıfırlama, OTP, oturum, anahtar) işaret etmiyor. Oyun/simülasyon gibi güvenlik dışı "
                "kullanım olabilir; otomatik destek sayılmadı.")
            result["verification_reason"] = result["grounding_reason"]
        elif (finding["verification_status"] == "Reddedildi" and (finding.get("analysis_verdict") == "risk" or finding.get("analysis_ever_risky"))
              and finding.get("evidence_valid") and not visible_protection(candidate)):
            result["verification_status"] = "Yetersiz kanıt"
            result["grounding_reason"] = ("İlk ajan gerçek bir AST işleminde risk bildirdi; doğrulayıcı reddetti fakat "
                "kaynakta bu reddi destekleyen bir koruma doğrulanamadı. Çelişki otomatik kabul edilmedi; elle incelenmeli.")
            result["verification_reason"] = result["grounding_reason"]
    return result


def ground_findings(findings, candidates, history):
    """Son turdaki belirsizlik, önceki kaynaklı risk kaydını kendiliğinden çürütmez."""
    earlier_risks = set()
    for turn in history:
        for finding in turn["findings"]:
            check = turn.get("evidence_checks", {}).get(str(finding["id"]), turn.get("evidence_checks", {}).get(finding["id"], {}))
            if finding.get("candidate_id") and finding.get("analysis_verdict") == "risk" and check.get("valid"):
                earlier_risks.add((finding["candidate_id"], finding.get("category"), finding["line"]))
    result = []
    for finding in findings:
        key = (finding.get("candidate_id"), finding.get("category"), finding["line"])
        annotated = {**finding, "analysis_ever_risky": key in earlier_risks}
        result.append(ground_finding(annotated, candidates))
    return result
