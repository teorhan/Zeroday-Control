"""Model alıntısını gerçek kaynakla eşleştirir; açığın varlığını kanıtlamaz."""

import re


def check_evidence(source, finding, start=1, end=None):
    lines = source.splitlines()
    line = finding.get("line")
    end = end or len(lines)
    quote = finding.get("evidence", "")
    if type(line) is not int or not start <= line <= end or not 1 <= line <= len(lines):
        return {"valid": False, "reason": "Satır, incelenen kaynak parçasında bulunmuyor.", "source_code": ""}
    if not isinstance(quote, str) or not quote.strip():
        return {"valid": False, "reason": "Model gerçek kod alıntısı vermedi.", "source_code": lines[line - 1]}
    # Markdown çerçevesi kanıtın parçası değildir; kod içeriğini değiştirmeyiz.
    quote = quote.strip()
    if quote.startswith("```") and quote.endswith("```"):
        quote = "\n".join(quote.splitlines()[1:-1]).strip()
    if not quote:
        return {"valid": False, "reason": "Model gerçek kod alıntısı vermedi.", "source_code": lines[line - 1]}
    quoted_lines = quote.splitlines()
    # Öneki yalnızca çıkarılmış kod bildirilen kaynakta bire bir varsa normalize et.
    stripped = [re.sub(r"^\s*(?:[Ll]ine\s+)?[0-9]+\s*(?:\||:)\s?", "", s) for s in quoted_lines]
    actual = lines[line - 1:min(line - 1 + len(quoted_lines), end)]
    actual_text = "\n".join(s.strip() for s in actual)
    valid = (line + len(quoted_lines) - 1 <= end
             and len(actual) == len(quoted_lines)
             and any(text and text in actual_text for text in (
                 "\n".join(s.strip() for s in quoted_lines), "\n".join(s.strip() for s in stripped))))
    return {"valid": valid, "reason": "Satır ve kod alıntısı kaynakla eşleşti; güvenlik açığı ispatı değildir."
            if valid else "Kod alıntısı belirtilen satırdaki kaynakla eşleşmiyor.",
            "source_code": "\n".join(actual)}


def deduplicate(findings):
    """Aynı dosya, satır ve CWE/tür için tek rapor; en ihtiyatlı değerlendirme korunur."""
    result = {}
    severity = {"Destekleniyor": 0, "Şüpheli": 1, "Yetersiz kanıt": 2, "Reddedildi": 3}
    for finding in findings:
        key = (finding["filename"], finding["line"], finding.get("cwe") or finding["name"].casefold())
        if key not in result:
            result[key] = dict(finding)
            result[key]["chunk_ids"] = [finding["chunk_id"]]
        else:
            previous = result[key]
            ids = sorted(set(previous["chunk_ids"] + [finding["chunk_id"]]))
            if severity.get(finding["verification_status"], 3) > severity.get(previous["verification_status"], 3):
                result[key] = dict(finding)
            result[key]["chunk_ids"] = ids
    return list(result.values())
