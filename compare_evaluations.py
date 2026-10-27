"""Eski ölçümü değiştirmeden aynı dosyalardaki yeni ölçümle karşılaştırır."""

import hashlib
import argparse
import json
from pathlib import Path

from evaluate import calculate_metrics, diagnose_row, match_types


def enriched(data):
    rows = []
    for row in data["results"]:
        findings = (row.get("report") or {}).get("findings", [])
        rows.append({**row, "general_score": match_types(row["expected"], findings, False),
                     "line_score": match_types(row["expected"], findings),
                     "supported_line_score": match_types(row["expected"], [f for f in findings if f["verification_status"] == "Destekleniyor"]),
                     "diagnostics": diagnose_row(row["expected"], row.get("report"))})
    return {"strict": data["candidate_metrics"], "strict_supported": data["supported_metrics"],
            "general": calculate_metrics(rows, "general_score"), "type_line": calculate_metrics(rows, "line_score"),
            "supported_type_line": calculate_metrics(rows, "supported_line_score"), "rows": rows}


def compare(before, after):
    old = {r["file"]: (r["sha256"], r["expected"]) for r in before["results"]}
    new = {r["file"]: (r["sha256"], r["expected"]) for r in after["results"]}
    if old != new:
        raise ValueError("Aynı kaynaklar ve aynı beklentiler karşılaştırılmalı; hash/manifest farkı var.")
    return {"before": enriched(before), "after": enriched(after)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--before", default="evaluation_results/qwen3b-corpus.json")
    parser.add_argument("--after", default="evaluation_results/qwen3b-ast-v3.json")
    parser.add_argument("--output", default="evaluation_results/ast-v3-comparison.json")
    args = parser.parse_args()
    old_path = Path(args.before)
    new_path = Path(args.after)
    result = compare(json.loads(old_path.read_text(encoding="utf-8")), json.loads(new_path.read_text(encoding="utf-8")))
    result["input_hashes"] = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (old_path, new_path)}
    target = Path(args.output)
    if target.suffix.lower() != ".json":
        raise ValueError("Karşılaştırma çıktısı .json uzantılı olmalı.")
    inputs = {old_path.resolve(), new_path.resolve(), old_path.with_suffix(".md").resolve(), new_path.with_suffix(".md").resolve()}
    if target.resolve() in inputs or target.with_suffix(".md").resolve() in inputs:
        raise ValueError("Karşılaştırma çıktısı girdi raporlarının üzerine yazamaz.")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    lines = ["# Aynı 40 dosyada önce/sonra karşılaştırması", "",
             f"Önce: `{old_path.name}` · Sonra: `{new_path.name}`", "",
             "Kaynak SHA-256 değerleri ve beklenen etiketler bire bir aynı olduğu kontrol edildi.", "",
             "| Ölçüt | Önce TP/FN/FP | Sonra TP/FN/FP | Önce / sonra oran |",
             "| --- | --- | --- | --- |"]
    for label, key in (("Eski katı CWE+satır", "strict"), ("Katı ölçütte ajan destekli", "strict_supported"),
                       ("Dosyada doğru tür (satır şartı yok)", "general"), ("Doğru tür ve satır aralığı", "type_line"),
                       ("Tür+satır, yalnız ajan destekli", "supported_type_line")):
        old, new = result["before"][key], result["after"][key]
        counts = lambda m: f"{m['true_positives']}/{m['false_negatives']}/{m['false_positives']}"
        rate = lambda m: "—" if m["detection_rate"] is None else f"%{m['detection_rate'] * 100:.1f}"
        lines.append(f"| {label} | {counts(old)} | {counts(new)} | {rate(old)} / {rate(new)} |")
    lines.extend(["", "Aday düzeyi Şüpheli/Yetersiz kanıt durumlarını da kapsar; ajan destekli sütunu "
                  "ayrıdır. Koruma gerekçesi doğrulanamayan model retleri belirsiz aday olarak korunur; "
                  "otomatik doğrulanmış açık yapılmaz. Bu durumlar puanı artırsa da kesin başarı olarak sunulmaz.", "",
                  "CWE-94 ve CWE-95 gibi aynı aile kodları yalnız ek tür metriğinde birleştirilir. "
                  "Eski katı ölçüt, eski kayıtlar ve manifest değiştirilmedi."])
    for title, key in (("Önce", "before"), ("Sonra", "after")):
        rows = result[key]["rows"]
        lines.extend(["", f"## {title}: aşama kayıpları", ""])
        for field, label in (("model_noticed_but_not_reported", "Modelin fark edip nihai tür+satır raporuna geçmeyen beklenenler"),
                             ("model_never_reported_type", "Ham risk yanıtında türü belirtilmeyen beklenenler"),
                             ("model_line_errors", "Ham doğru türde satır hataları"),
                             ("model_type_errors", "Beklenen konumda yanlış tür iddiaları"),
                             ("verifier_false_rejections", "En az bir turda doğru tür+konum+kanıta rağmen uygulanan retler"),
                             ("raw_verifier_false_rejections", "Ham doğrulayıcıda doğru tür+konum+kanıta rağmen retler"),
                             ("rejections_kept_uncertain", "Kaynak olgusu kontrolüyle belirsiz aday olarak korunan retler")):
            lines.append(f"- {label}: {sum(len(r['diagnostics'][field]) for r in rows)}")
    lines.extend(["", "## Son ölçümde genel olarak kaçırılan beklenenler", ""])
    misses = [f"- {r['file']}: {e['cwe']} ({e['start_line']}–{e['end_line']})"
              for r in result["after"]["rows"] for e in r["general_score"]["missed"]]
    lines.extend(misses or ["Bu ölçütte yok."])
    lines.extend(["", "## Son ölçümde modelin fark edip raporlanmayanları", ""])
    lost = [f"- {r['file']}: {e['cwe']} ({e['start_line']}–{e['end_line']})"
            for r in result["after"]["rows"] for e in r["diagnostics"]["model_noticed_but_not_reported"]]
    lines.extend(lost or ["Bu ölçütte yok."])
    lines.extend(["", "Büyük dosya model başarısı, gerçek holdout dosyaları ve 7B modeli bu ölçümde "
                  "test edilmedi. Ham kararlar, kaynak kontrolü ve tamamlanma hataları ayrı JSON raporlarında korunur."])
    target.with_suffix(".md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(json.dumps({phase: {k: result[phase][k] for k in ("strict", "general", "type_line", "supported_type_line")} for phase in ("before", "after")}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
