"""Manifest ile yerel değerlendirme. Örnek dosyalar ASLA import edilmez/çalıştırılmaz."""

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import time

import config
from ollama_client import AnalysisError
from pipeline import decode_source, run_scan
from taxonomy import CWE_FAMILY, finding_category


def load_manifest(path, root=None):
    path = Path(path).resolve()
    root = Path(root).resolve() if root else path.parent
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError("Manifest okunamadı veya JSON biçimi bozuk.") from exc
    if not isinstance(data, dict) or data.get("version") != 1 or not isinstance(data.get("cases"), list):
        raise ValueError("Manifest version=1 ve cases listesi içermeli.")
    seen = set()
    for case in data["cases"]:
        if not isinstance(case, dict) or not isinstance(case.get("file"), str):
            raise ValueError("Her test girdisi bir file yolu içermeli.")
        candidate = (root / case["file"]).resolve()
        try:
            candidate.relative_to(root)
        except ValueError as exc:
            raise ValueError("Test dosyası belirtilen kök klasörün dışına çıkamaz.") from exc
        if candidate.suffix.lower() != ".py" or candidate in seen:
            raise ValueError("Test yolları benzersiz .py dosyaları olmalı.")
        seen.add(candidate)
        expected = case.get("expected")
        if not isinstance(expected, list):
            raise ValueError("Her testte expected listesi gerekli; güvenli örnekte boş liste kullanın.")
        keys = set()
        for item in expected:
            if (not isinstance(item, dict) or not isinstance(item.get("cwe"), str)
                    or not re.fullmatch(r"CWE-[1-9][0-9]*", item["cwe"])
                    or type(item.get("start_line")) is not int or type(item.get("end_line")) is not int
                    or not 1 <= item["start_line"] <= item["end_line"]):
                raise ValueError("Beklenen bulguda CWE ve geçerli başlangıç/bitiş satırları gerekli.")
            key = (item["cwe"], item["start_line"], item["end_line"])
            if key in keys:
                raise ValueError("Aynı beklenen bulgu iki kez yazılamaz.")
            keys.add(key)
    return data["cases"], root


def match_findings(expected, findings):
    """CWE + satır aralığı ile bire bir eşleştirme; aynı açık iki TP sayılmaz."""
    # Maksimum iki taraflı eşleştirme, örtüşen aralıklarda sıralama yanlılığını önler.
    assignment = {}

    def assign(actual_index, visited):
        finding = findings[actual_index]
        for index, target in enumerate(expected):
            if (index in visited or finding.get("cwe") != target["cwe"]
                    or type(finding.get("line")) is not int
                    or not target["start_line"] <= finding["line"] <= target["end_line"]):
                continue
            visited.add(index)
            if index not in assignment or assign(assignment[index], visited):
                assignment[index] = actual_index
                return True
        return False

    for actual_index in range(len(findings)):
        assign(actual_index, set())
    actual_matches = set(assignment.values())
    return {"matched": [{"expected": expected[i], "finding": findings[j]} for i, j in sorted(assignment.items())],
            "missed": [e for i, e in enumerate(expected) if i not in assignment],
            "false_positives": [f for i, f in enumerate(findings) if i not in actual_matches]}


def calculate_metrics(results, key="candidate_score"):
    tp = sum(len(r[key]["matched"]) for r in results)
    fn = sum(len(r[key]["missed"]) for r in results)
    fp = sum(len(r[key]["false_positives"]) for r in results)
    negatives = [r for r in results if not r["expected"] and r["complete"]]
    fp_files = sum(bool(r[key]["false_positives"]) for r in negatives)
    return {"true_positives": tp, "false_negatives": fn, "false_positives": fp,
            "detection_rate": tp / (tp + fn) if tp + fn else None,
            "precision": tp / (tp + fp) if tp + fp else None,
            "safe_files_evaluated": len(negatives), "safe_files_with_false_positives": fp_files,
            "safe_file_false_positive_rate": fp_files / len(negatives) if negatives else None}


def match_types(expected, findings, require_line=True):
    """Ek tür metriği; eski CWE+satır eşleştirmesi ve manifest değiştirilmez."""
    targets = [{**e, "cwe": CWE_FAMILY.get(e["cwe"], e["cwe"]), "_index": i,
                **({} if require_line else {"start_line": 1, "end_line": 1})} for i, e in enumerate(expected)]
    actual = [{**f, "cwe": finding_category(f) or f.get("cwe", ""), "_index": i,
               **({} if require_line else {"line": 1})} for i, f in enumerate(findings)]
    scored = match_findings(targets, actual)
    return {"matched": [{"expected": expected[m["expected"]["_index"]], "finding": findings[m["finding"]["_index"]]}
                        for m in scored["matched"]],
            "missed": [expected[e["_index"]] for e in scored["missed"]],
            "false_positives": [findings[f["_index"]] for f in scored["false_positives"]]}


def diagnose_row(expected, report):
    raw = []
    rejected = []
    raw_rejected = []
    kept_uncertain = []
    seen = set()
    for turn in (report or {}).get("history", []):
        for finding in turn["findings"]:
            # AST adayının varlığı modelin riski fark ettiği anlamına gelmez.
            if finding.get("analysis_verdict", "risk") != "risk":
                candidate = next((c for c in (report or {}).get("ast_candidates", []) if c.get("candidate_id") == finding.get("candidate_id")), None)
                general_noticed = any(
                    item.get("category") == finding.get("category") and type(item.get("line")) is int
                    and candidate and candidate["function_start"] <= item["line"] <= candidate["function_end"]
                    for trace in turn.get("analysis_trace", []) for item in trace.get("general_review", {}).get("findings", []))
                if not general_noticed:
                    continue
            key = (finding.get("category") or finding.get("name"), finding["line"])
            if key not in seen:
                raw.append(finding)
                seen.add(key)
            check = turn.get("evidence_checks", {}).get(str(finding["id"]), turn.get("evidence_checks", {}).get(finding["id"], {}))
            review = next((r for r in turn["verification"]["reviews"] if r["id"] == finding["id"]), {})
            if check.get("valid") and review.get("status") == "Reddedildi":
                rejected.append(finding)
            model_review = next((t for t in turn.get("verification_trace", []) if t.get("id") == finding["id"]), {})
            if check.get("valid") and model_review.get("interpreted_verdict", model_review.get("response", {}).get("verdict")) == "reject":
                raw_rejected.append(finding)
                if review.get("status") in {"Yetersiz kanıt", "Şüpheli"}:
                    kept_uncertain.append(finding)
    general = match_types(expected, raw, False)
    raw_locations = [{**f, "line": f.get("original_model_line") if f.get("original_model_line") is not None else f["line"]} for f in raw]
    exact = match_types(expected, raw_locations)
    final = match_types(expected, (report or {}).get("findings", []))
    noticed_lost = [e for e in final["missed"] if any(m["expected"] == e for m in general["matched"])]
    type_errors = [f for f in raw if type(f.get("line")) is int and any(e["start_line"] <= f["line"] <= e["end_line"] for e in expected)
                   and not any(CWE_FAMILY.get(e["cwe"], e["cwe"]) == (finding_category(f) or f.get("cwe")) for e in expected)]
    return {"raw_model_general_score": general, "raw_model_line_score": exact,
            "model_noticed_but_not_reported": noticed_lost,
            "model_never_reported_type": general["missed"],
            "model_type_errors": type_errors,
            "model_line_errors": [m for m in general["matched"] if m["expected"] in exact["missed"]],
            "verifier_false_rejections": match_types(expected, rejected)["matched"],
            "raw_verifier_false_rejections": match_types(expected, raw_rejected)["matched"],
            "rejections_kept_uncertain": match_types(expected, kept_uncertain)["matched"]}


def evaluate(cases, root, scanner=None, on_progress=None):
    scanner = scanner or run_scan
    progress = on_progress or (lambda message: None)
    results = []
    for index, case in enumerate(cases, 1):
        progress(f"Dosya {index}/{len(cases)}: {case['file']}")
        started = time.monotonic()
        error = ""
        report = None
        digest = ""
        try:
            # Manifest/beklenen cevaplar scanner'a veya ajanlara iletilmez.
            data = (root / case["file"]).read_bytes()
            digest = hashlib.sha256(data).hexdigest()
            source = decode_source(data)
            if any(e["end_line"] > len(source.splitlines()) for e in case["expected"]):
                raise ValueError("Manifestteki beklenen satır dosyanın dışında.")
            report = scanner(source, case["file"], on_progress=progress)
        except (AnalysisError, OSError, ValueError) as exc:
            error = str(exc)
        findings = report["findings"] if report else []
        supported = [f for f in findings if f["verification_status"] == "Destekleniyor"]
        complete = bool(report and report["coverage"]["complete"])
        results.append({"file": case["file"], "sha256": digest, "expected": case["expected"],
                        "complete": complete, "error": error,
                        "duration_seconds": round(time.monotonic() - started, 2),
                        "candidate_score": match_findings(case["expected"], findings),
                        "supported_score": match_findings(case["expected"], supported),
                        "general_score": match_types(case["expected"], findings, False),
                        "line_score": match_types(case["expected"], findings),
                        "supported_line_score": match_types(case["expected"], supported),
                        "diagnostics": diagnose_row(case["expected"], report), "report": report})
    return {"created_at": datetime.now(timezone.utc).isoformat(), "model": config.OLLAMA_MODEL,
            "mode": "local_model" if scanner is run_scan else "injected_scanner",
            "cases_total": len(results), "cases_complete": sum(r["complete"] for r in results),
            "candidate_metrics": calculate_metrics(results),
            "supported_metrics": calculate_metrics(results, "supported_score"),
            "general_type_metrics": calculate_metrics(results, "general_score"),
            "exact_type_line_metrics": calculate_metrics(results, "line_score"),
            "supported_type_line_metrics": calculate_metrics(results, "supported_line_score"),
            "diagnostic_counts": {key: sum(len(r["diagnostics"][key]) for r in results)
                                  for key in ("model_noticed_but_not_reported", "model_never_reported_type",
                                              "model_type_errors", "model_line_errors", "verifier_false_rejections",
                                              "raw_verifier_false_rejections", "rejections_kept_uncertain")},
            "scoring": "CWE ve beklenen satır aralığıyla bire bir eşleştirme. Şüpheli adaylar candidate_metrics'e "
                       "dahildir; supported_metrics yalnızca Destekleniyor durumunu sayar. Hatalı/eksik "
                       "taramalarda eşleşmeyen beklenenler FN sayılır. Güvenli dosya FP oranında yalnızca "
                       "tamamlanan negatif dosyalar paydadır. Bu ölçüm genel başarı garantisi değildir.",
            "results": results}


def evaluation_markdown(result):
    """Ölçülmüş değerlerden kısa insan-okunur rapor; tahmini sonuç yazılmaz."""
    def percent(value):
        return "Hesaplanamadı (payda 0)" if value is None else f"%{value * 100:.1f}"

    candidate = result["candidate_metrics"]
    supported = result["supported_metrics"]
    lines = ["# Yerel model değerlendirme raporu", "",
             f"Model: `{result['model']}` · Ölçüm türü: `{result['mode']}`",
             f"Tarih (UTC): {result['created_at']}", "",
             f"Tamamlanan dosya: **{result['cases_complete']}/{result['cases_total']}**.", "",
             "| Ölçüt | Kaynakla eşleşen adaylar | Ajanın desteklediği adaylar |",
             "| --- | ---: | ---: |"]
    for title, key in (("Eşleşen beklenen (TP)", "true_positives"), ("Kaçırılan beklenen (FN)", "false_negatives"),
                       ("Yanlış pozitif aday (FP)", "false_positives")):
        lines.append(f"| {title} | {candidate[key]} | {supported[key]} |")
    for title, key in (("Tespit oranı", "detection_rate"), ("Precision", "precision"),
                       ("Güvenli dosyalarda yanlış alarm oranı", "safe_file_false_positive_rate")):
        lines.append(f"| {title} | {percent(candidate[key])} | {percent(supported[key])} |")
    if result.get("mode") == "replay_of_real_local_model_finalization":
        lines.extend(["", "**Yöntem:** Bu rapor yeni bir Qwen çağrısı değildir. Önceki gerçek yerel model "
                      "ölçümünün ham kararları değiştirilmeden yalnız deterministik son rapor katmanı "
                      "yeniden yürütüldü. Model destekli bulgular otomatik artırılmadı; tarihçedeki kaynaklı "
                      "riskler açıkça çürütülmediyse belirsiz aday olarak korundu.",
                      f"Kaynak ölçüm: `{result.get('replay_source', {}).get('file', '')}`."])
    lines.extend(["", result["scoring"], "",
                  "Bu küçük, elle etiketlenmiş geliştirme koleksiyonudur; bağımsız benchmark veya "
                  "hocanın görülmemiş testi değildir. Kaynak alıntısının eşleşmesi açığın ispatı değildir.", "",
                  "## Dosya bazında sonuçlar", "",
                  "| Dosya | Beklenen | TP | FN | FP | Analiz |",
                  "| --- | ---: | ---: | ---: | ---: | --- |"])
    for row in result["results"]:
        score = row["candidate_score"]
        lines.append(f"| {row['file']} | {len(row['expected'])} | {len(score['matched'])} | "
                     f"{len(score['missed'])} | {len(score['false_positives'])} | "
                     f"{'Tamamlandı' if row['complete'] else 'Eksik/hatalı'} |")
    for title, key in (("Tespit edilenler", "matched"), ("Kaçırılan beklenenler", "missed"),
                       ("Yanlış pozitif adaylar", "false_positives")):
        lines.extend(["", f"## {title}", ""])
        entries = []
        for row in result["results"]:
            for item in row["candidate_score"][key]:
                if key == "matched":
                    item = item["finding"]
                line = item.get("line", item.get("start_line", "?"))
                entries.append(f"- {row['file']}, satır {line}: {item.get('cwe') or 'CWE belirtilmedi'}")
        lines.extend(entries or ["Bu ölçümde yok."])
    failed = [r for r in result["results"] if not r["complete"]]
    rejected = sum(len((r["report"] or {}).get("unverified_findings", [])) for r in result["results"])
    lines.extend(["", "## Kapsam ve sınırlar", "",
                  f"- {len(failed)} dosya eksik/hatalı analiz edildi; bunlar temiz kabul edilmedi.",
                  f"- Son turlarda toplam {rejected} aday reddedildi veya kaynak kanıtı eşleşmedi; "
                  "bunlar desteklenen bulgulara dahil edilmedi.",
                  "- Gerçek model ölçümü bu küçük dosyaları kapsar. Büyük dosya parçalama davranışı "
                  "ayrıca sahte yanıtlı otomatik testlerle kontrol edildi; gerçek modelle büyük dosya "
                  "ve bağımsız dış benchmark başarısı ölçülmedi.",
                  "- Ayrıntılı bulgular, doğrulama geçmişi, hata mesajları ve dosya SHA-256 değerleri "
                  "aynı adlı JSON raporundadır."])
    if "general_type_metrics" in result:
        lines.extend(["", "## Ek tür ve konum metrikleri", "",
                      "Bu değerler yukarıdaki eski katı CWE puanının yerine geçirilmez. Merkezi tabloda "
                      "aynı aileye ait CWE'ler tür metriğinde birleştirilir (örn. CWE-94/CWE-95).", ""])
        for title, key in (("Dosyada doğru risk türü", "general_type_metrics"),
                           ("Doğru tür ve tam satır aralığı", "exact_type_line_metrics"),
                           ("Ajan destekli doğru tür ve satır", "supported_type_line_metrics")):
            metric = result[key]
            lines.append(f"- {title}: TP={metric['true_positives']}, FN={metric['false_negatives']}, "
                         f"FP={metric['false_positives']}, tespit={percent(metric['detection_rate'])}.")
        lines.extend(["", "### Aşama hataları", "", "Teknik olarak tamamlanmayan dosyalarda modelin farkındalığı "
                      "kesin değerlendirilemez; ham yanıt izi olmayan kaçırmalar teknik hatayla birlikte okunmalıdır.", ""])
        for key, value in result["diagnostic_counts"].items():
            lines.append(f"- {key}: {value}")
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", default="tests/corpus/manifest.json")
    parser.add_argument("--root", help="Yerel dış koleksiyonun kök klasörü; otomatik indirme yok")
    parser.add_argument("--limit", type=int, help="Yalnızca ilk N dosyayı ölç")
    parser.add_argument("--output", default="evaluation_results/latest.json")
    parser.add_argument("--overwrite", action="store_true", help="Var olan çıktıların üzerine açıkça yaz")
    args = parser.parse_args()
    try:
        cases, root = load_manifest(args.manifest, args.root)
        if args.limit is not None:
            if args.limit < 1:
                raise ValueError("limit en az 1 olmalı.")
            cases = cases[:args.limit]
        output = Path(args.output)
        if output.suffix.lower() != ".json":
            raise ValueError("Çıktı dosyasının uzantısı .json olmalı.")
        summary = output.with_suffix(".md")
        if not args.overwrite and (output.exists() or summary.exists()):
            raise ValueError("Önceki sonuç dosyası var. Yeni bir çıktı adı seçin; bilinçli değiştirmek için --overwrite kullanın.")
        result = evaluate(cases, root, on_progress=lambda message: print(message, flush=True))
        output.parent.mkdir(parents=True, exist_ok=True)
        mode = "w" if args.overwrite else "x"
        with output.open(mode, encoding="utf-8") as stream:
            stream.write(json.dumps(result, ensure_ascii=False, indent=2))
        with summary.open(mode, encoding="utf-8") as stream:
            stream.write(evaluation_markdown(result))
        print(json.dumps({k: result[k] for k in ("cases_total", "cases_complete", "candidate_metrics", "supported_metrics")},
                         ensure_ascii=False, indent=2))
        print(f"Ayrıntılı sonuç: {output.resolve()}")
        print(f"Okunabilir özet: {summary.resolve()}")
        return 0 if result["cases_complete"] == result["cases_total"] else 2
    except (OSError, ValueError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    raise SystemExit(main())
