"""Eski kayıtları değiştirmeden neden sınıflaması. Bu araç LLM çağırmaz."""

from collections import Counter
import hashlib
import json
from pathlib import Path

from taxonomy import CWE_FAMILY, category_from_name

LABELS = {
    "not_reported": "Model güvenlik açığını kaydedilmiş yanıtta belirtmedi / türü yanlış tanıdı",
    "wrong_line": "Doğru tür, yanlış satır",
    "evidence_format": "Doğru tür, yanlış biçimlendirilmiş veya uydurulmuş kanıt",
    "wrong_cwe": "Doğru tür, yanlış CWE",
    "verifier_rejection": "Doğrulayıcı doğru kaynaklı adayı reddetti veya yeniden incelemede kaybettirdi",
    "false_alarm": "Güvenli dosyada model yanlış alarmı",
    "technical": "JSON/bağlam/bağlantı gibi teknik hata",
}


def audit(paths):
    runs = []
    for path in paths:
        data = json.loads(path.read_text(encoding="utf-8"))
        events = []
        for row in data["results"]:
            report = row.get("report") or {}
            raw = []
            for turn in report.get("history", []):
                for finding in turn["findings"]:
                    check = turn.get("evidence_checks", {}).get(str(finding["id"]), {})
                    review = next((v for v in turn["verification"]["reviews"] if v["id"] == finding["id"]), {})
                    raw.append({**finding, "attempt": turn["attempt"], "check": check, "review": review})
            for target in row["candidate_score"]["missed"]:
                family = CWE_FAMILY.get(target["cwe"])
                relevant = [f for f in raw if (category_from_name(f["name"]) or CWE_FAMILY.get(f["cwe"])) == family]
                flags = []
                if not row["complete"]:
                    flags.append("technical")
                if not relevant:
                    flags.append("not_reported")
                else:
                    located = [f for f in relevant if target["start_line"] <= f["line"] <= target["end_line"]]
                    if not located:
                        flags.append("wrong_line")
                    else:
                        # En az bir turdaki geçerli kanıtı, sonraki turdaki bozuk alıntı gizlemez.
                        valid = [f for f in located if f["check"].get("valid")]
                        if not valid:
                            flags.append("evidence_format")
                        if all(f["cwe"] != target["cwe"] for f in located):
                            flags.append("wrong_cwe")
                        if valid and any(f["review"].get("status") in {"Reddedildi", "Şüpheli", "Yetersiz kanıt"} for f in valid):
                            flags.append("verifier_rejection")
                    if any(f["cwe"] != target["cwe"] for f in relevant) and "wrong_cwe" not in flags:
                        flags.append("wrong_cwe")
                # Birincil sınıf kayıp zincirindeki ilk görünür engeldir; ikincil nedenler ayrıca saklanır.
                primary = flags[0] if flags else "verifier_rejection"
                events.append({"file": row["file"], "expected": target, "primary": primary,
                               "flags": flags or [primary], "related_candidates": relevant,
                               "errors": report.get("errors", [])})
            if not row["expected"] and raw:
                events.append({"file": row["file"], "primary": "false_alarm", "flags": ["false_alarm"],
                               "raw_claims": len(raw), "accepted_false_positives": len(row["candidate_score"]["false_positives"])})
        counts = Counter(e["primary"] for e in events)
        flags = Counter(flag for e in events for flag in set(e["flags"]))
        runs.append({"file": path.name, "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                     "primary_counts": {k: counts[k] for k in LABELS},
                     "overlapping_flags": {k: flags[k] for k in LABELS}, "events": events})
    return {"labels": LABELS, "method": "Her kaçırılan beklenen açık ve ham yanlış alarm üretilen her güvenli dosya "
            "bir olaydır. Turlar birleştirilir; aynı güvenli dosyadaki birden fazla iddia ayrı olay sayılmaz. "
            "Birincil sınıflar ayrık, ikincil bayraklar örtüşebilir. Tür, açık adından (belirsizse CWE ailesinden) "
            "okunur. İç düşünce veya ispat değil, saklanan yanıtların muhafazakâr sınıflamasıdır. "
            "Eski HTTP ham metinleri yoktur; ayrıştırılmış bulgu/tur kayıtları ve hatalar kullanıldı. "
            "Yanlış ek tür iddiaları JSON tur geçmişinde korunur; beklenen hatayı ikinci kez saydırmaz.", "runs": runs}


def main():
    paths = [Path("evaluation_results") / (name + ".json") for name in
             ("qwen3b-corpus", "qwen3b-legacy", "qwen3b-recheck")]
    result = audit(paths)
    out = Path("evaluation_results/failure-audit.json")
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    lines = ["# Önceki başarısızlıkların incelemesi", "", result["method"], "",
             "| Hata sınıfı | 40 dosyalık ölçüm | 3 eski örnek | 8 dosyalık kontrol |", "| --- | ---: | ---: | ---: |"]
    for key, label in LABELS.items():
        lines.append(f"| {label} | " + " | ".join(str(r["primary_counts"][key]) for r in result["runs"]) + " |")
    lines.extend(["", "Aşağıda birincil nedenler listelenir. Örtüşen CWE/biçim/satır bayrakları ve "
                  "ilgili orijinal adaylar failure-audit.json içindedir. Kod alıntısının bozuk olması "
                  "tek başına bağımsız doğrulama ajanının mantıksal hata yaptığı şeklinde sayılmadı.", ""])
    for run in result["runs"]:
        lines.extend([f"## {run['file']}", "", f"SHA-256: `{run['sha256']}`", ""])
        lines.extend(f"- {e['file']}: {LABELS[e['primary']]}" for e in run["events"])
    out.with_suffix(".md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(json.dumps([{k: r[k] for k in ("file", "sha256", "primary_counts", "overlapping_flags")} for r in result["runs"]], ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
