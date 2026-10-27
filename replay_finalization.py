"""Kaydedilmiş gerçek Qwen yanıtlarıyla yalnız deterministik son rapor katmanını yeniden yürütür.

LLM çağrısı yapmaz. Önceki kayıt değiştirilmez. Beklentiler karara değil yalnız puanlamaya gider.
"""

import argparse
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path

import config
from grounding import ground_findings
from evaluate import calculate_metrics, diagnose_row, evaluation_markdown, match_findings, match_types


def refinalize(report):
    report = deepcopy(report)
    raw = []
    for finding in report["findings"] + report.get("unverified_findings", []):
        finding["verification_status"] = finding.get("pre_grounding_status", finding["verification_status"])
        # Kaydedilmiş, modelden gelen son gerekçe geri yüklenir; model yanıtına yeni metin eklenmez.
        for turn in reversed(report["history"]):
            original = next((f for f in turn["findings"] if f.get("candidate_id") == finding.get("candidate_id")
                             and f["line"] == finding["line"] and f.get("category") == finding.get("category")), None)
            if original:
                review = next(r for r in turn["verification"]["reviews"] if r["id"] == original["id"])
                finding["verification_reason"] = review["reason"]
                break
        for key in ("pre_grounding_status", "grounding_reason", "operation_supported", "analysis_ever_risky"):
            finding.pop(key, None)
        raw.append(finding)
    grounded = ground_findings(raw, report["ast_candidates"], report["history"])
    report["findings"] = [f for f in grounded if f["evidence_valid"] and f.get("operation_supported", True) and f["verification_status"] != "Reddedildi"]
    report["unverified_findings"] = [f for f in grounded if f not in report["findings"]]
    report["report_version"] = config.REPORT_VERSION
    supported = sum(f["verification_status"] == "Destekleniyor" for f in report["findings"])
    report["summary"] = (f"{len(report['findings'])} inceleme adayı: {supported} ajan destekli, "
                         f"{len(report['findings']) - supported} belirsiz. Kesin açık ispatı değildir.")
    return report


def replay(data):
    data = deepcopy(data)
    for row in data["results"]:
        row["report"] = refinalize(row["report"])
        findings = row["report"]["findings"]
        supported = [f for f in findings if f["verification_status"] == "Destekleniyor"]
        row["candidate_score"] = match_findings(row["expected"], findings)
        row["supported_score"] = match_findings(row["expected"], supported)
        row["general_score"] = match_types(row["expected"], findings, False)
        row["line_score"] = match_types(row["expected"], findings)
        row["supported_line_score"] = match_types(row["expected"], supported)
        row["diagnostics"] = diagnose_row(row["expected"], row["report"])
    for name, key in (("candidate_metrics", "candidate_score"), ("supported_metrics", "supported_score"),
                      ("general_type_metrics", "general_score"), ("exact_type_line_metrics", "line_score"),
                      ("supported_type_line_metrics", "supported_line_score")):
        data[name] = calculate_metrics(data["results"], key)
    keys = next(iter(data["results"]))["diagnostics"].keys() if data["results"] else []
    data["diagnostic_counts"] = {k: sum(len(r["diagnostics"][k]) for r in data["results"])
                                 for k in keys if not k.startswith("raw_model_")}
    data["mode"] = "replay_of_real_local_model_finalization"
    data["finalized_at"] = datetime.now(timezone.utc).isoformat()
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", default="evaluation_results/qwen3b-grounded-v5.json")
    parser.add_argument("--output", default="evaluation_results/qwen3b-final-v6.json")
    args = parser.parse_args()
    source, output = Path(args.input), Path(args.output)
    if output.suffix.lower() != ".json" or output.exists() or output.with_suffix(".md").exists():
        parser.error("Yeni bir .json çıktı adı gerekli; önceki kayıtların üzerine yazılmaz.")
    data = replay(json.loads(source.read_text(encoding="utf-8")))
    data["replay_source"] = {"file": str(source), "sha256": hashlib.sha256(source.read_bytes()).hexdigest()}
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    output.with_suffix(".md").write_text(evaluation_markdown(data), encoding="utf-8")
    print(json.dumps({k: data[k] for k in ("mode", "candidate_metrics", "supported_metrics", "exact_type_line_metrics", "supported_type_line_metrics", "diagnostic_counts")}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
