"""Analiz → doğrulama → koşullu tek tekrar → nihai rapor."""

import ast
from datetime import datetime, timezone
from io import BytesIO
import tokenize

import config
from analyzer import analyze
from evidence import check_evidence, deduplicate
from ollama_client import AnalysisError, check_model, scan_budget
from source_context import make_chunks
from risk_candidates import find_candidates, mask_secrets, secret_literals
from grounding import ground_findings
from taxonomy import OWASP
from verifier import verify

NO_FINDINGS = "Güvenlik açığı tespit edilemedi; bu sonuç kodun tamamen güvenli olduğunu garanti etmez."


def validate_source(source):
    if not source.strip():
        raise AnalysisError("Lütfen boş olmayan bir Python dosyası seçin.")
    if len(source.encode("utf-8")) > config.MAX_SOURCE_BYTES or len(source.splitlines()) > config.MAX_SOURCE_LINES:
        raise AnalysisError(f"Dosya en fazla {config.MAX_SOURCE_BYTES // 1000} KB ve {config.MAX_SOURCE_LINES} satır olmalı. Dosyayı küçültün.")
    try:
        # Yalnızca sözdizimi ağacı oluşturulur; kaynak asla çalıştırılmaz.
        ast.parse(source)
    except (SyntaxError, ValueError, RecursionError, MemoryError) as exc:
        # Aşırı iç içe ifadeler CPython ayrıştırıcısında MemoryError üretir; arayüz çökmemeli.
        line = getattr(exc, "lineno", None)
        raise AnalysisError(f"Python sözdizimi okunamadı (satır: {line or '?'}). Dosyayı kontrol edin.") from exc


def decode_source(data):
    if len(data) > config.MAX_SOURCE_BYTES:
        raise AnalysisError(f"Yüklenen dosya boyut sınırını aşıyor ({config.MAX_SOURCE_BYTES // 1000} KB).")
    try:
        encoding, _ = tokenize.detect_encoding(BytesIO(data).readline)
        source = data.decode(encoding)
    except (SyntaxError, UnicodeError, LookupError) as exc:
        raise AnalysisError("Dosya karakter kodlaması okunamadı. UTF-8 olarak kaydedin.") from exc
    validate_source(source)
    return source


def run_scan(source, filename, on_progress=None):
    with scan_budget() as budget:
        report = _run_scan(source, filename, on_progress)
    report["budget"] = {"llm_calls": budget.used_calls, "max_llm_calls": config.MAX_LLM_CALLS,
                        "max_scan_seconds": config.MAX_SCAN_SECONDS, "exhausted": budget.exhausted}
    if budget.exhausted:
        report["warning"] = "\n".join(filter(None, [report["warning"],
            "Süre/çağrı bütçesi doldu; kalan parçalar analiz edilmedi (OWASP LLM10 sınırı)."]))
    # OWASP LLM02 / CWE-532: indirilen JSON/TXT raporu sabit parola/anahtar değerlerini taşımaz.
    secrets = secret_literals(source)
    report = mask_secrets(report, secrets)
    report["secrets_masked"] = len(secrets)
    return report


def _run_scan(source, filename, on_progress=None):
    validate_source(source)
    chunks, structure = make_chunks(source)
    candidates = find_candidates(source, filename)
    progress = on_progress or (lambda message: None)
    progress("Yerel Ollama ve model kontrol ediliyor…")
    model_info = check_model()
    model_info = model_info if isinstance(model_info, dict) else {}
    steps = []
    collected = []
    history = []
    warnings = []
    errors = []
    completed = 0
    analyzed_lines = 0
    for chunk in chunks:
        chunk["risk_candidates"] = [c for c in candidates if chunk["start_line"] <= c["line"] <= chunk["end_line"]]
        chunk_id = chunk["id"]
        prefix = f"Parça {chunk_id}/{len(chunks)} (satır {chunk['start_line']}–{chunk['end_line']})"
        warnings.extend(chunk["warnings"])
        feedback = None
        try:
            if len(chunk["risk_candidates"]) > config.MAX_CANDIDATES_PER_CHUNK:
                raise AnalysisError("Bu parçada çok fazla AST adayı var; parça boyutunu küçültün.")
            for attempt in range(2):
                label = "İlk analiz" if attempt == 0 else "Yeniden inceleme (1/1)"
                progress(f"{prefix} — {label}: Security Analyzer çalışıyor…")
                findings = analyze(source, feedback, context=chunk)
                steps.append(f"{prefix} — {label}: {len(findings)} aday bulgu.")
                checks = {f["id"]: check_evidence(source, f, chunk["start_line"], chunk["end_line"])
                          for f in findings}
                progress(f"{prefix} — Security Verifier kaynak kodu ve kanıtları karşılaştırıyor…")
                verification = verify(source, findings, context=chunk)
                # Model eşleşmeyen alıntıyı desteklese bile programatik kontrol geçersiz kılar.
                for review in verification["reviews"]:
                    if not checks[review["id"]]["valid"]:
                        review["status"] = "Reddedildi"
                        review["reason"] = checks[review["id"]]["reason"]
                        verification["request_reanalysis"] = True
                steps.append(f"{prefix} — Doğrulama tamamlandı.")
                history.append({"chunk_id": chunk_id, "attempt": attempt + 1, "findings": findings,
                                "evidence_checks": checks, "verification": verification,
                                "analysis_trace": chunk.get("analysis_trace", []),
                                "verification_trace": chunk.get("verification_trace", [])})
                uncertain = any(r["status"] != "Destekleniyor" for r in verification["reviews"])
                needs_review = verification["request_reanalysis"] or uncertain
                if not needs_review:
                    break
                if attempt == 0:
                    # Geri bildirim de bağlam bütçesini tüketir; kaynak alıntıları yeniden çoğaltılmaz.
                    feedback = {
                        "previous_findings": [{"id": f["id"], "line": f["line"], "name": f["name"][:80]}
                                              for f in findings[:5]],
                        "reviews": [{"id": r["id"], "status": r["status"], "reason": r["reason"][:160]}
                                    for r in verification["reviews"][:5]],
                        "feedback": verification["feedback"][:320],
                    }
                    if len(findings) > 5 or len(verification["feedback"]) > 320:
                        warnings.append("Yeniden inceleme geri bildirimi bağlam sınırı nedeniyle kısaltıldı.")
                    steps.append(f"{prefix} — Doğrulayıcı geri bildirimiyle tek yeniden inceleme istendi.")
        except AnalysisError as exc:
            errors.append({"chunk_id": chunk_id, "start_line": chunk["start_line"],
                           "end_line": chunk["end_line"], "message": str(exc),
                           "raw_model_response": getattr(exc, "raw_response", None),
                           "analysis_trace": chunk.get("analysis_trace", []),
                           "verification_trace": chunk.get("verification_trace", [])})
            progress(f"{prefix} — Bu parça tamamlanamadı: {exc}")
            continue
        completed += 1
        analyzed_lines += chunk["end_line"] - chunk["start_line"] + 1
        if needs_review:
            warnings.append(f"Parça {chunk_id}: Tek yeniden inceleme hakkı kullanıldı; belirsizlikler sürüyor. Elle inceleme gereklidir.")
        reviews = {r["id"]: r for r in verification["reviews"]}
        for finding in findings:
            check = checks[finding["id"]]
            collected.append({**finding, "filename": filename, "chunk_id": chunk_id,
                              "code": check["source_code"], "evidence_valid": check["valid"],
                              "evidence_check": check["reason"],
                              "verification_status": reviews[finding["id"]]["status"],
                              "verification_reason": reviews[finding["id"]]["reason"],
                              "owasp": OWASP.get(finding.get("category"), ""),
                              "label": "Olası güvenlik açığı"})
    unique = deduplicate(ground_findings(collected, candidates, history))
    final_findings = [f for f in unique if f["evidence_valid"] and f.get("operation_supported", True) and f["verification_status"] != "Reddedildi"]
    unverified = [f for f in unique if not f["evidence_valid"] or not f.get("operation_supported", True) or f["verification_status"] == "Reddedildi"]
    if errors:
        warnings.append("Bazı parçalar analiz edilemedi. Sonuç eksiktir; bulgu olmaması güvenli sonuç olarak yorumlanamaz.")
    if final_findings:
        supported_count = sum(f["verification_status"] == "Destekleniyor" for f in final_findings)
        summary = (f"{len(final_findings)} inceleme adayı: {supported_count} ajan destekli, "
                   f"{len(final_findings) - supported_count} belirsiz. Kesin açık ispatı değildir.")
    elif errors:
        summary = "Analiz tamamlanamadı; güvenlik açığı bulunmadığı sonucu çıkarılamaz."
    elif unverified:
        summary = f"{len(unverified)} aday bulgu reddedildi veya kaynak kanıtı eşleşmedi; elle inceleyin."
    else:
        summary = NO_FINDINGS
    return {
        "report_version": config.REPORT_VERSION,
        "filename": filename, "model": config.OLLAMA_MODEL,
        "model_digest": model_info.get("digest"),
        "created_at": datetime.now(timezone.utc).isoformat(),
        "summary": summary,
        "notice": "Bu statik yapay zekâ analizi açıkları kesin olarak kanıtlamaz; insan incelemesi gerektirir.",
        "warning": "\n".join(dict.fromkeys(warnings)), "steps": steps, "history": history,
        "findings": final_findings, "unverified_findings": unverified, "errors": errors,
        "ast_candidates": candidates,
        "coverage": {"chunks_total": len(chunks), "chunks_completed": completed,
                     "lines_total": len(source.splitlines()), "lines_analyzed": analyzed_lines,
                     "complete": not errors, "context_limited": any(c["warnings"] for c in chunks)},
        "structure": {"functions": structure["functions"], "classes": structure["classes"],
                      "imports": structure["imports"], "limitation": structure["limitation"]},
    }


def report_text(report):
    lines = ["Mini ZeroDay Detector — Güvenlik Raporu",
             f"Dosya: {report['filename']}", f"Model: {report['model']}",
             f"Model digest: {report.get('model_digest') or 'bilinmiyor'}",
             f"Tarih (UTC): {report['created_at']}", report["summary"], report["notice"]]
    if report["warning"]:
        lines.append(report["warning"])
    coverage = report.get("coverage")
    if coverage:
        lines.append(f"Analiz kapsamı: {coverage['chunks_completed']}/{coverage['chunks_total']} parça, "
                     f"{coverage['lines_analyzed']}/{coverage['lines_total']} satır.")
    for finding in report["findings"] + report.get("unverified_findings", []):
        title = "Reddedilen / kaynak kanıtı eşleşmeyen aday" if finding["verification_status"] == "Reddedildi" else "Olası güvenlik açığı"
        lines.extend(["", f"{title}: {finding['name']}",
                      f"Risk: {finding['risk']}", f"Satır {finding['line']}: {finding['code']}",
                      f"Dosya: {finding.get('filename', report['filename'])}",
                      f"CWE: {finding.get('cwe') or 'Belirtilmedi'}",
                      f"OWASP: {finding.get('owasp') or 'Belirtilmedi'}",
                      f"Model alıntısı: {finding.get('evidence', '')}",
                      f"Programatik kanıt kontrolü: {finding.get('evidence_check', '')}",
                      f"Açıklama: {finding['description']}", f"Tespit gerekçesi: {finding['reason']}",
                      f"Güvenli düzeltme: {finding['fix']}",
                      f"Doğrulama: {finding['verification_status']}",
                      f"Doğrulama gerekçesi: {finding['verification_reason']}"])
    for error in report.get("errors", []):
        lines.append(f"Tamamlanamayan parça {error['chunk_id']}: {error['message']}")
    lines.extend(["", "Ajan akışı:", *report["steps"]])
    return "\n".join(lines)
