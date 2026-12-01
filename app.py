"""Streamlit Türkçe kullanıcı arayüzü. Çalıştırma: python -m streamlit run app.py"""

import hashlib
import json

import streamlit as st

import config
from ollama_client import AnalysisError
from pipeline import decode_source, report_text, run_scan

st.set_page_config(page_title="Mini ZeroDay Detector", page_icon="🛡️", layout="wide")
st.title("Mini ZeroDay Detector")
st.caption("Offline Agentic AI Security Scanner")
st.info("Python kaynak kodunu iki yerel ajanla statik olarak inceleyin. Yüklenen kod çalıştırılmaz.")
with st.sidebar:
    st.subheader("Yerel çalışma")
    st.text(f"Model: {config.OLLAMA_MODEL}")
    st.text(f"Ollama: {config.OLLAMA_URL}")
    st.caption("Analiz → Doğrulama → Gerekirse bir yeniden inceleme → Rapor")
    st.caption(f"Dosya sınırı: {config.MAX_SOURCE_BYTES // 1000} KB / {config.MAX_SOURCE_LINES} satır. Büyük dosyalar AST sınırları gözetilerek parçalanır.")
    st.caption("Kaynak dosya diske kaydedilmez. Kod yerel Ollama servisine gönderilir.")


def show_finding(finding):
    with st.container(border=True):
        st.text(f"Olası güvenlik açığı: {finding['name']}")
        st.text(f"Risk: {finding['risk']} · CWE: {finding.get('cwe') or 'Belirtilmedi'}"
                f" · OWASP: {finding.get('owasp') or 'Belirtilmedi'}")
        st.text(f"Dosya: {finding.get('filename', uploaded.name)} · Satır: {finding['line']}")
        st.caption("Gerçek kaynaktaki ilgili satır(lar)")
        st.code(finding["code"], language="python")
        if not finding.get("evidence_valid", True):
            st.caption("Modelin kaynakla eşleşmeyen alıntısı")
            st.code(finding.get("evidence", ""), language="python")
        # Model çıktısı HTML olarak yorumlanmaz.
        for title, key in [("Açıklama", "description"), ("Tespit gerekçesi", "reason"),
                           ("Önerilen düzeltme (elle kontrol edin)", "fix"),
                           ("Kaynak kanıtı kontrolü", "evidence_check"),
                           ("Satır eşleştirme yöntemi", "location_normalization"),
                           ("CWE kaynağı", "cwe_source"),
                           ("İşlem-tür dayanağı kontrolü", "grounding_reason"),
                           ("Doğrulama durumu", "verification_status"),
                           ("Doğrulama gerekçesi", "verification_reason")]:
            st.text(f"{title}: {finding.get(key, '')}")

uploaded = st.file_uploader("İncelenecek Python dosyası", type=["py"])
if uploaded is None:
    st.session_state.pop("scan_result", None)
    st.session_state.pop("source_key", None)
    st.caption("Başlamak için bir .py dosyası yükleyin. tests klasöründe eğitim örnekleri bulunur.")
else:
    raw = uploaded.getvalue()
    source_key = (uploaded.name, hashlib.sha256(raw).hexdigest(), config.OLLAMA_MODEL, config.REPORT_VERSION)
    if st.session_state.get("source_key") != source_key:
        st.session_state.pop("scan_result", None)
        st.session_state["source_key"] = source_key
    try:
        if not uploaded.name.lower().endswith(".py"):
            raise AnalysisError("Yalnızca .py dosyaları desteklenir.")
        source = decode_source(raw)
    except AnalysisError as exc:
        st.error(str(exc))
        st.stop()
    st.subheader("Kaynak kod")
    st.code(source, language="python", line_numbers=True)
    if st.button("Analiz Et", type="primary"):
        st.session_state.pop("scan_result", None)
        with st.status("Analiz başlatılıyor…", expanded=True) as status:
            try:
                result = run_scan(source, uploaded.name, on_progress=st.write)
            except AnalysisError as exc:
                status.update(label="Analiz tamamlanamadı", state="error")
                st.error(str(exc))
            else:
                st.session_state["scan_result"] = result
                status.update(label="Analiz tamamlandı", state="complete", expanded=False)
    report = st.session_state.get("scan_result")
    if report:
        st.subheader("Güvenlik raporu")
        st.write(report["summary"])
        st.caption(report["notice"])
        if report.get("model_digest"):
            st.caption(f"Model: {report['model']} · digest {report['model_digest'][:19]}")
        if report.get("secrets_masked"):
            st.caption(f"{report['secrets_masked']} sabit gizli değer rapor ve indirmelerde maskelendi.")
        if report["warning"]:
            st.warning(report["warning"])
        coverage = report.get("coverage")
        if coverage:
            st.caption(f"Analiz kapsamı: {coverage['chunks_completed']}/{coverage['chunks_total']} parça, "
                       f"{coverage['lines_analyzed']}/{coverage['lines_total']} satır. "
                       "İşlenen satır sayısı tüm risklerin bulunduğu anlamına gelmez.")
        for error in report.get("errors", []):
            st.error(f"Parça {error['chunk_id']} (satır {error['start_line']}–{error['end_line']}): {error['message']}")
        for finding in report["findings"]:
            show_finding(finding)
        if report.get("unverified_findings"):
            with st.expander(f"Reddedilen / kaynak dayanağı doğrulanamayan adaylar ({len(report['unverified_findings'])})", expanded=False):
                st.caption("Bu adaylar desteklenen güvenlik bulgularına dahil edilmedi.")
                for finding in report["unverified_findings"]:
                    show_finding(finding)
        if report.get("structure"):
            with st.expander("AST yapı özeti (sezgisel)"):
                st.json(report["structure"])
        if report.get("ast_candidates"):
            with st.expander("AST işlem adayları (tek başına açık değildir)"):
                st.caption("Bu liste modelin risk kararı değildir. Yetersiz kanıtlı bulgular kesin tespit sayılmaz.")
                st.json(report["ast_candidates"])
        with st.expander("Ajan akışı"):
            for step in report["steps"]:
                st.text(step)
        left, right = st.columns(2)
        left.download_button("JSON raporunu indir", json.dumps(report, ensure_ascii=False, indent=2),
                             file_name="guvenlik_raporu.json", mime="application/json")
        right.download_button("TXT raporunu indir", report_text(report),
                              file_name="guvenlik_raporu.txt", mime="text/plain")
