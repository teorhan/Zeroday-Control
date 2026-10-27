"""Streamlit kuruluysa arayüzü tarayıcı ve gerçek model olmadan kontrol eder."""

import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from ollama_client import AnalysisError
from pipeline import NO_FINDINGS


@unittest.skipUnless(importlib.util.find_spec("streamlit"), "Streamlit kurulu değil")
class AppTests(unittest.TestCase):
    def setUp(self):
        from streamlit.testing.v1 import AppTest
        self.app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py"), default_timeout=15)

    def test_initial_screen(self):
        app = self.app.run()
        self.assertEqual(len(app.exception), 0)
        self.assertEqual(app.title[0].value, "Mini ZeroDay Detector")

    def test_upload_analysis_and_stale_result_reset(self):
        upload = SimpleNamespace(name="safe.py", getvalue=lambda: b"print('hello')")
        report = {
            "filename": "safe.py", "model": "test", "created_at": "test",
            "summary": NO_FINDINGS, "notice": "Statik analiz", "warning": "",
            "steps": ["Doğrulama tamamlandı"], "findings": [],
        }
        with patch("streamlit.file_uploader", return_value=upload), \
                patch("pipeline.run_scan", return_value=report) as scan:
            self.app.run()
            self.app.button[0].click().run()
            self.assertEqual(len(self.app.exception), 0)
            scan.assert_called_once()
            self.assertEqual(self.app.session_state["scan_result"]["summary"], NO_FINDINGS)
            upload.getvalue = lambda: b"print('changed')"
            self.app.run()
            self.assertNotIn("scan_result", self.app.session_state)

    def test_analysis_failure_is_displayed(self):
        upload = SimpleNamespace(name="safe.py", getvalue=lambda: b"pass")
        with patch("streamlit.file_uploader", return_value=upload), \
                patch("pipeline.run_scan", side_effect=AnalysisError("Yerel Ollama kullanılamıyor")):
            self.app.run()
            self.app.button[0].click().run()
            self.assertEqual(len(self.app.exception), 0)
            self.assertIn("Ollama", self.app.error[0].value)
            self.assertNotIn("scan_result", self.app.session_state)

    def test_evidence_rejection_and_partial_coverage_are_visible(self):
        upload = SimpleNamespace(name="source.py", getvalue=lambda: b"pass")
        candidate = {"name": "Code Injection", "risk": "Yüksek", "cwe": "CWE-95",
                     "filename": "source.py", "line": 1, "code": "pass", "evidence": "eval(data)",
                     "evidence_valid": False, "evidence_check": "Kaynak alıntısı eşleşmedi",
                     "description": "Olası risk", "reason": "Model iddiası", "fix": "Elle inceleyin",
                     "verification_status": "Reddedildi", "verification_reason": "Kanıt eşleşmiyor"}
        report = {"filename": "source.py", "model": "test", "created_at": "test", "steps": [],
                  "summary": "Analiz eksik", "notice": "Statik analiz", "warning": "Kısmi sonuç",
                  "findings": [], "unverified_findings": [candidate],
                  "coverage": {"chunks_completed": 1, "chunks_total": 2, "lines_analyzed": 1, "lines_total": 2},
                  "errors": [{"chunk_id": 2, "start_line": 2, "end_line": 2, "message": "Bağlam sığmadı"}]}
        with patch("streamlit.file_uploader", return_value=upload), patch("pipeline.run_scan", return_value=report):
            self.app.run()
            self.app.button[0].click().run()
            self.assertEqual(len(self.app.exception), 0)
            self.assertIn("Bağlam sığmadı", self.app.error[0].value)
            self.assertTrue(any("CWE-95" in item.value for item in self.app.text))
            self.assertTrue(any("Reddedilen" in item.label for item in self.app.expander))

    def test_non_python_upload_is_refused(self):
        upload = SimpleNamespace(name="source.js", getvalue=lambda: b"pass")
        with patch("streamlit.file_uploader", return_value=upload):
            self.app.run()
            self.assertEqual(len(self.app.exception), 0)
            self.assertIn(".py", self.app.error[0].value)


if __name__ == "__main__":
    unittest.main()
