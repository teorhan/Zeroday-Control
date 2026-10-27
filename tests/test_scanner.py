"""Gerçek modeli ve güvensiz örnek işlevlerini çalıştırmadan otomatik testler."""

import json
from pathlib import Path
import unittest
from unittest.mock import patch
from urllib.error import URLError

import analyzer
import config
import ollama_client
import pipeline
import verifier

SOURCE = "value = input()\nprint(value)\n"


def finding():
    return {"name": "Deneme bulgusu", "line": 1, "risk": "Orta",
            "description": "Olası risk", "reason": "Statik kanıt", "fix": "Girdiyi doğrula",
            "evidence": "value = input()", "cwe": ""}


def review(status="Destekleniyor", repeat=False):
    return {"reviews": [{"id": 1, "status": status, "reason": "Kaynak incelendi"}],
            "request_reanalysis": repeat, "feedback": "Veri akışını tekrar incele"}


class AnalyzerTests(unittest.TestCase):
    @patch("analyzer.chat_json")
    def test_valid_finding(self, chat):
        chat.return_value = {"findings": [finding()]}
        self.assertEqual(analyzer.analyze(SOURCE)[0]["id"], 1)

    @patch("analyzer.chat_json")
    def test_invalid_fields_are_rejected(self, chat):
        for change in ({"line": 0}, {"line": True}, {"risk": "çok yüksek"},
                       {"description": ""}, {"line": 99}, {"name": None}):
            with self.subTest(change=change):
                chat.return_value = {"findings": [{**finding(), **change}]}
                with self.assertRaises(ollama_client.AnalysisError):
                    analyzer.analyze(SOURCE)

    @patch("analyzer.chat_json", return_value={"findings": []})
    def test_no_fabricated_finding(self, chat):
        self.assertEqual(analyzer.analyze(SOURCE), [])


class VerifierTests(unittest.TestCase):
    @patch("verifier.chat_json")
    def test_all_findings_must_be_reviewed_once(self, chat):
        for reviews in ([], review()["reviews"] * 2, [{**review()["reviews"][0], "id": 2}]):
            chat.return_value = {**review(), "reviews": reviews}
            with self.assertRaises(ollama_client.AnalysisError):
                verifier.verify(SOURCE, [{**finding(), "id": 1}])

    @patch("verifier.chat_json")
    def test_status_validation(self, chat):
        chat.return_value = review(status="Kesin kanıtlandı")
        with self.assertRaises(ollama_client.AnalysisError):
            verifier.verify(SOURCE, [{**finding(), "id": 1}])


class PipelineTests(unittest.TestCase):
    def test_source_validation(self):
        for source in ("", "def :", "a" * (config.MAX_SOURCE_BYTES + 1),
                       "pass\n" * (config.MAX_SOURCE_LINES + 1), "\x00"):
            with self.subTest(source=source[:20]):
                with self.assertRaises(ollama_client.AnalysisError):
                    pipeline.validate_source(source)

    def test_decode(self):
        self.assertEqual(pipeline.decode_source(b"print('ok')"), "print('ok')")
        self.assertIn("ş", pipeline.decode_source("# ş\npass".encode("utf-8-sig")))
        with self.assertRaises(ollama_client.AnalysisError):
            pipeline.decode_source(b"\xff")

    def test_examples_are_parsed_only(self):
        for name in ("safe_example.py", "sql_injection_example.py", "command_injection_example.py"):
            pipeline.decode_source(Path(__file__).with_name(name).read_bytes())

    @patch("pipeline.check_model")
    @patch("pipeline.analyze", return_value=[{**finding(), "id": 1}])
    @patch("pipeline.verify")
    def test_single_retry_and_second_verification(self, verify, analyze, check):
        verify.side_effect = [review("Şüpheli", True), review()]
        report = pipeline.run_scan(SOURCE, "example.py")
        self.assertEqual(analyze.call_count, 2)
        self.assertEqual(verify.call_count, 2)
        self.assertIsNotNone(analyze.call_args.args[1])
        self.assertEqual(report["findings"][0]["code"], "value = input()")
        self.assertEqual(report["warning"], "")
        self.assertIn("Olası güvenlik açığı", pipeline.report_text(report))
        json.dumps(report, ensure_ascii=False)

    @patch("pipeline.check_model")
    @patch("pipeline.analyze", return_value=[{**finding(), "id": 1}])
    @patch("pipeline.verify", return_value=review("Yetersiz kanıt", True))
    def test_retries_bounded_and_uncertainty_preserved(self, verify, analyze, check):
        report = pipeline.run_scan(SOURCE, "example.py")
        self.assertEqual(analyze.call_count, 2)
        self.assertTrue(report["warning"])
        self.assertEqual(report["findings"][0]["verification_status"], "Yetersiz kanıt")

    @patch("pipeline.check_model")
    @patch("pipeline.analyze", return_value=[])
    @patch("pipeline.verify", return_value={"reviews": [], "request_reanalysis": False, "feedback": ""})
    def test_clean_result(self, verify, analyze, check):
        report = pipeline.run_scan(SOURCE, "safe.py")
        self.assertEqual(report["summary"], pipeline.NO_FINDINGS)
        self.assertEqual(analyze.call_count, 1)

    @patch("pipeline.check_model")
    @patch("pipeline.analyze", return_value=[])
    @patch("pipeline.verify")
    def test_empty_result_can_request_reanalysis(self, verify, analyze, check):
        verify.side_effect = [
            {"reviews": [], "request_reanalysis": True, "feedback": "SQL akışını incele"},
            {"reviews": [], "request_reanalysis": False, "feedback": ""},
        ]
        pipeline.run_scan(SOURCE, "safe.py")
        self.assertEqual(analyze.call_count, 2)


class ClientTests(unittest.TestCase):
    @patch("ollama_client.request_json")
    def test_missing_model(self, request):
        request.return_value = {"models": []}
        with self.assertRaisesRegex(ollama_client.AnalysisError, "bulunamadı"):
            ollama_client.check_model()

    @patch("ollama_client.request_json")
    def test_model_response_parsing(self, request):
        for content in ('{"findings": []}', '```json\n{"findings": []}\n```'):
            request.return_value = {"message": {"content": content}}
            self.assertEqual(ollama_client.chat_json("system", "user", {}), {"findings": []})
        for response in ({"message": {"content": "bozuk JSON"}}, {},
                         {"message": {"content": "[]"}}, {"done_reason": "length"}):
            request.return_value = response
            with self.assertRaises(ollama_client.AnalysisError) as failure:
                ollama_client.chat_json("system", "user", {})
            self.assertIsNotNone(failure.exception.raw_response)

    @patch("ollama_client.build_opener")
    def test_network_is_local_and_proxy_disabled(self, build):
        build.return_value.open.return_value.__enter__.return_value.read.return_value = b'{"models": []}'
        ollama_client.request_json("/api/tags")
        request = build.return_value.open.call_args.args[0]
        self.assertEqual(request.full_url, "http://localhost:11434/api/tags")
        self.assertEqual(build.call_args.args[0].proxies, {})
        self.assertIsInstance(build.call_args.args[1], ollama_client.NoRedirect)

    def test_redirect_is_blocked(self):
        with self.assertRaises(ollama_client.AnalysisError):
            ollama_client.NoRedirect().redirect_request(None, None, 302, "", {}, "https://example.org")

    @patch("ollama_client.build_opener")
    def test_connection_failure_has_clear_error(self, build):
        build.return_value.open.side_effect = URLError("offline")
        with self.assertRaisesRegex(ollama_client.AnalysisError, "Ollama"):
            ollama_client.request_json("/api/tags")

    @patch("ollama_client.build_opener")
    def test_invalid_http_json_has_clear_error(self, build):
        build.return_value.open.return_value.__enter__.return_value.read.return_value = b'not JSON'
        with self.assertRaises(ollama_client.AnalysisError):
            ollama_client.request_json("/api/tags")


if __name__ == "__main__":
    unittest.main()
