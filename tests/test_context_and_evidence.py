"""AST, parçalama ve programatik kanıt kontrolleri; yalnızca metin/AST işlenir."""

import ast
import json
from pathlib import Path
import unittest
from unittest.mock import patch

import analyzer
import config
from evidence import check_evidence, deduplicate
from ollama_client import AnalysisError, chat_json
import pipeline
from source_context import encoded_size, inspect_source, make_chunks
import verifier


class ContextTests(unittest.TestCase):
    def test_definitions_aliases_and_function_relations(self):
        source = ('import os as platform\nfrom pickle import loads as decode\n'
                  'class Service:\n    async def handle(self, data):\n'
                  '        return helper(data)\n\ndef helper(blob):\n    return decode(blob)\n')
        _, summary = inspect_source(source)
        self.assertEqual(summary["classes"][0]["name"], "Service")
        self.assertEqual(summary["functions"][0]["name"], "Service.handle")
        self.assertEqual(summary["functions"][0]["parameters"], ["self", "data"])
        call = next(c for c in summary["calls"] if c["target"] == "helper")
        self.assertEqual(call["possible_local_definitions"], [7])
        self.assertIn("pickle.loads", [c["target"] for c in summary["attention_calls"]])

    def test_input_reads_assignments_and_decorators(self):
        source = ('import sys\nfrom flask import request as req\n'
                  '@decorator\ndef handle():\n    value = req.args.get("q")\n'
                  '    other: str = sys.argv[1]\n    return value + other\n')
        _, summary = inspect_source(source)
        self.assertEqual(summary["functions"][0]["line"], 3)
        names = {item["name"] for item in summary["possible_input_reads"]}
        self.assertIn("sys.argv", names)
        self.assertIn("flask.request.args", names)
        self.assertTrue(any(a["targets"] == ["value"] for a in summary["assignments"]))

    def test_small_file_is_whole(self):
        source = "def helper(value):\n    return value + 1\n"
        chunks, _ = make_chunks(source)
        self.assertEqual(len(chunks), 1)
        self.assertEqual(chunks[0]["source_lines"], analyzer.source_payload(source))

    def test_large_file_coverage_and_function_boundaries(self):
        source = "\n\n".join(f"def f{i}(value):\n    result = value + {i}\n    return result" for i in range(60))
        chunks, summary = make_chunks(source)
        self.assertGreater(len(chunks), 1)
        numbers = [entry["line"] for c in chunks for entry in c["source_lines"]]
        self.assertEqual(numbers, list(range(1, len(source.splitlines()) + 1)))
        for c in chunks:
            self.assertLessEqual(encoded_size(c["source_lines"]), config.CHUNK_SOURCE_BYTES)
            self.assertFalse(any(f["line"] <= c["end_line"] < f["end_line"] for f in summary["functions"]))

    def test_large_function_warns_and_keeps_related_imports(self):
        source = "import os\n\ndef huge(value):\n" + "    value = value + 'x'\n" * 180 + "    return value\n"
        chunks, _ = make_chunks(source)
        self.assertGreater(len(chunks), 1)
        self.assertTrue(any(c["warnings"] for c in chunks))
        self.assertIn({"line": 1, "code": "import os"}, chunks[-1]["context_lines"])

    def test_called_function_context_and_aliases(self):
        source = "def target(value):\n    return value\n\n" + "# filler\n" * 180 + "def caller(value):\n    return target(value)\n"
        chunks, _ = make_chunks(source)
        self.assertGreater(len(chunks), 1)
        self.assertTrue(any(e["line"] == 1 for e in chunks[-1]["context_lines"]))

    def test_import_context_limit_is_visible(self):
        source = "\n".join(f"import module_{i}" for i in range(100)) + "\ndef f():\n    return 1\n"
        chunks, _ = make_chunks(source)
        self.assertGreater(len(chunks), 1)
        self.assertTrue(any("kısaltıldı" in warning for chunk in chunks for warning in chunk["warnings"]))

    def test_single_oversized_line_rejected(self):
        with self.assertRaisesRegex(AnalysisError, "tek başına"):
            make_chunks("value = '" + "x" * config.CHUNK_SOURCE_BYTES + "'")

    def test_source_is_never_executed(self):
        # Bu kaynak yürütülse test bozulur; yalnızca AST oluşturulur.
        source = "raise RuntimeError('Bu kaynak çalıştırılmamalı')\n"
        pipeline.validate_source(source)
        make_chunks(source)

    @patch("pipeline.check_model")
    def test_deep_structure_fails_before_model_call(self, model):
        source = "value = obj" + ".child" * 1500
        with self.assertRaises(AnalysisError):
            pipeline.run_scan(source, "deep.py")
        model.assert_not_called()


class EvidenceTests(unittest.TestCase):
    def test_exact_quote_and_multiline(self):
        source = "def f():\n    result = 1\n    return result\n"
        self.assertTrue(check_evidence(source, {"line": 2, "evidence": "result = 1\nreturn result"})["valid"])
        for f in ({"line": 0, "evidence": "x"}, {"line": 9, "evidence": "x"},
                  {"line": 2, "evidence": "result = 2"}, {"line": 2, "evidence": ""}):
            self.assertFalse(check_evidence(source, f)["valid"])

    def test_context_only_line_cannot_be_primary_evidence(self):
        self.assertFalse(check_evidence("a = 1\nb = 2", {"line": 1, "evidence": "a = 1"}, 2, 2)["valid"])

    def test_quotes_and_multiline_chunk_end_are_not_rewritten(self):
        self.assertFalse(check_evidence('value = "x"', {"line": 1, "evidence": "value = 'x'"})["valid"])
        check = check_evidence("a = 1\nb = 2", {"line": 1, "evidence": "a = 1\nb = 2"}, 1, 1)
        self.assertFalse(check["valid"])
        self.assertEqual(check["source_code"], "a = 1")

    def test_exact_call_fragment_and_markdown_frame(self):
        source = 'def f(db, value):\n    return db.execute("SELECT ?", (value,))\n'
        for quote in ('db.execute("SELECT ?", (value,))', '```python\nreturn db.execute("SELECT ?", (value,))\n```'):
            check = check_evidence(source, {"line": 2, "evidence": quote})
            self.assertTrue(check["valid"])
            self.assertEqual(check["source_code"], source.splitlines()[1])

    def test_duplicate_findings_and_caution(self):
        f = {"filename": "a.py", "line": 3, "name": "SQL", "cwe": "CWE-89",
             "chunk_id": 1, "verification_status": "Destekleniyor"}
        result = deduplicate([f, {**f, "name": "SQL Injection", "chunk_id": 2, "verification_status": "Şüpheli"}])
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["chunk_ids"], [1, 2])
        self.assertEqual(result[0]["verification_status"], "Şüpheli")

    @patch("verifier.chat_json")
    def test_model_cannot_override_fabricated_evidence(self, chat):
        chat.return_value = {"reviews": [{"id": 1, "status": "Destekleniyor", "reason": "Model iddiası"}],
                             "request_reanalysis": False, "feedback": ""}
        result = verifier.verify("pass", [{"id": 1, "line": 1, "evidence": "eval(value)"}])
        self.assertEqual(result["reviews"][0]["status"], "Reddedildi")
        self.assertTrue(result["request_reanalysis"])

    @patch("ollama_client.request_json")
    def test_prompt_budget_blocks_request(self, request):
        with self.assertRaisesRegex(AnalysisError, "bütçesini"):
            chat_json("system", "x" * config.PROMPT_BYTE_BUDGET, {})
        request.assert_not_called()

    @patch("pipeline.check_model")
    @patch("pipeline.analyze", side_effect=AnalysisError("Bozuk JSON"))
    def test_chunk_failure_is_incomplete_not_clean(self, analyze, model):
        report = pipeline.run_scan("pass", "bad.py")
        self.assertFalse(report["coverage"]["complete"])
        self.assertNotEqual(report["summary"], pipeline.NO_FINDINGS)
        self.assertEqual(len(report["errors"]), 1)

    @patch("pipeline.check_model")
    @patch("pipeline.analyze", return_value=[])
    @patch("pipeline.verify", return_value={"reviews": [], "request_reanalysis": False, "feedback": ""})
    def test_multi_chunk_pipeline_and_partial_failure(self, verify, analyze, model):
        source = "\n\n".join(f"def f{i}(value):\n    return value + {i}" for i in range(70))
        report = pipeline.run_scan(source, "large.py")
        chunks = report["coverage"]["chunks_total"]
        self.assertGreater(chunks, 1)
        self.assertEqual(analyze.call_count, chunks)
        self.assertTrue(report["coverage"]["complete"])
        self.assertEqual(report["coverage"]["lines_analyzed"], len(source.splitlines()))
        analyze.side_effect = [AnalysisError("bağlantı hatası")] + [[]] * (chunks - 1)
        report = pipeline.run_scan(source, "large.py")
        self.assertEqual(report["coverage"]["chunks_completed"], chunks - 1)
        self.assertFalse(report["coverage"]["complete"])
        self.assertNotEqual(report["summary"], pipeline.NO_FINDINGS)

    @patch("analyzer.chat_json", return_value={"findings": []})
    def test_only_chunk_source_is_sent_to_model(self, chat):
        source = "\n\n".join(f"def f{i}(value):\n    return value + {i}" for i in range(70))
        chunks, _ = make_chunks(source)
        analyzer.analyze(source, context=chunks[-1])
        payload = chat.call_args.args[1]
        entry = chunks[-1]["source_lines"][0]
        self.assertIn(f"global lines {chunks[-1]['start_line']}..{chunks[-1]['end_line']}", payload)
        self.assertIn(entry["code"], payload)
        self.assertNotIn('"expected"', payload)
        self.assertNotIn('"manifest"', payload)
        self.assertNotIn("def f0", payload)

    @patch("pipeline.check_model")
    @patch("pipeline.analyze")
    @patch("pipeline.verify")
    def test_unmatched_evidence_separated_even_if_model_supports(self, verify, analyze, model):
        analyze.side_effect = lambda *a, **kw: [{"id": 1, "name": "eval", "line": 1, "risk": "Yüksek",
            "cwe": "CWE-95", "description": "x", "reason": "x", "fix": "x", "evidence": "eval(data)"}]
        verify.side_effect = lambda *a, **kw: {"reviews": [{"id": 1, "status": "Destekleniyor", "reason": "x"}],
                                             "request_reanalysis": False, "feedback": ""}
        report = pipeline.run_scan("pass", "example.py")
        self.assertEqual(report["findings"], [])
        self.assertEqual(len(report["unverified_findings"]), 1)
        self.assertEqual(analyze.call_count, 2)
        self.assertIn("Reddedildi", pipeline.report_text(report))


if __name__ == "__main__":
    unittest.main()
