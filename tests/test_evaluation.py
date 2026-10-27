"""Ölçüm matematiği ve beklentilerin modelden ayrı tutulması."""

import json
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from evaluate import calculate_metrics, evaluate, load_manifest, match_findings, main
from pipeline import decode_source


class EvaluationTests(unittest.TestCase):
    def test_one_to_one_matching_with_overlaps(self):
        expected = [{"cwe": "CWE-89", "start_line": 1, "end_line": 4},
                    {"cwe": "CWE-89", "start_line": 1, "end_line": 1}]
        actual = [{"cwe": "CWE-89", "line": 1}, {"cwe": "CWE-89", "line": 3},
                  {"cwe": "CWE-78", "line": 2}]
        score = match_findings(expected, actual)
        self.assertEqual(len(score["matched"]), 2)
        self.assertEqual(score["missed"], [])
        self.assertEqual(len(score["false_positives"]), 1)

    def test_duplicate_actual_is_not_a_second_true_positive(self):
        expected = [{"cwe": "CWE-89", "start_line": 1, "end_line": 2}]
        score = match_findings(expected, [{"cwe": "CWE-89", "line": 2}] * 2)
        self.assertEqual(len(score["matched"]), 1)
        self.assertEqual(len(score["false_positives"]), 1)

    def test_wrong_line_and_missing_cwe_do_not_count_as_detection(self):
        expected = [{"cwe": "CWE-89", "start_line": 1, "end_line": 2}]
        score = match_findings(expected, [{"cwe": "CWE-89", "line": 3}, {"cwe": "", "line": 1}])
        self.assertEqual(len(score["missed"]), 1)
        self.assertEqual(len(score["false_positives"]), 2)

    def test_metrics_include_misses_and_safe_file_false_positives(self):
        def result(expected, actual, complete=True):
            return {"expected": expected, "complete": complete,
                    "candidate_score": match_findings(expected, actual)}
        target = {"cwe": "CWE-95", "start_line": 1, "end_line": 1}
        actual = {"cwe": "CWE-95", "line": 1}
        rows = [result([target], [actual]), result([target], [], False),
                result([], [actual]), result([], []), result([], [], False)]
        metrics = calculate_metrics(rows)
        self.assertEqual(metrics["detection_rate"], 0.5)
        self.assertEqual(metrics["precision"], 0.5)
        self.assertEqual(metrics["safe_file_false_positive_rate"], 0.5)
        self.assertIsNone(calculate_metrics([])["detection_rate"])

    def test_manifest_and_corpus_are_syntax_only(self):
        cases, root = load_manifest("tests/corpus/manifest.json")
        self.assertEqual(len(cases), 40)
        self.assertEqual(sum(bool(c["expected"]) for c in cases), 20)
        for case in cases:
            source = decode_source((root / case["file"]).read_bytes())
            self.assertTrue(all(e["end_line"] <= len(source.splitlines()) for e in case["expected"]))

    def test_expected_labels_never_enter_scanner(self):
        cases, root = load_manifest("tests/corpus/manifest.json")
        received = []

        def scanner(source, filename, on_progress):
            received.append((source, filename))
            return {"findings": [], "coverage": {"complete": True}}

        result = evaluate(cases[:1], root, scanner=scanner)
        self.assertEqual(received[0][0], (root / cases[0]["file"]).read_text(encoding="utf-8"))
        self.assertEqual(received[0][1], cases[0]["file"])
        self.assertEqual(result["mode"], "injected_scanner")
        self.assertEqual(result["candidate_metrics"]["false_negatives"], 1)

    def test_manifest_rejects_escape_and_invalid_labels(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "manifest.json"
            for case in ({"file": "../outside.py", "expected": []},
                         {"file": "a.py", "expected": [{"cwe": "bad", "start_line": 1, "end_line": 2}]},
                         {"file": "a.txt", "expected": []}):
                path.write_text(json.dumps({"version": 1, "cases": [case]}), encoding="utf-8")
                with self.assertRaises(ValueError):
                    load_manifest(path)

    def test_previous_result_is_not_overwritten_or_rescanned(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / "previous.json"
            output.write_text("existing measurement", encoding="utf-8")
            with patch("sys.argv", ["evaluate.py", "--output", str(output)]), \
                    patch("sys.stderr", new_callable=io.StringIO), patch("evaluate.evaluate") as scanner:
                with self.assertRaises(SystemExit):
                    main()
                scanner.assert_not_called()
            self.assertEqual(output.read_text(encoding="utf-8"), "existing measurement")


if __name__ == "__main__":
    unittest.main()
