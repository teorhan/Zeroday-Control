"""Adaylar güvenlik kararı değildir; model karar verir, Python konumu sabitler."""

import unittest
from unittest.mock import patch

from analyzer import analyze, anchored_finding
from consistency import check_decision
from evidence import check_evidence
from evaluate import match_types
from evaluate import diagnose_row
from compare_evaluations import compare
from ollama_client import AnalysisError
from risk_candidates import find_candidates
from source_context import make_chunks
from taxonomy import TYPES
from verifier import verify


def context_for(source):
    context = make_chunks(source)[0][0]
    context["risk_candidates"] = find_candidates(source, "new.py")
    return context


class CandidateTests(unittest.TestCase):
    def test_aliases_and_actual_source_anchor(self):
        source = 'from subprocess import run as invoke\ndef execute(host):\n    invoke("check " + host, shell=True)\n'
        c = find_candidates(source, "different.py")[0]
        self.assertEqual((c["category"], c["line"], c["function"]), ("command_injection", 3, "execute"))
        self.assertEqual(c["filename"], "different.py")
        self.assertTrue(c["facts"]["shell"])
        self.assertTrue(check_evidence(source, {"line": c["line"], "evidence": c["code"]})["valid"])

    def test_local_helper_query_and_bound_control(self):
        source = 'def build(v):\n    return "SELECT * FROM t WHERE n = \'%s\'" % v\ndef lookup(db, term):\n    query = build(term)\n    return db.execute(query)\n'
        c = find_candidates(source)[0]
        self.assertEqual(c["line"], 5)
        self.assertTrue(c["facts"]["query_is_dynamic"])
        control = find_candidates('def f(db, x):\n    return db.execute("SELECT ?", (x,))')[0]
        self.assertFalse(control["facts"]["query_is_dynamic"])
        self.assertTrue(control["facts"]["separate_parameters"])

    def test_categories_not_fixture_names(self):
        source = ('import pickle as p\nfrom pathlib import Path as P\n'
                  'def ingest(payload, name, driver):\n    value = p.loads(payload)\n'
                  '    eval(payload)\n    exec(payload)\n    data = (P("root") / name).read_text()\n'
                  '    driver.connect(password="embedded-secret")\n    return value, data\n')
        categories = {c["category"] for c in find_candidates(source)}
        self.assertTrue({"unsafe_deserialization", "code_injection", "path_traversal", "hardcoded_secret"} <= categories)

    def test_safe_operations_are_candidates_not_automatic_flaws(self):
        source = ('import subprocess\nfrom pathlib import Path\ndef f(x):\n'
                  '    subprocess.run(["ping", x], shell=False)\n'
                  '    root = Path("files").resolve()\n    path = (root / x).resolve()\n'
                  '    if not path.is_relative_to(root):\n        raise ValueError()\n'
                  '    return path.read_text()\n')
        candidates = find_candidates(source)
        self.assertIn("command_injection", [c["category"] for c in candidates])
        self.assertIn("path_traversal", [c["category"] for c in candidates])
        self.assertTrue(all("verdict" not in c for c in candidates))

    def test_inert_strings_and_field_labels_are_not_candidates(self):
        self.assertEqual(find_candidates('PASSWORD_FIELD = "password"\nexample = "eval(data)"'), [])

    def test_parameter_shadowing_and_helper_scope_are_conservative(self):
        source = 'query = "SELECT 1"\ndef f(db, query):\n    return db.execute(query)\n'
        self.assertTrue(find_candidates(source)[0]["facts"]["query_is_dynamic"])
        source = 'def make(value):\n    return "SELECT " + value\ndef f(db, supplied):\n    value = "trusted"\n    return db.execute(make(supplied))\n'
        self.assertTrue(find_candidates(source)[0]["facts"]["query_is_dynamic"])
        source = 'def make(value):\n    def inner():\n        return "SELECT 1"\n    return "SELECT " + value\ndef f(db, supplied):\n    return db.execute(make(supplied))\n'
        self.assertTrue(find_candidates(source)[0]["facts"]["query_is_dynamic"])


class ModelFlowTests(unittest.TestCase):
    @patch("analyzer.chat_json")
    def test_python_owns_cwe_line_and_evidence(self, chat):
        source = "def calculate(text):\n    return eval(text)\n"
        chat.side_effect = [{"verdict": "risk", "protection": "none", "reason": "Dış girdi çalıştırılıyor", "line": 99, "cwe": "CWE-89", "evidence": "invented"}, {"findings": []}]
        result = analyze(source, context=context_for(source))
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["cwe"], "CWE-94")
        self.assertEqual(result[0]["line"], 2)
        self.assertEqual(result[0]["evidence"], "    return eval(text)")
        self.assertEqual(chat.call_count, 2)

    @patch("analyzer.chat_json", return_value={"findings": []})
    def test_no_candidates_still_gets_general_review(self, chat):
        source = "answer = 42"
        self.assertEqual(analyze(source, context=context_for(source)), [])
        chat.assert_called_once()

    def test_unique_function_candidate_normalizes_definition_line(self):
        source = "def f(user):\n    return eval(user)\n"
        finding = anchored_finding(source, "code_injection", "risk", context_for(source), line="1")
        self.assertEqual(finding["line"], 2)
        self.assertEqual(finding["original_model_line"], "1")
        self.assertTrue(check_evidence(source, finding)["valid"])

    def test_invalid_location_not_turned_into_evidence(self):
        source = "pass"
        f = anchored_finding(source, "other", "iddia", context_for(source), line=999, name="Unclear")
        self.assertEqual(f["cwe"], "")
        self.assertFalse(check_evidence(source, f)["valid"])

    @patch("verifier.chat_json", return_value={"code_is_risky": False, "reason": "The query uses parameterized queries."})
    def test_contradicted_rejection_becomes_uncertain_not_proven(self, chat):
        source = 'def f(db, x):\n    return db.execute("SELECT " + x)\n'
        ctx = context_for(source)
        f = anchored_finding(source, "sql_injection", "Dış girdi sorguda", ctx, candidate=ctx["risk_candidates"][0])
        f.update(id=1, analysis_verdict="risk")
        result = verify(source, [f], context=ctx)
        self.assertEqual(result["reviews"][0]["status"], "Yetersiz kanıt")
        self.assertIs(ctx["verification_trace"][0]["response"]["code_is_risky"], False)
        self.assertTrue(result["request_reanalysis"])

    def test_contradiction_does_not_automatically_support(self):
        candidate = {"category": "sql_injection", "facts": {"query_is_dynamic": True, "separate_parameters": False}}
        self.assertEqual(check_decision(candidate, "reject", "uses parameterized SQL")[0], "uncertain")

    @patch("verifier.chat_json", return_value={"code_is_risky": True, "reason": "Dış ifade çalıştırılıyor."})
    def test_boolean_risk_supports_existing_code_without_sending_fix(self, chat):
        source = "def f(text):\n    return eval(text)\n"
        ctx = context_for(source)
        f = anchored_finding(source, "code_injection", "Dış ifade çalıştırılıyor", ctx, candidate=ctx["risk_candidates"][0])
        f.update(id=1, analysis_verdict="risk")
        result = verify(source, [f], context=ctx)
        self.assertEqual(result["reviews"][0]["status"], "Destekleniyor")
        self.assertNotIn(f["fix"], chat.call_args.args[1])
        self.assertNotIn(f["cwe"], chat.call_args.args[1])
        self.assertIs(ctx["verification_trace"][0]["response"]["code_is_risky"], True)

    @patch("verifier.chat_json")
    def test_null_is_uncertain_and_integer_is_not_a_boolean(self, chat):
        source = "eval(text)"
        ctx = context_for(source)
        f = anchored_finding(source, "code_injection", "Risk", ctx, candidate=ctx["risk_candidates"][0])
        f.update(id=1, analysis_verdict="risk")
        chat.return_value = {"code_is_risky": None, "reason": "Bağlam eksik."}
        self.assertEqual(verify(source, [f], context=ctx)["reviews"][0]["status"], "Yetersiz kanıt")
        chat.return_value = {"code_is_risky": 0, "reason": "Yanlış alan türü"}
        with self.assertRaises(AnalysisError):
            verify(source, [f], context=ctx)

    def test_family_score_is_separate_from_strict_cwe_score(self):
        expected = [{"cwe": "CWE-95", "start_line": 2, "end_line": 2}]
        actual = [{"category": "code_injection", "cwe": "CWE-94", "line": 1}]
        self.assertEqual(len(match_types(expected, actual, False)["matched"]), 1)
        self.assertEqual(len(match_types(expected, actual, True)["matched"]), 0)

    def test_prefixed_evidence_is_only_normalized_when_code_matches(self):
        self.assertTrue(check_evidence("return eval(text)", {"line": 1, "evidence": "99 | return eval(text)"})["valid"])
        self.assertFalse(check_evidence("return eval(text)", {"line": 1, "evidence": "1 | return eval(other)"})["valid"])

    @patch("analyzer.chat_json", return_value={"verdict": ["risk"], "protection": "none", "reason": "bad type"})
    def test_malformed_decision_is_a_handled_error(self, chat):
        source = "eval(text)"
        with self.assertRaises(AnalysisError):
            analyze(source, context=context_for(source))

    def test_comparison_refuses_changed_sources(self):
        before = {"results": [{"file": "sample.py", "sha256": "old", "expected": []}]}
        after = {"results": [{"file": "sample.py", "sha256": "new", "expected": []}]}
        with self.assertRaises(ValueError):
            compare(before, after)

    def test_verifier_loss_and_wrong_model_line_are_separate(self):
        finding = {"id": 1, "name": "SQL Injection", "category": "sql_injection", "cwe": "CWE-89",
                   "line": 3, "original_model_line": 1, "analysis_verdict": "risk"}
        report = {"findings": [], "history": [{"findings": [finding],
                  "evidence_checks": {"1": {"valid": True}},
                  "verification": {"reviews": [{"id": 1, "status": "Reddedildi"}]}}]}
        result = diagnose_row([{"cwe": "CWE-89", "start_line": 3, "end_line": 3}], report)
        self.assertEqual(len(result["model_line_errors"]), 1)
        self.assertEqual(len(result["verifier_false_rejections"]), 1)
        self.assertEqual(len(result["model_noticed_but_not_reported"]), 1)


if __name__ == "__main__":
    unittest.main()
