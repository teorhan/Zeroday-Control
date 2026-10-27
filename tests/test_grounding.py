"""Var olan satır tek başına risk türünün kaynak dayanağı değildir."""

import unittest

from analyzer import anchored_finding
from grounding import ground_finding, ground_findings
from replay_finalization import refinalize
from copy import deepcopy
from risk_candidates import find_candidates
from source_context import make_chunks


def proposed(source, category, candidate=True):
    candidates = find_candidates(source, "new.py")
    context = make_chunks(source)[0][0]
    context["risk_candidates"] = candidates
    finding = anchored_finding(source, category, "Model iddiası", context,
                               candidate=candidates[0] if candidate else None, line=1, name="New risk")
    finding.update(origin="ast_candidate" if candidate else "general_review", analysis_verdict="risk",
                   verification_status="Destekleniyor", evidence_valid=True, verification_reason="Model gerekçesi")
    return finding, candidates


class GroundingTests(unittest.TestCase):
    def test_existing_sql_line_does_not_prove_a_file_vulnerability(self):
        finding, candidates = proposed('db.execute("SELECT 1")', "unsafe_file", candidate=False)
        result = ground_finding(finding, candidates)
        self.assertFalse(result["operation_supported"])
        self.assertEqual(result["verification_status"], "Yetersiz kanıt")
        self.assertEqual(finding["verification_status"], "Destekleniyor")

    def test_general_review_is_not_closed_to_new_categories(self):
        finding, candidates = proposed("client.fetch(user_url)", "other", candidate=False)
        result = ground_finding(finding, candidates)
        self.assertTrue(result["operation_supported"])
        self.assertEqual(result["cwe"], "")

    def test_unresolved_disagreement_is_never_automatic_support(self):
        finding, candidates = proposed("eval(user_text)", "code_injection")
        finding["verification_status"] = "Reddedildi"
        result = ground_finding(finding, candidates)
        self.assertEqual(result["verification_status"], "Yetersiz kanıt")
        self.assertEqual(result["pre_grounding_status"], "Reddedildi")

    def test_fixed_sql_and_command_are_not_input_injection(self):
        for source, category in [('db.execute("SELECT 1")', "sql_injection"),
                                 ('import os\nos.system("python --version")', "command_injection")]:
            with self.subTest(category=category):
                finding, candidates = proposed(source, category)
                self.assertEqual(ground_finding(finding, candidates)["verification_status"], "Reddedildi")

    def test_shell_expansion_is_not_declared_constant_safe(self):
        finding, candidates = proposed('import os\nos.system("sh -c \\"$COMMAND\\"")', "command_injection")
        self.assertEqual(ground_finding(finding, candidates)["verification_status"], "Destekleniyor")

    def test_later_uncertainty_does_not_erase_earlier_sourced_risk(self):
        finding, candidates = proposed("eval(user_text)", "code_injection")
        finding.update(id=1, analysis_verdict="uncertain", verification_status="Reddedildi")
        prior = {**finding, "analysis_verdict": "risk"}
        history = [{"findings": [prior], "evidence_checks": {"1": {"valid": True}},
                    "verification": {"reviews": [{"id": 1, "reason": "Model reddi", "status": "Reddedildi"}]}}]
        result = ground_findings([finding], candidates, history)[0]
        self.assertEqual(result["verification_status"], "Yetersiz kanıt")
        self.assertEqual(result["analysis_verdict"], "uncertain")
        self.assertTrue(result["analysis_ever_risky"])
        report = {"findings": [], "unverified_findings": [finding], "history": history, "ast_candidates": candidates}
        before = deepcopy(report)
        replayed = refinalize(report)
        self.assertEqual(report, before)
        self.assertEqual(replayed["history"], history)
        self.assertEqual(replayed["findings"][0]["verification_status"], "Yetersiz kanıt")

    def test_earlier_risk_does_not_override_a_visible_constant_query(self):
        finding, candidates = proposed('db.execute("SELECT 1")', "sql_injection")
        finding.update(id=1, analysis_verdict="uncertain", verification_status="Reddedildi")
        prior = {**finding, "analysis_verdict": "risk"}
        history = [{"findings": [prior], "evidence_checks": {"1": {"valid": True}}}]
        self.assertEqual(ground_findings([finding], candidates, history)[0]["verification_status"], "Reddedildi")


if __name__ == "__main__":
    unittest.main()
