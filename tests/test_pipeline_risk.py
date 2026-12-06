"""
Regression tests for two pipeline bugs:

1. Findings were keyed by IP only, so when one IP triggered several attacks the
   last AI analysis overwrote the others (lateral movement and C2 beaconing
   disappeared from the results page).
2. Risk level was the AI's *confidence*, so a Critical credential compromise
   could show as "low" and get no block rule.

Runs fully offline: Groq and Ollama are both made unreachable.
"""
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.pop("GROQ_API_KEY", None)

import detector  # noqa: E402
import log_parser  # noqa: E402
from pipeline import risk_from, run_pipeline  # noqa: E402

COMPLEX_LOG = ROOT / "sample_logs" / "complex_firewall.log"


def _offline_pipeline(text):
    with mock.patch("ai_analyzer.requests.post", side_effect=ConnectionError("offline")):
        return run_pipeline(text, "complex_firewall.log")


class MultiAttackPerIpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = COMPLEX_LOG.read_text(encoding="utf-8")
        cls.result = _offline_pipeline(cls.text)
        cls.detected = detector.detect(log_parser.parse_log_text(cls.text))

    def test_every_detector_finding_survives_to_results(self):
        expected = sorted((f["ip"], f["attack_type"]) for f in self.detected)
        shown = sorted((f["ip"], f["attack_type"]) for f in self.result["flagged"])
        self.assertEqual(shown, expected)

    def test_one_ip_keeps_all_its_attack_types(self):
        types = {f["attack_type"] for f in self.result["flagged"] if f["ip"] == "192.168.1.5"}
        self.assertEqual(types, {"lateral_movement", "c2_beaconing", "data_exfiltration"})

    def test_explanation_matches_its_own_attack(self):
        # Each finding must carry the analysis written for ITS attack type,
        # not one borrowed from another finding on the same IP.
        by_key = {(f["ip"], f["attack_type"]): f for f in self.result["flagged"]}
        brute = by_key[("198.51.100.23", "brute_force")]["explanation"]
        cred = by_key[("198.51.100.23", "credential_compromise")]["explanation"]
        self.assertNotEqual(brute, cred)

    def test_critical_credential_compromise_gets_a_block_rule(self):
        cred = [f for f in self.result["flagged"] if f["attack_type"] == "credential_compromise"]
        self.assertTrue(cred)
        for f in cred:
            self.assertEqual(f["risk_level"], "high", f)
        rule_keys = {(r["ip"], r["attack_type"]) for r in self.result["rules"]}
        for f in cred:
            self.assertIn((f["ip"], "credential_compromise"), rule_keys)


class RiskFromSeverityTests(unittest.TestCase):
    def test_level_follows_severity(self):
        self.assertEqual(risk_from("Critical")[1], "high")
        self.assertEqual(risk_from("High")[1], "high")
        self.assertEqual(risk_from("Medium")[1], "medium")
        self.assertEqual(risk_from("Low")[1], "low")

    def test_doubt_lowers_score_but_not_level(self):
        sure_score, sure_level = risk_from("Critical", "likely", ai_verified=True)
        doubt_score, doubt_level = risk_from("Critical", "possible", ai_verified=False)
        self.assertLess(doubt_score, sure_score)
        self.assertEqual(doubt_level, sure_level)

    def test_unknown_severity_is_low(self):
        self.assertEqual(risk_from("banana"), (30, "low"))


if __name__ == "__main__":
    unittest.main()
