"""
tests/test_complex_logs.py
--------------------------
Checks that the two big demo logs (made by generate_complex_logs.py) still
produce the expected detections. Run from the sentrylog folder:
    python -m unittest tests.test_complex_logs -v
"""
import collections
import os
import unittest
from pathlib import Path

import detector
import website_detector
import website_log_parser
from log_parser import parse_log_text

BASE = Path(__file__).resolve().parent.parent
FW = BASE / "sample_logs" / "complex_firewall.log"
WEB = BASE / "sample_logs" / "complex_access.log"


@unittest.skipUnless(FW.exists() and WEB.exists(),
                     "run python generate_complex_logs.py first")
class ComplexLogTests(unittest.TestCase):
    def test_firewall_all_ten_attack_types_found(self):
        found = detector.analyze_events(parse_log_text(FW.read_text()))
        types = {f["type"] for f in found}
        for expected in ("brute_force", "port_scan", "dos", "ddos", "data_exfiltration",
                         "dns_tunneling", "lateral_movement", "c2_beaconing",
                         "credential_compromise", "network_anomaly"):
            self.assertIn(expected, types)

    def test_firewall_slow_brute_force_and_decoys(self):
        found = detector.analyze_events(parse_log_text(FW.read_text()))
        brute = {f["src_ip"] for f in found if f["type"] == "brute_force"}
        self.assertIn("198.51.100.7", brute)            # low-and-slow RDP
        flagged = {f["src_ip"] for f in found}
        self.assertNotIn("192.0.2.200", flagged)        # harmless look-alike

    def test_website_all_seven_attack_types_found(self):
        reqs = website_log_parser.parse_access_text(WEB.read_text())
        types = collections.Counter(f["type"] for f in website_detector.analyze_requests(reqs))
        for expected in ("sql_injection", "xss", "path_traversal", "brute_force_login",
                         "http_flood", "sensitive_path", "suspicious_user_agent"):
            self.assertGreater(types[expected], 0, expected)

    def test_website_quiet_users_not_flagged(self):
        reqs = website_log_parser.parse_access_text(WEB.read_text())
        flagged = {f["source_ip"] for f in website_detector.analyze_requests(reqs)}
        self.assertNotIn("89.64.12.200", flagged)       # mistyped password 5x
        self.assertNotIn("66.249.66.1", flagged)        # Googlebot


if __name__ == "__main__":
    unittest.main()
