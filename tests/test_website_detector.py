"""
tests/test_website_detector.py
------------------------------
Purpose: automatic tests for the Apache/Nginx access-log parser and the
website attack detector.

Run from the sentrylog folder:
    python -m unittest tests.test_website_detector -v
"""
import unittest
from pathlib import Path

import website_detector
import website_log_parser

BASE = Path(__file__).resolve().parent.parent
SAMPLE = BASE / "sample_logs" / "sample_access.log"

# The attacker IP each detection is expected to flag in the sample log.
EXPECTED = {
    "sql_injection": "203.0.113.10",
    "xss": "198.51.100.30",
    "path_traversal": "192.0.2.60",
    "brute_force_login": "203.0.113.77",
    "http_flood": "198.51.100.99",
    "sensitive_path": "192.0.2.44",
    "suspicious_user_agent": "203.0.113.123",
}


class ParserTests(unittest.TestCase):
    def test_sample_parses_and_counts_skipped(self):
        reqs, total, skipped = website_log_parser.parse_access_log(
            str(SAMPLE), return_stats=True)
        self.assertGreater(len(reqs), 100)
        self.assertGreater(skipped, 0)
        self.assertEqual(total, len(reqs) + skipped)

    def test_request_shape(self):
        reqs = website_log_parser.parse_access_log(str(SAMPLE))
        r = reqs[0]
        for key in ("source_ip", "method", "url", "path", "query", "status",
                    "bytes", "referrer", "user_agent", "timestamp", "raw"):
            self.assertIn(key, r)
        self.assertEqual(r["method"], "GET")
        self.assertIsInstance(r["status"], int)

    def test_malformed_lines_are_skipped_not_fatal(self):
        text = ("this is not a log line\n"
                "\n"
                '1.2.3.4 - - [14/Nov/2026:10:00:00 +0000] "GET / HTTP/1.1" '
                '200 5 "-" "Mozilla/5.0"\n')
        reqs, total, skipped = website_log_parser.parse_access_text(
            text, return_stats=True)
        self.assertEqual(len(reqs), 1)
        self.assertEqual(total, 2)
        self.assertEqual(skipped, 1)

    def test_encoded_payloads_are_decoded(self):
        text = ('1.2.3.4 - - [14/Nov/2026:10:00:00 +0000] '
                '"GET /search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E HTTP/1.1" '
                '200 5 "-" "Mozilla/5.0"\n')
        reqs = website_log_parser.parse_access_text(text)
        self.assertIn("<script>alert(1)</script>", reqs[0]["decoded_url"])

    def test_empty_input(self):
        self.assertEqual(website_log_parser.parse_access_text(""), [])


class DetectorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.findings = website_detector.run_website_detection(str(SAMPLE))

    def find(self, ftype):
        return [f for f in self.findings if f["type"] == ftype]

    def test_every_attack_type_is_detected(self):
        for ftype, ip in EXPECTED.items():
            hits = self.find(ftype)
            self.assertTrue(hits, f"{ftype} was not detected")
            self.assertTrue(
                any(f["source_ip"] == ip for f in hits),
                f"{ftype} detected the wrong IP(s): "
                f"{[f['source_ip'] for f in hits]}")

    def test_normal_visitors_are_not_flagged(self):
        flagged = {f["source_ip"] for f in self.findings}
        self.assertNotIn("192.0.2.10", flagged)
        self.assertNotIn("198.51.100.20", flagged)
        self.assertNotIn("203.0.113.30", flagged)

    def test_finding_shape(self):
        for f in self.findings:
            for key in ("attack_name", "source_ip", "endpoint", "timestamp",
                        "hit_count", "severity", "confidence", "evidence",
                        "explanation", "details"):
                self.assertIn(key, f)
            self.assertGreater(f["hit_count"], 0)
            self.assertTrue(f["evidence"])
            self.assertIn(f["severity"], ("Low", "Medium", "High", "Critical"))
            self.assertIn(f["confidence"], ("likely", "possible"))

    def test_severity_order_and_ids(self):
        rank = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
        ranks = [rank[f["severity"]] for f in self.findings]
        self.assertEqual(ranks, sorted(ranks))
        self.assertEqual([f["id"] for f in self.findings],
                         list(range(1, len(self.findings) + 1)))

    def test_flood_hit_count(self):
        hits = self.find("http_flood")
        self.assertTrue(hits)
        self.assertGreaterEqual(hits[0]["hit_count"], 100)

    def test_empty_input(self):
        self.assertEqual(website_detector.analyze_requests(
            website_log_parser.parse_access_text("")), [])

    def test_malformed_input_does_not_crash(self):
        self.assertEqual(website_detector.analyze_requests(
            website_log_parser.parse_access_text("garbage\nnot a log\n\n")), [])



# --------------------------------------------------------------------------
# The team's own test log (tests/data/website_access_sample.log, a copy of
# website_access_sample.log made by generate_log.py). Every attacker IP must
# get the right MAIN label: its worst finding that is not low priority.
# --------------------------------------------------------------------------
TEST_LOG = Path(__file__).resolve().parent / "data" / "website_access_sample.log"

EXPECTED_LABELS = {
    "192.0.2.150": "sql_injection",
    "203.0.113.201": "xss",
    "198.51.100.33": "xss",
    "192.0.2.210": "path_traversal",
    "198.51.100.61": "path_traversal",
    "203.0.113.99": "command_injection",
    "198.51.100.77": "command_injection",
    "198.51.100.10": "sensitive_path",
    "198.51.100.150": "brute_force_login",
    "10.0.0.50": "http_flood",
    "192.0.2.220": "ssrf",
    "192.0.2.240": "http_method_abuse",
    "203.0.113.250": "webshell",
    "198.51.100.130": "crlf_injection",
    "198.51.100.200": "brute_force_login",
    "203.0.113.55": "brute_force_login",
}
FLOOD_IPS = {f"172.16.0.{n}" for n in range(11, 37)}       # 172.16.0.11 - 172.16.0.36


def analyze_test_log():
    unreadable = []
    requests = website_log_parser.parse_access_log(str(TEST_LOG), unreadable=unreadable)
    return website_detector.analyze_requests(requests, unreadable)


def main_labels(findings):
    """{ip: type of its worst finding that is not low priority}"""
    rank = website_detector.SEVERITY_RANK
    labels = {}
    for f in sorted(findings, key=lambda f: rank.get(f["severity"], 9)):
        if not f.get("low_priority"):
            labels.setdefault(f["source_ip"], f["type"])
    return labels


def label_table():
    """Pass/fail table by IP. Print it from the project folder with:
    py -c "from tests.test_website_detector import label_table; print(label_table())" """
    findings = analyze_test_log()
    labels = main_labels(findings)
    rows = [(ip, want, labels.get(ip, "(nothing)")) for ip, want in EXPECTED_LABELS.items()]
    floods = [f for f in findings if f["type"] == "distributed_http_flood"]
    got = f"{len(floods)} flood finding, {floods[0]['details']['distinct_ips']} IPs" if floods else "(nothing)"
    rows.append(("172.16.0.11-36", "1 flood finding, 26 IPs", got))
    lines = [f"{'IP':<16} {'expected':<26} {'got':<26} result"]
    lines += [f"{ip:<16} {want:<26} {have:<26} {'PASS' if want == have else 'FAIL'}"
              for ip, want, have in rows]
    return "\n".join(lines)


class UserTestLogTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.findings = analyze_test_log()
        cls.labels = main_labels(cls.findings)

    def of(self, ip, ftype=None):
        return [f for f in self.findings if f["source_ip"] == ip and (ftype is None or f["type"] == ftype)]

    def test_every_attacker_gets_the_expected_main_label(self):
        for ip, want in EXPECTED_LABELS.items():
            with self.subTest(ip=ip):
                self.assertEqual(self.labels.get(ip), want)

    def test_spoofed_flood_is_one_finding_without_per_ip_blocks(self):
        floods = [f for f in self.findings if f["type"] == "distributed_http_flood"]
        self.assertEqual(len(floods), 1)
        d = floods[0]["details"]
        self.assertEqual(d["distinct_ips"], 26)
        self.assertEqual(floods[0]["source_ip"], "many IPs (26)")
        self.assertEqual(len(d["top_ips"]), 5)
        self.assertEqual(floods[0]["severity"], "High")
        self.assertFalse(any(f["source_ip"] in FLOOD_IPS for f in self.findings))  # no finding per IP
        import app                                   # and so no block command per IP
        card = [g for g in app._group_by_attacker(self.findings) if g["ip"] == "many IPs (26)"]
        self.assertEqual(len(card), 1)
        self.assertIsNone(card[0]["block"])

    def test_failures_then_success_is_account_takeover_not_admin_probe(self):
        bf = self.of("198.51.100.150", "brute_force_login")[0]
        self.assertTrue(bf["details"]["account_takeover"])
        self.assertIn("possible account takeover", bf["attack_name"])
        self.assertIn('"POST /wp-login.php HTTP/1.1" 200', bf["evidence"][-1])   # the success line
        self.assertEqual(self.of("198.51.100.150", "sensitive_path"), [])

    def test_hydra_is_named(self):
        bf = self.of("203.0.113.55", "brute_force_login")[0]
        self.assertEqual(bf["details"]["tool"], "hydra")
        self.assertIn("hydra", bf["explanation"])

    def test_ssrf_on_metadata_address_is_critical(self):
        self.assertEqual(self.of("192.0.2.220", "ssrf")[0]["severity"], "Critical")

    def test_user_agent_finding_is_low_priority_and_linked(self):
        ssrf = self.of("192.0.2.220", "ssrf")[0]
        ua = self.of("192.0.2.220", "suspicious_user_agent")[0]
        self.assertTrue(ua["low_priority"])
        self.assertEqual(ua["severity"], "Low")
        self.assertEqual(ua["details"]["main_finding_id"], ssrf["id"])
        self.assertIn("python-requests", ssrf["explanation"])           # tool named in the main finding
        self.assertIn("curl", self.of("192.0.2.240", "http_method_abuse")[0]["explanation"])

    def test_command_injection_line_is_not_ssrf_or_traversal(self):
        # "/ping?host=127.0.0.1;cat /etc/passwd" holds 127.0.0.1 AND /etc/passwd
        self.assertEqual({f["type"] for f in self.of("203.0.113.99")}, {"command_injection"})

    def test_new_rules_on_single_lines(self):
        def types(request, status=200):
            line = (f'203.0.113.9 - - [19/Nov/2026:08:00:00 +0000] "{request}" {status} 5 "-" '
                    '"Mozilla/5.0 (Windows NT 10.0) Chrome/120.0"')
            return {f["type"] for f in website_detector.analyze_requests(
                website_log_parser.parse_access_text(line))}
        self.assertIn("ssrf", types("GET /fetch?u=gopher://10.0.0.5:25/x HTTP/1.1"))
        self.assertIn("ssrf", types("GET /img?src=http://192.168.1.1/admin HTTP/1.1"))
        self.assertNotIn("ssrf", types("GET /img?src=https://cdn.example.com/a.png HTTP/1.1"))
        self.assertIn("webshell", types("GET /images/x.jsp?exec=whoami HTTP/1.1"))
        self.assertNotIn("webshell", types("GET /images/logo.png HTTP/1.1"))
        self.assertIn("crlf_injection", types("GET /r?u=x%0aLocation:%20http://e.example HTTP/1.1"))
        self.assertIn("http_method_abuse", types("DELETE /index.html HTTP/1.1"))
        self.assertNotIn("http_method_abuse", types("DELETE /api/v1/item/3 HTTP/1.1"))
        abuse = [f for f in website_detector.analyze_requests(website_log_parser.parse_access_text(
            '203.0.113.9 - - [19/Nov/2026:08:00:00 +0000] "PUT /page.html HTTP/1.1" 201 5 "-" "x"'))
            if f["type"] == "http_method_abuse"]
        self.assertEqual(abuse[0]["severity"], "High")                 # a PUT that succeeded

    def test_browser_loading_one_page_is_not_a_flood(self):
        lines = [f'198.51.100.5 - - [19/Nov/2026:08:00:0{k // 6} +0000] "GET /static/file{k}.js HTTP/1.1" '
                 '200 500 "-" "Mozilla/5.0 (Windows NT 10.0) Chrome/120.0"' for k in range(30)]
        types = {f["type"] for f in website_detector.analyze_requests(
            website_log_parser.parse_access_text("\n".join(lines)))}
        self.assertNotIn("http_flood", types)


class NoFalsePositiveTests(unittest.TestCase):
    def test_normal_log_has_no_findings(self):
        # normal.log is the firewall "no attacks" log: as a website log it must give nothing.
        found = website_detector.run_website_detection(str(BASE / "sample_logs" / "normal.log"))
        self.assertEqual([f for f in found if f["severity"] in ("High", "Critical")], [])

    def test_sample_access_has_no_high_finding_outside_the_planted_attackers(self):
        planted = set(EXPECTED.values())
        found = website_detector.run_website_detection(str(SAMPLE))
        wrong = [(f["source_ip"], f["type"]) for f in found
                 if f["severity"] in ("High", "Critical") and f["source_ip"] not in planted]
        self.assertEqual(wrong, [])


if __name__ == "__main__":
    print(label_table())
    unittest.main()
