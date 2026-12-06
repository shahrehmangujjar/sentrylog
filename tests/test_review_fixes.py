"""
Regression tests for the review fixes:
  * passwords in web addresses are hidden, and the user is told they leaked
  * data-exfiltration / C2 rules block OUTGOING traffic and say the malware stays
  * strong findings are not called "thin evidence"
  * uploaded text is never treated as a file path
  * DDoS / traffic spikes are shown as network-wide findings
  * the AI summary may not tie a login to the wrong site
  * very large results are not written to sentrylog_results.json
"""
import io
import json
import struct
import unittest
from unittest import mock

from tests import support  # noqa: E402  (also puts scripts/ on the path)
import app as webapp
import detector
import log_parser
import privacy
import rule_generator
import traffic_report
from pipeline import run_pipeline


def setUpModule():          # offline AI + temporary results file (tests/support.py)
    support.start()


def tearDownModule():
    support.stop()


SECRET = "hunter2secret"


def capture_with_get_login() -> bytes:
    """A tiny pcap: one plain-HTTP GET that carries a password in the address."""
    import make_sample_browsing_pcap as m
    m.packets.clear()
    t = m.dns_exchange(1763114400, m.LAPTOP, "leaky.example", "198.51.100.90")
    m.tcp_session(t, m.LAPTOP, "198.51.100.90", 80, [
        f"GET /login?user=bob&password={SECRET} HTTP/1.1\r\nHost: leaky.example\r\n\r\n".encode()], 2000)
    buf = io.BytesIO()
    buf.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for ts, data, orig in sorted(m.packets, key=lambda p: p[0]):
        sec = int(ts)
        buf.write(struct.pack("<IIII", sec, int((ts - sec) * 1e6), len(data), orig) + data)
    m.packets.clear()
    return buf.getvalue()


class PasswordPrivacy(unittest.TestCase):
    def test_mask_secrets(self):
        self.assertEqual(privacy.mask_secrets("GET /login?user=bob&password=x1 HTTP/1.1"),
                         "GET /login?user=bob&password=*** HTTP/1.1")
        self.assertEqual(privacy.mask_secrets("/search?q=password"), "/search?q=password")

    def test_traffic_report_hides_password_but_reports_the_leak(self):
        rep = traffic_report.build_report(capture_with_get_login(), use_ai=False)
        self.assertNotIn(SECRET, json.dumps(rep))
        self.assertTrue(any(p.get("password_hidden") for p in rep["pages"]))
        self.assertEqual(len(rep["insecure"]["logins"]), 1)       # shown as an exposed login

    def test_website_log_hides_password_and_warns(self):
        line = ('203.0.113.9 - - [14/Nov/2026:10:00:00 +0000] '
                f'"GET /login?user=alice&password={SECRET} HTTP/1.1" 200 12 "-" "sqlmap/1.7"\n')
        with mock.patch.object(webapp, "_persist"):
            resp = webapp.app.test_client().post(
                "/website", data={"accesslog": (io.BytesIO((line * 3).encode()), "a.log")},
                content_type="multipart/form-data", follow_redirects=True)
        page = resp.get_data(as_text=True)
        self.assertEqual(resp.status_code, 200)
        self.assertNotIn(SECRET, page)
        self.assertIn("sent a password inside the web address", page)
        stored = [r for r in webapp.RESULTS.values() if r.get("password_requests")]
        self.assertTrue(stored)
        self.assertNotIn(SECRET, json.dumps(webapp._strip_private(stored[-1])))


class OutboundRules(unittest.TestCase):
    def _item(self, kind):
        # The Rule Safety Checker needs the threat's evidence: the blocked
        # address must appear there as a destination.
        from shared_schema import DetectedThreat, ParsedEvent
        threat = DetectedThreat(
            threat_id="T-1", source_ip="192.168.1.5", threat_type=kind, evidence={},
            events=[ParsedEvent(timestamp="2026-11-14T10:00:00", source_ip="192.168.1.5",
                                dest_ip="185.234.219.7", dest_port=443)])
        return {"ip": "192.168.1.5", "dst_ip": "185.234.219.7", "attack_type": kind,
                "risk_level": "high", "_threat_obj": threat}

    def test_exfiltration_blocks_outgoing_to_destination(self):
        rule = rule_generator.generate_rules([self._item("data_exfiltration")])[0]
        self.assertEqual(rule["direction"], "out")
        self.assertIn("deny out to 185.234.219.7", rule["ufw"])
        self.assertIn("-A OUTPUT -d 185.234.219.7", rule["iptables"])
        self.assertNotIn("192.168.1.5", rule["ufw"])           # never blocks your own device
        self.assertIn("does NOT remove the malware", rule["advice"])

    def test_dns_tunneling_also_blocks_outgoing(self):
        rule = rule_generator.generate_rules([self._item("dns_tunneling")])[0]
        self.assertEqual(rule["ufw"], "sudo ufw deny out to 185.234.219.7")
        self.assertIn("Scan 192.168.1.5 for malware", rule["advice"])


class EvidenceAndNetwork(unittest.TestCase):
    def test_strong_dos_is_not_thin_evidence(self):
        import make_sample_pcap as M
        import capture_parser
        text, _ = capture_parser.parse_capture(M.to_pcapng_bytes(M.build_packets()))
        result = run_pipeline(text, "c.pcapng", is_capture=True)
        dos = [r for r in result["rules"] if r["attack_type"] == "dos"]
        self.assertTrue(dos)
        self.assertNotIn("Thin evidence", dos[0]["caution"])

    def test_uploaded_text_is_never_a_path(self):
        events = log_parser.parse_log_text("sample_logs/sample_ufw.log")
        self.assertEqual(events, [])
        resp = webapp.app.test_client().post(
            "/analyze", data={"logfile": (io.BytesIO(b"sample_logs/sample_ufw.log"), "trick.log")},
            content_type="multipart/form-data")
        self.assertEqual(resp.status_code, 422)

    def test_ddos_shown_as_network_wide(self):
        text = (support.ROOT / "sample_logs" / "complex_firewall.log").read_text(encoding="utf-8")
        network = []
        detector.detect(log_parser.parse_log_text(text), network_out=network)
        self.assertIn("ddos", {n["type"] for n in network})


class AiSummaryCheck(unittest.TestCase):
    def test_login_tied_to_wrong_site_is_caught(self):
        text = "Two unencrypted logins were seen to neverssl.com and demo-shop.example."
        self.assertEqual(traffic_report.wrong_login_claims(text, ["demo-shop.example", "198.51.100.21"]),
                         ["neverssl.com"])
        self.assertEqual(traffic_report.wrong_login_claims(
            "A login on demo-shop.example was not encrypted.", ["demo-shop.example"]), [])

    def test_unicode_hyphen_from_ai_is_not_a_false_alarm(self):
        facts_login = {"where": "http://demo-shop.example/login"}
        rep = {"summary": {"span": "1m", "sites_named": 1, "total_data": "1 KB", "tracker_domains": 0},
               "sites": [], "devices": ["192.168.1.20"], "trackers": [],
               "insecure": {"logins": [facts_login], "http_sites": [{"host": "demo-shop.example"}]},
               "threats": {"matches": []}, "random_domains": {"domains": [], "failed_lookups": 0},
               "countries": []}
        ai = {"text": "One login on demo‑shop.example was sent without encryption.", "source": "groq:x"}
        with mock.patch("ai_analyzer.summarize_traffic", return_value=ai):
            self.assertEqual(traffic_report.ai_summary(rep)["source"], "groq:x")


class Persistence(unittest.TestCase):
    def test_huge_result_is_not_written_to_disk(self):
        with webapp.RESULTS_LOCK, mock.patch.object(webapp, "MAX_SAVED_RESULT_MB", 0.001):
            saved = dict(webapp.RESULTS)
            try:
                webapp.RESULTS.clear()
                webapp.RESULTS["small"] = {"x": 1}
                webapp.RESULTS["big"] = {"x": "a" * 5000}
                webapp._persist()
                on_disk = json.loads(webapp.RESULTS_FILE.read_text(encoding="utf-8"))
            finally:
                webapp.RESULTS.clear()
                webapp.RESULTS.update(saved)
        self.assertIn("small", on_disk)
        self.assertNotIn("big", on_disk)


if __name__ == "__main__":
    unittest.main()
