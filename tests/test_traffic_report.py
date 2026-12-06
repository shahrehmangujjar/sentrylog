"""
Tests for the traffic report (traffic_extract.py + traffic_report.py + the page).
All offline: Groq and Ollama are never called.
Run:  python -m unittest tests.test_traffic_report -v
"""
import json
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.pop("GROQ_API_KEY", None)

from tests import support  # noqa: E402  (also puts scripts/ on the path)
import ai_analyzer  # noqa: E402
import traffic_extract as X  # noqa: E402
import traffic_report as R  # noqa: E402

SAMPLE = ROOT / "sample_logs" / "sample_browsing.pcap"
ATTACK_SAMPLE = ROOT / "sample_logs" / "sample_capture.pcapng"
OFFLINE = mock.patch.object(ai_analyzer._pipeline_analyzer, "_call_llm",
                            side_effect=ConnectionError("offline"))


def report(data):
    with OFFLINE:
        return R.build_report(data)



def setUpModule():          # offline AI + temporary results file (tests/support.py)
    support.start()


def tearDownModule():
    support.stop()

class ExtractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = SAMPLE.read_bytes()
        cls.x = X.extract(cls.data)
        cls.names = {f["name"] for f in cls.x["flows"] if f["name"]}

    def test_quic_keys_match_rfc9001(self):
        key, iv, hp = X.quic_client_keys(bytes.fromhex("8394c8f03e515708"))
        self.assertEqual(key.hex(), "1f369613dd76d5467730efcbe3b1a22d")
        self.assertEqual(iv.hex(), "fa044b2f42a3fd3b46fb255c")
        self.assertEqual(hp.hex(), "9f50449e04a0e810283a1e9933adedd2")

    def test_site_names_from_tls_split_over_two_packets(self):
        # The Chrome-style hellos are ~1.8 KB, so they cross two TCP segments.
        self.assertIn("www.google.com", self.names)
        self.assertIn("github.com", self.names)

    def test_site_names_from_quic(self):
        if not X.HAVE_CRYPTO:
            self.skipTest("cryptography not installed")
        self.assertIn("www.youtube.com", self.names)
        self.assertEqual(self.x["stats"]["quic_named"], self.x["stats"]["quic_connections"])

    def test_plain_http_urls(self):
        urls = [h["url"] for h in self.x["http"]]
        self.assertIn("http://neverssl.com/online/", urls)

    def test_logins_found_and_masked(self):
        services = {l["service"] for l in self.x["logins"]}
        self.assertEqual(services, {"HTTP website", "FTP"})
        everything = json.dumps(self.x["logins"])
        for secret in ("Summer2026", "hunter2", "ali.khan", "student"):
            self.assertNotIn(secret, everything)

    def test_ja4_cipher_part_matches_real_chrome(self):
        # 8daaf6152771 is the published JA4_b for Chrome's cipher list.
        chrome = [f for f in self.x["flows"] if f["name"] == "www.google.com"][0]
        self.assertEqual(chrome["ja4"].split("_")[1], "8daaf6152771")

    def test_failed_lookups(self):
        self.assertEqual(sum(d["failed"] for d in self.x["dns"]), 7)

    def test_attack_sample_and_damaged_file_do_not_crash(self):
        R.build_report(ATTACK_SAMPLE.read_bytes(), use_ai=False)
        R.build_report(self.data[: len(self.data) // 2], use_ai=False)     # cut in half

    def test_not_a_capture(self):
        with self.assertRaises(X.CaptureError):
            X.extract(b"this is a text file, not a capture")


class ReportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = report(SAMPLE.read_bytes())

    def test_no_password_anywhere_in_report(self):
        text = json.dumps(self.r)
        for secret in ("Summer2026", "hunter2"):
            self.assertNotIn(secret, text)

    def test_trackers(self):
        companies = {c["company"] for c in self.r["trackers"]}
        self.assertTrue({"Google", "Meta"} <= companies)
        self.assertIsNone(R.tracker_for("www.facebook.com"))        # visiting Facebook itself is not tracking
        self.assertEqual(R.tracker_for("connect.facebook.net")[0], "Meta")

    def test_blocklist_match(self):
        found = {m["indicator"] for m in self.r["threats"]["matches"]}
        self.assertEqual(found, {"malware-c2.example", "203.0.113.66"})

    def test_script_app_is_flagged(self):
        flagged = [a for a in self.r["apps"] if a["warning"]]
        self.assertEqual(len(flagged), 1)
        self.assertIn("Script", flagged[0]["guess"])

    def test_countries_and_unknown_documentation_ips(self):
        codes = {c["cc"] for c in self.r["countries"]}
        self.assertTrue({"PK", "US", "NL", "IE"} <= codes)
        self.assertIn("", codes)     # 198.51.100.x / 203.0.113.x have no country

    def test_cards_levels(self):
        levels = {c["id"]: c["level"] for c in self.r["cards"]}
        self.assertEqual(levels["threats"], "alert")
        self.assertEqual(levels["insecure"], "alert")


class RandomnessTests(unittest.TestCase):
    NORMAL = ("google.com wikipedia.org stackoverflow.com githubusercontent.com googlesyndication.com "
              "msftconnecttest.com steamcommunity.com tutorialspoint.com dropboxusercontent.com "
              "trafficmanager.net rubiconproject.com daraz.pk zameen.com uorm.edu.pk").split()
    RANDOM = "xk3j9q2lmfzt.com qzrtplkjhwvb.net a8f3k2j9d0s1.com zzkqprtvwmxl.com".split()

    def test_normal_names_not_flagged(self):
        for d in self.NORMAL:
            self.assertLess(R.randomness(d)[0], R.RANDOM_SCORE_LIMIT, d)

    def test_random_names_flagged(self):
        for d in self.RANDOM:
            self.assertGreaterEqual(R.randomness(d)[0], R.RANDOM_SCORE_LIMIT, d)

    def test_main_domain(self):
        self.assertEqual(R.main_domain("rr3---sn-4g5e6nzz.googlevideo.com"), "googlevideo.com")
        self.assertEqual(R.main_domain("www.daraz.com.pk"), "daraz.com.pk")
        self.assertEqual(R.main_domain("user.github.io"), "user.github.io")


class AiSummaryTests(unittest.TestCase):
    def _with_ai(self, text):
        reply = (json.dumps({"summary": text}), "groq:test")
        with mock.patch.object(ai_analyzer._pipeline_analyzer, "_call_llm", return_value=reply):
            return R.build_report(SAMPLE.read_bytes())["ai"]

    def test_ai_text_used_when_it_sticks_to_facts(self):
        ai = self._with_ai("Mostly YouTube. The laptop contacted malware-c2.example; scan it.")
        self.assertEqual(ai["source"], "groq:test")

    def test_made_up_site_falls_back_to_rules(self):
        ai = self._with_ai("The PC visited evil-hacker.ru.")
        self.assertEqual(ai["source"], "built-in rules")
        self.assertIn("evil-hacker.ru", ai["note"])


class PageTests(unittest.TestCase):
    def setUp(self):
        import app
        self.app = app
        self.client = app.app.test_client()
        self.saved = dict(app.RESULTS)
        self.persist = mock.patch.object(app, "_persist")    # don't touch sentrylog_results.json
        self.persist.start()

    def tearDown(self):
        self.persist.stop()
        self.app.RESULTS.clear()
        self.app.RESULTS.update(self.saved)

    def test_sample_button_opens_report(self):
        with OFFLINE:
            resp = self.client.post("/sample/browsing")
        self.assertEqual(resp.status_code, 303)
        page = self.client.get(resp.headers["Location"])
        self.assertEqual(page.status_code, 200)
        html = page.get_data(as_text=True)
        for text in ("Websites visited", "Trackers", "Where your data went", "malware-c2.example"):
            self.assertIn(text, html)
        self.assertNotIn("hunter2", html)

    def test_capture_results_page_links_to_report(self):
        with OFFLINE:
            resp = self.client.post("/capture", data={
                "capturefile": (SAMPLE.open("rb"), "my.pcap")}, content_type="multipart/form-data")
        rid = resp.headers["Location"].rsplit("/", 1)[-1]
        html = self.client.get(f"/results/{rid}").get_data(as_text=True)
        self.assertIn(f"/traffic/{rid}", html)

    def test_unknown_report_is_404(self):
        self.assertEqual(self.client.get("/traffic/nope").status_code, 404)


if __name__ == "__main__":
    unittest.main()


class BlockCommandTests(unittest.TestCase):
    def test_blocklisted_ip_gets_outbound_block_commands(self):
        r = report(SAMPLE.read_bytes())
        by = {m["indicator"]: m for m in r["threats"]["matches"]}
        block = by["203.0.113.66"]["block"]
        self.assertEqual(block["windows"], 'netsh advfirewall firewall add rule name="SentryLog block 203.0.113.66" '
                                           'dir=out action=block remoteip=203.0.113.66')
        self.assertEqual(block["ufw"], "sudo ufw deny out to 203.0.113.66")
        self.assertEqual(by["malware-c2.example"]["hosts_line"], "0.0.0.0 malware-c2.example")

    def test_block_commands_reject_non_ips(self):
        from block_rules import block_commands
        self.assertIsNone(block_commands("1.2.3.4; rm -rf /"))
        self.assertIn("own network", block_commands("192.168.1.5")["caution"])
        self.assertTrue(block_commands("2001:db8::1")["iptables"].startswith("sudo ip6tables"))


class WebsiteFixTests(unittest.TestCase):
    def test_every_website_finding_gets_a_fix_and_a_block(self):
        import app
        calls = []

        def fake_fix(finding, use_ai=True):
            calls.append(finding["type"])
            return {"recommendation": f"fix for {finding['type']}", "source": "groq:test", "verification": {"ok": True}}

        with mock.patch.object(app, "remediate_website", side_effect=fake_fix), \
                mock.patch.object(app, "_persist"):
            rid = app._store_website((ROOT / "sample_logs" / "complex_access.log").read_text(), "c.log")
            findings = app.RESULTS.pop(rid)["findings"]
        self.assertGreater(len(findings), 20)
        self.assertEqual(len(calls), len(set(calls)))          # one AI call per attack type
        for f in findings:
            self.assertEqual(f["recommendation"], f"fix for {f['type']}")
            if f["source_ip"]:      # findings from many IPs have no single address to block
                self.assertTrue(f["block"]["ufw"].startswith("sudo ufw deny from "))
