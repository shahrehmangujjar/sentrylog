"""
tests/test_capture.py
---------------------
Tests for the Wireshark feature (capture_parser.py and the /capture routes).
The capture files are built in memory by make_sample_pcap.py, so no Wireshark
and no internet are needed. Run from the sentrylog folder:
    py -m unittest tests.test_capture -v
"""
import io
import os
import unittest

from tests import support  # noqa: E402  (also puts scripts/ on the path)
import app as webapp
import capture_parser as C
import make_sample_pcap as M
from pipeline import run_pipeline

os.environ.pop("GROQ_API_KEY", None)        # tests must never call the cloud



def setUpModule():          # offline AI + temporary results file (tests/support.py)
    support.start()


def tearDownModule():
    support.stop()

class ParsingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.packets = M.build_packets()
        cls.pcap = M.to_pcap_bytes(cls.packets)
        cls.pcapng = M.to_pcapng_bytes(cls.packets)

    def test_pcap_is_read(self):
        text, stats = C.parse_capture(self.pcap)
        self.assertEqual(stats["format"], "pcap")
        self.assertEqual(stats["packets_read"], len(self.packets))
        self.assertGreater(stats["events"], 1000)
        self.assertIn("[UFW BLOCK]", text)
        self.assertIn("[UFW ALLOW]", text)

    def test_pcapng_gives_the_same_events_as_pcap(self):
        text_pcap, _ = C.parse_capture(self.pcap)
        text_ng, stats = C.parse_capture(self.pcapng)
        self.assertEqual(stats["format"], "pcapng")
        self.assertEqual(text_pcap, text_ng)

    def test_big_endian_pcap_is_read(self):
        text_le, _ = C.parse_capture(self.pcap)
        text_be, _ = C.parse_capture(M.to_pcap_bytes(self.packets, ">"))
        self.assertEqual(text_le, text_be)

    def test_unusable_packets_are_counted_not_fatal(self):
        _text, stats = C.parse_capture(self.pcap)
        self.assertEqual(stats["skipped_ipv6"], 3)
        self.assertEqual(stats["skipped_damaged"], 2)
        self.assertEqual(stats["skipped_other"], 5)     # 3 ARP, 1 GRE, 1 fragment
        self.assertGreater(stats["skipped_responses"], 0)

    def test_replies_are_not_turned_into_events(self):
        text, _ = C.parse_capture(self.pcap)
        # the server answering a scan must not look like the server scanning someone
        self.assertNotIn("SRC=192.168.1.5 DST=203.0.113.50", text)

    def test_unanswered_syn_is_block_and_answered_syn_is_allow(self):
        text, _ = C.parse_capture(self.pcap)
        flood = [l for l in text.splitlines() if "SRC=185.143.223.10" in l]
        self.assertTrue(flood and all("[UFW BLOCK]" in l for l in flood))
        open_port = [l for l in text.splitlines() if "SRC=203.0.113.50" in l and "DPT=443" in l]
        self.assertTrue(open_port and "[UFW ALLOW]" in open_port[0])


class DamagedFileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.packets = M.build_packets()

    def test_cut_off_pcap_still_reads_the_good_part(self):
        data = M.to_pcap_bytes(self.packets)
        text, stats = C.parse_capture(data[:len(data) // 2])
        self.assertTrue(stats["truncated_file"])
        self.assertGreater(stats["events"], 100)

    def test_cut_off_pcapng_still_reads_the_good_part(self):
        data = M.to_pcapng_bytes(self.packets)
        text, stats = C.parse_capture(data[:len(data) // 2 + 3])
        self.assertTrue(stats["truncated_file"])
        self.assertGreater(stats["events"], 100)

    def test_empty_file(self):
        with self.assertRaises(C.CaptureError):
            C.parse_capture(b"")

    def test_header_only_file(self):
        with self.assertRaises(C.CaptureError):
            C.parse_capture(M.to_pcap_bytes([]))

    def test_wrong_file_type(self):
        with self.assertRaises(C.CaptureError) as ctx:
            C.parse_capture(b"Nov 14 10:00:00 host kernel: [UFW BLOCK] SRC=1.2.3.4\n")
        self.assertIn("Wireshark", str(ctx.exception))

    def test_random_bytes_after_a_valid_header_never_crash(self):
        junk = M.to_pcap_bytes([])[:24] + bytes(range(256)) * 20
        try:
            C.parse_capture(junk)
        except C.CaptureError:
            pass                                          # a clear error is fine; a crash is not

    def test_corrupted_files_never_crash(self):
        """Regression: a damaged time stamp once crashed the date conversion.
        Flip random bytes in valid files; the only allowed outcomes are
        'parsed' or a clean CaptureError."""
        import random
        rng = random.Random(7)
        for blob in (M.to_pcap_bytes(self.packets), M.to_pcapng_bytes(self.packets)):
            for i in range(150):
                data = bytearray(blob)
                for _ in range(rng.choice([1, 5, 50, 500])):
                    data[rng.randrange(len(data))] = rng.randrange(256)
                if i % 3 == 0:
                    data = data[:rng.randrange(1, len(data))]
                try:
                    C.parse_capture(bytes(data))
                except C.CaptureError:
                    pass

    def test_impossible_timestamp_is_skipped(self):
        packets = [(4_200_000_000, p) for _t, p in self.packets[:20]] + self.packets   # year 2103
        _text, stats = C.parse_capture(M.to_pcap_bytes(packets))
        self.assertGreaterEqual(stats["skipped_damaged"], 20)

    def test_event_cap(self):
        old = C.MAX_EVENTS
        C.MAX_EVENTS = 50
        try:
            _text, stats = C.parse_capture(M.to_pcap_bytes(self.packets))
        finally:
            C.MAX_EVENTS = old
        self.assertTrue(stats["capped"])
        self.assertEqual(stats["events"], 50)


class DetectionTests(unittest.TestCase):
    """The existing detectors must find the attacks planted in the sample."""

    @classmethod
    def setUpClass(cls):
        text, cls.stats = C.parse_capture(M.to_pcap_bytes(M.build_packets()))
        cls.result = run_pipeline(text, "sample_capture.pcap")
        cls.found = {(f["ip"], f["attack_type"]) for f in cls.result["flagged"]}

    def test_planted_attacks_are_found(self):
        for ip, attack in (("203.0.113.50", "port_scan"), ("198.51.100.23", "brute_force"),
                           ("185.143.223.10", "dos"), ("192.168.1.21", "dns_tunneling"),
                           ("192.168.1.5", "data_exfiltration")):
            self.assertIn((ip, attack), self.found)

    def test_harmless_visitor_is_not_flagged(self):
        self.assertNotIn("192.0.2.200", {ip for ip, _ in self.found})

    def test_server_is_not_called_a_scanner(self):
        self.assertNotIn(("192.168.1.5", "port_scan"), self.found)


class WebRouteTests(unittest.TestCase):
    def setUp(self):
        self.client = webapp.app.test_client()
        self.pcap = M.to_pcap_bytes(M.build_packets())

    def post(self, data, name="a.pcap", url="/capture", field="capturefile"):
        return self.client.post(url, data={field: (io.BytesIO(data), name)})

    def test_fourth_button_and_form(self):
        html = self.client.get("/").get_data(as_text=True)
        self.assertIn("Wireshark capture", html)
        html = self.client.get("/?type=capture").get_data(as_text=True)
        self.assertIn('name="capturefile"', html)

    def test_upload_goes_to_the_firewall_results_page(self):
        r = self.post(self.pcap)
        self.assertEqual(r.status_code, 303)
        self.assertIn("/results/", r.headers["Location"])
        page = self.client.get(r.headers["Location"]).get_data(as_text=True)
        self.assertIn("Built from a Wireshark capture", page)
        self.assertIn("203.0.113.50", page)

    def test_sample_button(self):
        r = self.client.post("/sample/capture")
        self.assertEqual(r.status_code, 303)

    def test_wrong_extension(self):
        r = self.post(self.pcap, name="a.txt")
        self.assertEqual(r.status_code, 400)

    def test_text_log_under_capture_button_gets_a_hint(self):
        log = b"Nov 14 10:00:00 h kernel: [UFW BLOCK] IN=eth0 SRC=1.2.3.4 DST=5.6.7.8 PROTO=TCP SPT=1 DPT=22 SYN\n"
        r = self.post(log, name="firewall.pcap")
        self.assertEqual(r.status_code, 422)
        self.assertIn("FIREWALL log", r.get_data(as_text=True))

    def test_capture_under_firewall_button_gets_a_hint_but_is_not_rerouted(self):
        r = self.post(self.pcap, name="x.log", url="/analyze", field="logfile")
        self.assertEqual(r.status_code, 422)
        self.assertIn("WIRESHARK capture", r.get_data(as_text=True))

    def test_size_limits(self):
        big = b"x" * (6 * 1024 * 1024)
        self.assertEqual(self.post(big, "a.log", "/analyze", "logfile").status_code, 413)   # text limit still 5 MB
        self.assertNotEqual(self.post(b"\x00" * (6 * 1024 * 1024), "a.pcap").status_code, 413)  # capture allows more
        self.assertNotEqual(self.post(b"\x00" * (30 * 1024 * 1024), "a.pcap").status_code, 413)  # over the old 25 MB
        over = (webapp.MAX_CAPTURE_MB + 1) * 1024 * 1024                                      # just over 70 MB
        self.assertEqual(self.post(b"\x00" * over, "a.pcap").status_code, 413)


if __name__ == "__main__":
    unittest.main()
