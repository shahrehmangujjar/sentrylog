import io
import json
import re
import unittest
from datetime import datetime, timedelta
from pathlib import Path

from tests import support  # noqa: E402  (also puts scripts/ on the path)
import app as webapp
from attack_replay import build_replay

BASE = Path(__file__).resolve().parent


def ev(sec, ip, port, action="BLOCK"):
    return {"timestamp": datetime(2026, 11, 13, 2, 0, 0) + timedelta(seconds=sec),
            "src_ip": ip, "dst_port": port, "action": action}



def setUpModule():          # offline AI + temporary results file (tests/support.py)
    support.start()


def tearDownModule():
    support.stop()

class ReplayTests(unittest.TestCase):
    def test_only_flagged_ips_in_time_order(self):
        events = [ev(30, "1.1.1.1", 22), ev(10, "2.2.2.2", 80), ev(5, "1.1.1.1", 22), ev(20, "1.1.1.1", 22)]
        flagged = [{"ip": "1.1.1.1", "attack_type": "brute_force"}]
        r = build_replay(events, flagged)
        self.assertEqual([s["offset_s"] for s in r["steps"]], [0, 15, 25])
        self.assertTrue(all(s["ip"] == "1.1.1.1" for s in r["steps"]))
        self.assertEqual(r["summary"]["noise_events"], 1)
        self.assertEqual(r["steps"][0]["note"], "Attempt 1 on port 22")

    def test_phase_split_on_long_gap(self):
        events = [ev(0, "1.1.1.1", 22), ev(10, "1.1.1.1", 22), ev(500, "1.1.1.1", 22)]
        r = build_replay(events, [{"ip": "1.1.1.1", "attack_type": "brute_force"}], gap_seconds=120)
        self.assertEqual([p["count"] for p in r["phases"]], [2, 1])

    def test_iso_string_timestamps_and_empty(self):
        e = [{"timestamp": "2026-11-13T02:00:00", "src_ip": "1.1.1.1", "dst_port": 1, "action": "BLOCK"}]
        self.assertEqual(len(build_replay(e, [{"ip": "1.1.1.1", "attack_type": "port_scan"}])["steps"]), 1)
        self.assertEqual(build_replay(e, [])["steps"], [])


class AppTests(unittest.TestCase):
    def setUp(self):
        webapp.app.config["TESTING"] = True
        self.c = webapp.app.test_client()

    def _sample(self):
        resp = self.c.post("/sample")
        self.assertEqual(resp.status_code, 303)
        return resp.headers["Location"]

    def test_sample_detects_labelled_attackers_exactly(self):
        page = self.c.get(self._sample()).get_data(as_text=True)
        labels = json.loads((BASE / "sample_logs" / "sample_ufw.labels.json").read_text())
        for ip in labels["attackers"]:
            self.assertIn(ip, page)
        for ip in labels["benign_near_miss"]:
            self.assertNotIn(ip, page)
        self.assertIn("Attack replay", page)
        self.assertIn("ufw deny from", page)

    def test_replay_api_and_report_download(self):
        rid = self._sample().rsplit("/", 1)[1]
        steps = self.c.get(f"/api/replay/{rid}").get_json()["steps"]
        self.assertGreater(len(steps), 100)
        self.assertEqual([s["offset_s"] for s in steps], sorted(s["offset_s"] for s in steps))
        rep = self.c.get(f"/report/{rid}.md")
        self.assertIn("attachment", rep.headers["Content-Disposition"])
        self.assertIn("SentryLog AI security report", rep.get_data(as_text=True))

    def test_rejects_bad_uploads(self):
        r = self.c.post("/analyze", data={"logfile": (io.BytesIO(b"x"), "evil.exe")}, content_type="multipart/form-data")
        self.assertEqual(r.status_code, 400)
        r = self.c.post("/analyze", data={"logfile": (io.BytesIO(b"hello world"), "a.log")}, content_type="multipart/form-data")
        self.assertEqual(r.status_code, 422)
        r = self.c.post("/analyze", data={}, content_type="multipart/form-data")
        self.assertEqual(r.status_code, 400)
        big = io.BytesIO(b"a" * (webapp.MAX_UPLOAD_MB * 1024 * 1024 + 10))
        r = self.c.post("/analyze", data={"logfile": (big, "big.log")}, content_type="multipart/form-data")
        self.assertEqual(r.status_code, 413)

    def test_hostile_filename_and_headers(self):
        line = "Nov 13 02:00:00 h kernel: [UFW BLOCK] SRC=9.9.9.9 DST=10.0.0.5 PROTO=TCP DPT=22\n"
        r = self.c.post("/analyze", data={"logfile": (io.BytesIO(line.encode()), '<script>alert(1)</script>.log')},
                        content_type="multipart/form-data")
        self.assertEqual(r.status_code, 303)
        page = self.c.get(r.headers["Location"])
        self.assertNotIn("<script>alert(1)", page.get_data(as_text=True))
        self.assertIn("default-src 'self'", page.headers["Content-Security-Policy"])
        self.assertEqual(page.headers["X-Content-Type-Options"], "nosniff")

    def test_unknown_result_is_404_with_message(self):
        r = self.c.get("/results/nope")
        self.assertEqual(r.status_code, 404)
        self.assertIn("upload the log again", r.get_data(as_text=True))

    def test_no_inline_scripts_for_csp(self):
        page = self.c.get(self._sample()).get_data(as_text=True)
        for m in re.finditer(r"<script([^>]*)>", page):
            attrs = m.group(1)
            self.assertTrue("src=" in attrs or "application/json" in attrs, attrs)


if __name__ == "__main__":
    unittest.main()
