"""
Tests for three website-detection fixes:
  1. a distributed HTTP flood (one request each from ~400 IPs in ~60 s) is
     found by comparing a page with its NORMAL rate, not by counting per IP
  2. an attacker card counts each log line once, even if it matched 2 checks
  3. command injection is no longer ALSO labelled directory traversal
Run:  py -m unittest tests.test_three_fixes -v
"""
import io
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from tests import support  # noqa: E402
import app as webapp
import website_detector
import website_log_parser

T0 = datetime(2026, 11, 14, 0, 0, 0, tzinfo=timezone.utc)


def setUpModule():          # offline AI + temporary results file (tests/support.py)
    support.start()


def tearDownModule():
    support.stop()


def line(ip, when, request, status=200, agent="Mozilla/5.0 (Windows NT 10.0) Chrome/131"):
    stamp = when.strftime("%d/%b/%Y:%H:%M:%S +0000")
    return f'{ip} - - [{stamp}] "{request}" {status} 512 "-" "{agent}"'


def findings_of(lines):
    return website_detector.analyze_requests(website_log_parser.parse_access_text("\n".join(lines)))


def day_with_burst():
    """A whole day at ~1 request per 13 s over a few pages, plus the attack:
    400 requests to "/" from 400 different IPs in 60 s (~7 per second),
    many answered 503, all with the bare user agent "Mozilla/5.0"."""
    pages = ["/", "/about", "/products", "/contact"]
    lines = [line(f"192.0.2.{n % 200 + 1}", T0 + timedelta(seconds=13 * n), f"GET {pages[n % 4]} HTTP/1.1")
             for n in range(86400 // 13)]
    burst = T0 + timedelta(hours=14)
    for n in range(400):
        ip = f"198.51.{100 + n // 250}.{n % 250 + 1}"          # 400 different addresses
        lines.append(line(ip, burst + timedelta(seconds=n * 0.15), "GET / HTTP/1.1",
                          status=503 if n % 3 else 200, agent="Mozilla/5.0"))
    return sorted(lines, key=lambda l: l.split("[")[1])


# --------------------------------------------------------------------------
class Fix1DistributedFlood(unittest.TestCase):
    def test_burst_from_400_ips_in_60s_is_flagged(self):
        found = [f for f in findings_of(day_with_burst()) if f["type"] == "distributed_http_flood"]
        self.assertEqual(len(found), 1)
        d = found[0]["details"]
        self.assertEqual(d["path"], "/")
        self.assertEqual(d["window_sec"], 60)
        self.assertGreaterEqual(d["requests"], 390)
        self.assertGreaterEqual(d["distinct_ips"], 390)
        self.assertEqual(d["normal_per_10s"], 1)
        self.assertGreaterEqual(d["times_higher"], 10)
        self.assertGreater(d["share_503"], 0.5)                 # reported as extra evidence
        self.assertIn("503", found[0]["explanation"])
        self.assertIn("times higher than normal", found[0]["explanation"])

    def test_503s_are_not_required(self):
        lines = [l.replace('" 503 ', '" 200 ') for l in day_with_burst()]
        found = [f for f in findings_of(lines) if f["type"] == "distributed_http_flood"]
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["confidence"], "possible")      # 503s would make it "likely"

    def test_busy_but_steady_page_is_not_flagged(self):
        # 4 requests per second to "/" for 30 minutes from 200 addresses:
        # busy, but the same all the time, so nothing is far above normal.
        lines = [line(f"192.0.2.{n % 200 + 1}", T0 + timedelta(seconds=n * 0.25), "GET / HTTP/1.1")
                 for n in range(30 * 60 * 4)]
        types = {f["type"] for f in findings_of(lines)}
        self.assertNotIn("distributed_http_flood", types)

    def test_samples_have_no_new_flood_alarm(self):
        for name in ("sample_access.log", "complex_access.log"):
            found = website_detector.run_website_detection(str(support.ROOT / "sample_logs" / name))
            self.assertNotIn("distributed_http_flood", {f["type"] for f in found}, name)


# --------------------------------------------------------------------------
class Fix2UniqueLinesPerAttacker(unittest.TestCase):
    def test_brute_force_ip_with_60_lines_shows_60(self):
        # 60 login attempts from a script: brute force AND automated user agent.
        lines = [line("203.0.113.77", T0 + timedelta(seconds=2 * n), "POST /login HTTP/1.1",
                      status=401, agent="python-requests/2.31") for n in range(60)]
        with mock.patch.object(webapp, "_persist"):
            resp = webapp.app.test_client().post(
                "/website", data={"accesslog": (io.BytesIO("\n".join(lines).encode()), "a.log")},
                content_type="multipart/form-data")
            rid = resp.headers["Location"].split("rid=")[1]
            result = webapp.RESULTS[rid]
            page = webapp.app.test_client().get(f"/website?rid={rid}").get_data(as_text=True)
        types = {f["type"] for f in result["findings"]}
        self.assertTrue({"brute_force_login", "suspicious_user_agent"} <= types)
        self.assertGreater(sum(f["hit_count"] for f in result["findings"]), 60)   # the old double count
        card = result["groups"][0]
        self.assertEqual(card["ip"], "203.0.113.77")
        self.assertEqual(card["hits"], 60)
        self.assertIn('<span class="f-hits">60</span>', page)


# --------------------------------------------------------------------------
class Fix3TraversalVsCommandInjection(unittest.TestCase):
    def types(self, request):
        return {f["type"] for f in findings_of([line("203.0.113.80", T0, request)])}

    def test_semicolon_cat_is_command_injection_only(self):
        self.assertEqual(self.types("GET /ping?host=8.8.8.8;cat /etc/passwd HTTP/1.1"), {"command_injection"})

    def test_dot_dot_slash_is_traversal(self):
        self.assertEqual(self.types("GET /view?file=../../etc/passwd HTTP/1.1"), {"path_traversal"})

    def test_system_file_as_parameter_is_traversal(self):
        self.assertEqual(self.types("GET /view?file=/etc/passwd HTTP/1.1"), {"path_traversal"})

    def test_encoded_traversal(self):
        for req in ("GET /view?file=%2e%2e%2f%2e%2e%2fetc%2fpasswd HTTP/1.1",
                    "GET /view?file=%2e%2e/etc/passwd HTTP/1.1",
                    "GET /view?file=..%2fetc%2fpasswd HTTP/1.1",
                    "GET /view?file=..%5cwindows%5cwin.ini HTTP/1.1",
                    "GET /view?file=%252e%252e%252fetc%252fpasswd HTTP/1.1"):
            self.assertEqual(self.types(req), {"path_traversal"}, req)

    def test_normal_page_that_mentions_passwd_is_not_traversal(self):
        self.assertNotIn("path_traversal", self.types("GET /docs/etc/passwd-explained HTTP/1.1"))


if __name__ == "__main__":
    unittest.main()
