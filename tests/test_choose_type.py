"""
tests/test_choose_type.py
-------------------------
The home page asks which kind of file/target to check (three buttons: firewall, website, capture), and
the results page for website findings shows an organised evidence table.
Run:  python -m unittest tests.test_choose_type -v
"""
import io
import unittest
from pathlib import Path

from tests import support  # noqa: E402  (also puts scripts/ on the path)
import app as webapp

LOGS = Path(__file__).resolve().parent.parent / "sample_logs"



def setUpModule():          # offline AI + temporary results file (tests/support.py)
    support.start()


def tearDownModule():
    support.stop()

class ChooserTests(unittest.TestCase):
    def setUp(self):
        self.client = webapp.app.test_client()

    def page(self, query=""):
        return self.client.get("/" + query).get_data(as_text=True)

    def test_home_shows_three_buttons_and_no_form_yet(self):
        html = self.page()
        for label in ("Firewall log", "Website access log", "Wireshark capture"):
            self.assertIn(label, html)
        self.assertNotIn("Check a website address", html)
        self.assertNotIn('type="file"', html)

    def test_each_button_shows_its_own_form(self):
        self.assertIn('name="logfile"', self.page("?type=firewall"))
        self.assertIn('name="accesslog"', self.page("?type=website"))
        self.assertIn('name="capturefile"', self.page("?type=capture"))
        self.assertNotIn('name="url"', self.page("?type=url"))      # checker removed
        self.assertNotIn('name="accesslog"', self.page("?type=firewall"))

    def test_unknown_type_falls_back_to_chooser(self):
        self.assertNotIn('type="file"', self.page("?type=banana"))

    def test_wrong_file_gets_a_hint_but_is_not_rerouted(self):
        data = {"logfile": (io.BytesIO((LOGS / "sample_access.log").read_bytes()), "a.log")}
        r = self.client.post("/analyze", data=data)
        self.assertEqual(r.status_code, 422)
        self.assertIn("WEBSITE access log", r.get_data(as_text=True))
        data = {"accesslog": (io.BytesIO((LOGS / "sample_ufw.log").read_bytes()), "f.log")}
        r = self.client.post("/website", data=data)
        self.assertEqual(r.status_code, 422)
        self.assertIn("FIREWALL log", r.get_data(as_text=True))

    def test_website_finding_is_a_timeline(self):
        r = self.client.post("/sample/website")
        html = self.client.get(r.headers["Location"]).get_data(as_text=True)
        self.assertIn('class="tl"', html)
        self.assertIn("Attacker IP", html)
        self.assertIn("What happened", html)
        self.assertIn("right after", html)          # first step of every timeline


if __name__ == "__main__":
    unittest.main()
