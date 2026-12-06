"""
tests/test_ai_status.py
-----------------------
The /ai-status page must explain why an AI provider is not working.
Network calls are replaced by fakes, so no key or internet is needed.
Run:  python -m unittest tests.test_ai_status -v
"""
import os
import unittest
from unittest import mock

import requests

from tests import support  # noqa: E402  (also puts scripts/ on the path)
import app as webapp
from ai_analyzer import AIAnalyzer



def setUpModule():          # offline AI + temporary results file (tests/support.py)
    support.start()


def tearDownModule():
    support.stop()

class FakeResp:
    def __init__(self, status=200, body=None):
        self.status_code, self._body = status, body or {}
    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(str(self.status_code))
    def json(self):
        return self._body


class StatusTests(unittest.TestCase):
    def test_no_key_and_no_ollama(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("GROQ_API_KEY", None)
            with mock.patch("ai_analyzer.requests.get", side_effect=requests.ConnectionError()):
                st = AIAnalyzer().status()
        self.assertFalse(st["groq"]["ok"])
        self.assertIn("GROQ_API_KEY is not set", st["groq"]["detail"])
        self.assertFalse(st["ollama"]["ok"])
        self.assertIn("ollama pull", st["ollama"]["detail"])

    def test_rejected_key_is_explained(self):
        with mock.patch.dict(os.environ, {"GROQ_API_KEY": "bad"}):
            with mock.patch("ai_analyzer.requests.post", return_value=FakeResp(401, {"error": {"message": "Invalid API Key"}})):
                with mock.patch("ai_analyzer.requests.get", side_effect=requests.ConnectionError()):
                    st = AIAnalyzer().status()
        self.assertIn("rejected", st["groq"]["detail"])

    def test_working_groq_and_ollama(self):
        tags = FakeResp(200, {"models": [{"name": "llama3.2:latest"}]})
        with mock.patch.dict(os.environ, {"GROQ_API_KEY": "good"}):
            with mock.patch("ai_analyzer.requests.post", return_value=FakeResp(200)):
                with mock.patch("ai_analyzer.requests.get", return_value=tags):
                    st = AIAnalyzer().status()
        self.assertTrue(st["groq"]["ok"])
        self.assertTrue(st["ollama"]["ok"])

    def test_page_renders_and_never_shows_key(self):
        with mock.patch.dict(os.environ, {"GROQ_API_KEY": "gsk_SECRET123"}):
            with mock.patch("ai_analyzer.requests.post", return_value=FakeResp(401)):
                with mock.patch("ai_analyzer.requests.get", side_effect=requests.ConnectionError()):
                    r = webapp.app.test_client().get("/ai-status")
        html = r.get_data(as_text=True)
        self.assertEqual(r.status_code, 200)
        self.assertIn("AI status", html)
        self.assertNotIn("SECRET123", html)


if __name__ == "__main__":
    unittest.main()
