"""
tests/test_ai_providers.py
--------------------------
Tests for the provider order in ai_analyzer: Groq -> Ollama -> rule-based
fallback. Nothing here touches the internet: requests.post is replaced by
a fake, so the tests are fast and need no API key.

Run from the sentrylog folder:
    python -m unittest tests.test_ai_providers -v
"""
import os
import unittest
from unittest import mock

import requests

import ai_analyzer
from ai_analyzer import AIAnalyzer
from mock_data import all_mock_threats

GOOD_JSON = ('{"attack_classification": "SSH brute-force", '
             '"explanation": "Many tries on port 22.", "confidence": "high"}')
FIX_JSON = ('{"recommendation": "Add the missing header.", '
            '"explanation": "Headers protect visitors.", "confidence": "high"}')


class FakeResponse:
    def __init__(self, status=200, body=None):
        self.status_code, self._body = status, body or {}

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f"{self.status_code} error")

    def json(self):
        return self._body


def groq_ok(text):
    return FakeResponse(200, {"choices": [{"message": {"content": text}}]})


class ProviderOrderTests(unittest.TestCase):
    def setUp(self):
        self.threat = all_mock_threats()[0]
        self.finding = {"name": "Missing Content Security Policy header",
                        "url": "https://example.com", "severity": "Medium",
                        "evidence": "response headers did not include CSP"}

    def analyzer(self, ollama=GOOD_JSON):
        a = AIAnalyzer()
        a.calls = []

        def fake_ollama(prompt):
            a.calls.append("ollama")
            if ollama is None:
                raise ConnectionError("ollama is down")
            return ollama
        a._call_ollama = fake_ollama
        return a

    def test_no_key_uses_ollama_and_never_calls_groq(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("GROQ_API_KEY", None)
            with mock.patch("ai_analyzer.requests.post") as post:
                a = self.analyzer()
                result = a.analyze(self.threat)
        post.assert_not_called()
        self.assertTrue(result.source.startswith("ollama:"))

    def test_key_set_groq_answers_first(self):
        with mock.patch.dict(os.environ, {"GROQ_API_KEY": "test-key"}):
            with mock.patch("ai_analyzer.requests.post",
                            return_value=groq_ok(GOOD_JSON)) as post:
                a = self.analyzer()
                result = a.analyze(self.threat)
        self.assertTrue(result.source.startswith("groq:"))
        self.assertEqual(a.calls, [])                 # Ollama not needed
        sent = post.call_args.kwargs["headers"]["Authorization"]
        self.assertEqual(sent, "Bearer test-key")

    def test_groq_rate_limit_falls_back_to_ollama_then_cools_down(self):
        with mock.patch.dict(os.environ, {"GROQ_API_KEY": "test-key"}):
            with mock.patch("ai_analyzer.requests.post",
                            return_value=FakeResponse(429)) as post:
                a = self.analyzer()
                first = a.analyze(self.threat)
                second = a.analyze(self.threat)
        self.assertTrue(first.source.startswith("ollama:"))
        self.assertTrue(second.source.startswith("ollama:"))
        self.assertEqual(post.call_count, 1)          # Groq skipped 2nd time

    def test_groq_timeout_falls_back_to_ollama(self):
        with mock.patch.dict(os.environ, {"GROQ_API_KEY": "test-key"}):
            with mock.patch("ai_analyzer.requests.post",
                            side_effect=requests.Timeout("slow")):
                result = self.analyzer().analyze(self.threat)
        self.assertTrue(result.source.startswith("ollama:"))

    def test_everything_down_uses_rule_based_fallback(self):
        with mock.patch.dict(os.environ, {"GROQ_API_KEY": "test-key"}):
            with mock.patch("ai_analyzer.requests.post",
                            side_effect=requests.ConnectionError("offline")):
                result = self.analyzer(ollama=None).analyze(self.threat)
        self.assertEqual(result.source, "fallback-heuristic")
        self.assertTrue(result.explanation)

    def test_website_remediation_uses_groq(self):
        with mock.patch.dict(os.environ, {"GROQ_API_KEY": "test-key"}):
            with mock.patch("ai_analyzer.requests.post",
                            return_value=groq_ok(FIX_JSON)):
                fix = self.analyzer().remediate_website(self.finding)
        self.assertTrue(fix["source"].startswith("groq:"))
        self.assertTrue(fix["recommendation"])

    def test_website_remediation_falls_back_when_all_down(self):
        with mock.patch.dict(os.environ, {"GROQ_API_KEY": "test-key"}):
            with mock.patch("ai_analyzer.requests.post",
                            side_effect=requests.ConnectionError("offline")):
                fix = self.analyzer(ollama=None).remediate_website(self.finding)
        self.assertFalse(fix["source"].startswith(("groq:", "ollama:")))
        self.assertTrue(fix["recommendation"])


if __name__ == "__main__":
    unittest.main()
