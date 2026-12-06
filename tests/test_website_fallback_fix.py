"""
tests/test_website_fallback_fix.py
----------------------------------
When no AI is available, each website attack type must get ITS OWN advice
(a sensitive-file probe once got the path-traversal advice by mistake).
Run:  python -m unittest tests.test_website_fallback_fix -v
"""
import unittest

from ai_analyzer import AIAnalyzer

EXPECTED = {
    "sql_injection": "parameterised queries",
    "xss": "HTML-encode",
    "path_traversal": "Reject any path containing",
    "brute_force_login": "Rate-limit the login",
    "http_flood": "Rate-limit requests per IP",
    "sensitive_path": "Remove or protect the exposed file",
    "suspicious_user_agent": "automated user agent",
    "command_injection": "Never pass user input to a system shell",
    "distributed_http_flood": "DDoS-protection service",
    "malformed_request": "rejects broken requests",
    "ssrf": "allow-list of outside sites",
    "webshell": "Take the uploaded script offline",
    "crlf_injection": "carriage-return and line-feed",
    "http_method_abuse": "Allow only GET, POST and HEAD",
}
NAMES = {
    "sql_injection": "SQL injection attempt",
    "xss": "Cross-site scripting (XSS) attempt",
    "path_traversal": "Directory traversal attempt",
    "brute_force_login": "Brute-force login attempt",
    "http_flood": "HTTP flood / high request rate",
    "sensitive_path": "Sensitive file / admin path probe",
    "suspicious_user_agent": "Suspicious / automated user agent",
    "command_injection": "Command injection attempt",
    "distributed_http_flood": "Distributed HTTP flood (DDoS)",
    "malformed_request": "Malformed / unreadable requests",
    "ssrf": "Server-side request forgery (SSRF)",
    "webshell": "Webshell upload / use",
    "crlf_injection": "CRLF injection (response splitting)",
    "http_method_abuse": "HTTP method abuse",
}


class FallbackFixTests(unittest.TestCase):
    def test_every_website_type_gets_its_own_advice(self):
        a = AIAnalyzer()
        for ftype, phrase in EXPECTED.items():
            rec, _expl, _conf, source = a._website_fallback(
                {"type": ftype}, NAMES[ftype], "/some/path", "test")
            self.assertIn(phrase, rec, ftype)
            self.assertEqual(source, "fallback-heuristic")

    def test_passive_check_findings_still_match_on_wording(self):
        a = AIAnalyzer()
        rec, *_ = a._website_fallback({}, "Missing Content Security Policy header",
                                      "https://example.com", "test")
        self.assertIn("Content-Security-Policy", rec)


if __name__ == "__main__":
    unittest.main()
