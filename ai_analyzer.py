"""
ai_analyzer.py — Member 2, module 1 of 3.

Sends each DetectedThreat (from Member 1) to a local LLM served by Ollama
(http://localhost:11434) and returns a structured AIAnalysis: attack
classification, plain-language explanation, and a confidence tag.

Design notes
------------
* The prompt asks the model to reply with STRICT JSON so we can parse it
  deterministically. Anything we cannot parse is never silently trusted —
  the analyzer falls back to a transparent heuristic so the pipeline keeps
  working and the *source* field always records where the answer came from.
* If Ollama is not running, the same fallback engages, so you can develop
  offline and get richer explanations the moment Ollama is up.
* Order of attempts: Groq (only if GROQ_API_KEY is set) -> local Ollama ->
  built-in rule-based fallback. Every analysis records which one answered
  in its `source` field ("groq:<model>", "ollama:<model>" or fallback).
* PRIVACY: with a Groq key set, the finding text (IPs, URLs, a few evidence
  lines) is sent to Groq's servers. Without a key nothing leaves the machine.
  Use sample/synthetic logs for demos, not real company logs.

CHANGES (v2)
------------
* Every analysis is now AUDITED by ExplanationChecker (rule_validator.py):
  invented IPs / ports / inflated counts / label-vs-detector mismatch are
  recorded in analysis.verification and the confidence is downgraded to "low".
* The fallback's technical error text is no longer glued onto the explanation;
  it is stored in analysis.fallback_reason (debug field).
* JSON extraction regex fixed (greedy) so nested JSON no longer breaks it.
* temperature=0 sent to Ollama for repeatable demo output.
"""
from __future__ import annotations
import ipaddress
import json
import os
import re
import time
from typing import List
from urllib.parse import urlsplit

import requests  # pip install requests

from shared_schema import AIAnalysis, DetectedThreat, ParsedEvent
from rule_validator import ExplanationChecker

OLLAMA_URL = "http://localhost:11434/api/generate"
# Default: Llama 3.2 (install it with: ollama pull llama3.2).
# Any other pulled model works too. Change it without editing code:
#   PowerShell:  $env:OLLAMA_MODEL="dolphin-mistral"
DEFAULT_MODEL = os.environ.get("OLLAMA_MODEL", "llama3.2")
REQUEST_TIMEOUT = 60                # seconds; local LLMs can be slow on CPU

# One upload must not wait minutes for the AI. The AI explains the worst
# finding of each attack type; the others of the same type, and everything
# after this many seconds, get the instant built-in explanation instead.
AI_TIME_BUDGET = 45                 # seconds of AI time per uploaded file

# Login ports -> the name used in the built-in explanation.
LOGIN_SERVICE = {21: "FTP", 22: "SSH", 23: "Telnet", 3389: "RDP (Remote Desktop)"}

# --- Groq (fast free cloud model, tried FIRST when a key is configured) ----
# Set the key as an environment variable. NEVER write it in the code:
#   Windows PowerShell:  $env:GROQ_API_KEY="gsk_..."
#   Windows CMD:         set GROQ_API_KEY=gsk_...
#   Mac / Linux:         export GROQ_API_KEY="gsk_..."
GROQ_URL = "https://api.groq.com/openai/v1/chat/completions"
GROQ_MODEL = os.environ.get("GROQ_MODEL", "openai/gpt-oss-120b")
GROQ_TIMEOUT = 20                   # seconds; Groq is fast, so give up quickly
GROQ_COOLDOWN = 60                  # after a Groq failure, skip it this long


# website_detector finding type -> the keyword the fallback fix is chosen by
WEBSITE_TYPE_KEYWORD = {
    "sql_injection": "sql",
    "xss": "xss",
    "path_traversal": "traversal",
    "brute_force_login": "brute",
    "http_flood": "flood",
    "sensitive_path": "sensitive",
    "suspicious_user_agent": "user agent",
    "command_injection": "command injection",
    "distributed_http_flood": "distributed flood",
    "malformed_request": "malformed",
    "ssrf": "ssrf",
    "webshell": "webshell",
    "crlf_injection": "crlf",
    "http_method_abuse": "method abuse",
}


class AIAnalyzer:
    def __init__(self, model: str = DEFAULT_MODEL, ollama_url: str = OLLAMA_URL):
        self.model = model
        self.ollama_url = ollama_url
        self._groq_skip_until = 0.0          # time until which Groq is skipped
        self.explanation_checker = ExplanationChecker()

    # ------------------------------------------------------------------ #
    # public API
    # ------------------------------------------------------------------ #
    def analyze(self, threat: DetectedThreat) -> AIAnalysis:
        """Classify + explain ONE threat. Never raises: on any failure the
        heuristic fallback is used and the fallback is labelled as such."""
        prompt = self._build_prompt(threat)
        try:
            raw, source = self._call_llm(prompt)
            parsed = self._parse_model_json(raw)
            analysis = AIAnalysis(
                threat_id=threat.threat_id,
                attack_classification=str(parsed["attack_classification"]).strip(),
                explanation=str(parsed["explanation"]).strip(),
                confidence=parsed.get("confidence", "low"),
                source=source,
                raw_model_output=raw,
            )
        except Exception as exc:    # connection refused, bad JSON, timeout...
            analysis = self._heuristic_fallback(threat, reason=f"{type(exc).__name__}: {str(exc)[:200]}")
        return self._verify(analysis, threat)

    def analyze_batch(self, threats: List[DetectedThreat]) -> List[AIAnalysis]:
        return [self.analyze(t) for t in threats]

    # ------------------------------------------------------------------ #
    # verification of the model's text against the detector's evidence
    # ------------------------------------------------------------------ #
    def _verify(self, analysis: AIAnalysis, threat: DetectedThreat) -> AIAnalysis:
        try:
            analysis.verification = self.explanation_checker.check(analysis, threat)
        except Exception as exc:  # the checker must never break the pipeline
            analysis.verification = {"status": "UNVERIFIED", "ok": False,
                                     "issues": [f"checker error: {exc}"]}
        if not analysis.verification.get("ok", False):
            analysis.confidence = "low"
        return analysis

    # ------------------------------------------------------------------ #
    # Ollama plumbing
    # ------------------------------------------------------------------ #
    def _build_prompt(self, threat: DetectedThreat) -> str:
        ev = threat.evidence
        ports = ev.get("ports", [])
        return (
            "You are a firewall security analyst. A log-analysis system has "
            "flagged the activity below from a single source IP in a saved "
            "UFW/iptables log.\n\n"
            f"Source IP: {threat.source_ip}\n"
            f"Detected pattern: {threat.threat_type}\n"
            f"Hit count: {ev.get('hit_count')} events in "
            f"{ev.get('time_window_sec')} seconds\n"
            f"Destination ports touched: {ports}\n"
            f"Protocols: {ev.get('protocols')}\n"
            f"First seen: {ev.get('first_seen')}  Last seen: {ev.get('last_seen')}\n\n"
            "Reply with ONLY a JSON object (no markdown fences, no prose) "
            "with exactly these keys:\n"
            '  "attack_classification": short label, e.g. "SSH brute-force"\n'
            '  "explanation": 2-4 sentences a non-expert admin can act on; '
            "cite the numbers above as evidence\n"
            '  "confidence": one of "high", "medium", "low"\n'
            "Do not invent IPs, ports, or counts that were not given to you."
        )

    def status(self) -> dict:
        """Test each AI provider and say, in plain words, what is wrong.
        Used by the /ai-status page. Never raises and never shows the key."""
        # ---- Groq
        key = os.environ.get("GROQ_API_KEY")
        if not key:
            groq = {"ok": False, "detail": "GROQ_API_KEY is not set. It must be set in the SAME PowerShell window that runs py app.py."}
        else:
            try:
                resp = requests.post(
                    GROQ_URL,
                    headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
                    json={"model": GROQ_MODEL, "max_tokens": 16,
                          "messages": [{"role": "user", "content": "Reply with the word OK."}]},
                    timeout=GROQ_TIMEOUT)
                if resp.status_code == 200:
                    groq = {"ok": True, "detail": f"Working. Model: {GROQ_MODEL}."}
                else:
                    try:
                        msg = resp.json().get("error", {}).get("message", "")
                    except ValueError:
                        msg = ""
                    hints = {401: "The key was rejected. It is mistyped, deleted or revoked: create a new key at console.groq.com/keys.",
                             404: f"Model '{GROQ_MODEL}' was not found. Set GROQ_MODEL to a model your account can use.",
                             429: "Rate limit reached. Wait a minute and try again."}
                    groq = {"ok": False, "detail": f"Groq answered HTTP {resp.status_code}. "
                                                   f"{hints.get(resp.status_code, '')} {msg[:160]}".strip()}
            except requests.RequestException as exc:
                groq = {"ok": False, "detail": f"Could not reach Groq ({type(exc).__name__}). Check your internet connection or firewall."}
        groq["key_set"] = bool(key)

        # ---- Ollama (local Llama)
        base = self.ollama_url.rsplit("/api/", 1)[0]
        try:
            resp = requests.get(base + "/api/tags", timeout=3)
            resp.raise_for_status()
            names = [m.get("name", "") for m in resp.json().get("models", [])]
            if any(n == self.model or n.startswith(self.model + ":") for n in names):
                ollama = {"ok": True, "detail": f"Running, and model '{self.model}' is installed."}
            else:
                ollama = {"ok": False, "detail": f"Ollama is running but model '{self.model}' is not installed. "
                                                 f"Run: ollama pull {self.model}, or use one you already have, e.g. "
                                                 f"$env:OLLAMA_MODEL=\"{(names[0].split(':')[0] if names else self.model)}\" "
                                                 f"(then restart the app). Installed: {', '.join(names) or 'none'}."}
        except requests.RequestException:
            ollama = {"ok": False, "detail": "Ollama is not running (or not installed). Install it from ollama.com, then run: ollama pull " + self.model}
        return {"groq": groq, "ollama": ollama}

    def _call_llm(self, prompt: str):
        """Ask the best available model. Returns (text, source_label).
        Groq first (fast, free) if GROQ_API_KEY is set; if it is missing,
        slow, rate-limited (429) or errors, quietly use local Ollama.
        If Ollama also fails, the exception goes to the caller, which uses
        the rule-based fallback."""
        if os.environ.get("GROQ_API_KEY") and time.time() >= self._groq_skip_until:
            try:
                return self._call_groq(prompt), f"groq:{GROQ_MODEL}"
            except Exception:
                # Do not hammer Groq (or wait 20 s each time) after a failure.
                self._groq_skip_until = time.time() + GROQ_COOLDOWN
        return self._call_ollama(prompt), f"ollama:{self.model}"

    def _call_groq(self, prompt: str) -> str:
        resp = requests.post(
            GROQ_URL,
            headers={"Authorization": f"Bearer {os.environ['GROQ_API_KEY']}",
                     "Content-Type": "application/json"},
            json={"model": GROQ_MODEL,
                  "messages": [{"role": "user", "content": prompt}],
                  "temperature": 0,
                  "max_tokens": 1024,
                  "response_format": {"type": "json_object"}},
            timeout=GROQ_TIMEOUT,
        )
        resp.raise_for_status()
        return resp.json()["choices"][0]["message"]["content"]

    def _call_ollama(self, prompt: str) -> str:
        resp = requests.post(
            self.ollama_url,
            json={"model": self.model, "prompt": prompt, "stream": False,
                  "format": "json", "options": {"temperature": 0}},
            timeout=REQUEST_TIMEOUT,
        )
        resp.raise_for_status()
        return resp.json()["response"]

    @staticmethod
    def _parse_model_json(raw: str,
                          required=("attack_classification", "explanation")) -> dict:
        """Tolerant JSON extraction: finds the outermost {...} block even if
        the model adds chatter or markdown fences around it. Raises
        ValueError on hard failure. `required` lets the website-remediation
        prompt ask for different keys without duplicating this parser."""
        raw = raw.strip()
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            m = re.search(r"\{.*\}", raw, re.DOTALL)   # greedy: survives nesting
            if not m:
                raise ValueError(f"model returned no JSON: {raw[:200]!r}")
            try:
                data = json.loads(m.group(0))
            except json.JSONDecodeError as exc:
                raise ValueError(f"model JSON unparseable: {exc}") from exc
        if not isinstance(data, dict):
            raise ValueError("model JSON is not an object")
        for key in required:
            if key not in data or not str(data[key]).strip():
                raise ValueError(f"model JSON missing key {key!r}")
        if data.get("confidence") not in ("high", "medium", "low"):
            data["confidence"] = "low"
        return data

    # ------------------------------------------------------------------ #
    # offline fallback (kept deliberately transparent, never fakes 'ollama')
    # ------------------------------------------------------------------ #
    def _heuristic_fallback(self, threat: DetectedThreat, reason: str,
                            marker: str = " (Generated by the built-in rule-based analyzer; "
                                          "no AI model was available.)") -> AIAnalysis:
        ev = threat.evidence
        n, window = ev.get("hit_count", 0), ev.get("time_window_sec", 0)
        ports = ev.get("ports", [])
        rate = (n / (window / 60)) if window else 0.0

        if threat.threat_type == "brute_force":
            try:
                service = LOGIN_SERVICE.get(int(ports[0])) if len(ports) == 1 else None
            except (TypeError, ValueError):
                service = None
            label = f"{service} brute-force" if service else "Password-guessing (brute-force)"
            expl = (f"{threat.source_ip} made {n} connection attempts to port "
                    f"{ports[0] if ports else '?'} within {window} seconds "
                    f"(~{rate:.0f}/min). Repeated rejected logins from one IP "
                    "in a short window is the classic signature of a password-"
                    "guessing attack. Recommend denying the IP at the firewall.")
            conf = "high" if n >= 20 else "medium"
        elif threat.threat_type == "port_scan":
            label = "Port scan"
            expl = (f"{threat.source_ip} touched {len(ports)} distinct ports "
                    f"({ports[:5]}...) in {window} seconds. Sequential or "
                    "broad probing of many services indicates reconnaissance. "
                    "Recommend denying the IP and reviewing exposed services.")
            conf = "high" if len(ports) >= 10 else "medium"
        else:
            # High-impact findings keep a block-eligible risk even when no AI is
            # available: DoS/DNS-tunneling/data-exfiltration are High/Critical
            # per the detector, so the fallback must not mark them "Low"
            # (rule_generator.py skips every "low" risk, so no block rule would
            # ever be suggested for them).
            if threat.threat_type == "dos":
                label = "Denial of service"
                expl = (f"{threat.source_ip} produced {n} flood events toward "
                        f"{ports[0] if ports else '?'} within {window} seconds "
                        f"(~{rate:.0f}/min). A sustained one-sided flood is a "
                        "denial-of-service attack. Recommend denying the source.")
                conf = "high"
            elif threat.threat_type == "dns_tunneling":
                label = "DNS tunneling"
                expl = (f"{threat.source_ip} produced {n} DNS events toward port "
                        f"{ports[0] if ports else 53} within {window} seconds. "
                        "Unusual volume on port 53 can hide a covert channel. "
                        "Recommend rate-limiting and inspecting DNS traffic.")
                conf = "high"
            elif threat.threat_type == "data_exfiltration":
                label = "Data exfiltration"
                expl = (f"{threat.source_ip} produced {n} data-events toward an "
                        f"external host within {window} seconds. Large outbound "
                        "volume suggests data leaving the network. Recommend "
                        "blocking the destination and reviewing the transfer.")
                conf = "high"
            else:
                label = "Suspicious activity"
                expl = (f"{threat.source_ip} produced {n} flagged events. "
                        "Pattern does not match a known template; treat as "
                        "suspicious and monitor.")
                conf = "low"

        # Clean, analyst-friendly marker; technical detail goes to fallback_reason.
        expl += marker
        return AIAnalysis(
            threat_id=threat.threat_id,
            attack_classification=label,
            explanation=expl,
            confidence=conf,
            source="fallback-heuristic",
            raw_model_output="",
            fallback_reason=reason,
        )

    # ------------------------------------------------------------------ #
    # Website findings: one more finding type the same analyzer can
    # explain. Same Ollama call, same JSON parsing, same fallback pattern,
    # same ExplanationChecker audit against the evidence.
    # ------------------------------------------------------------------ #
    def remediate_website(self, finding: dict, use_ai: bool = True) -> dict:
        """Write ONE practical, plain-language fix for a website finding.
        Never raises: on any failure the rule-based fallback is used and the
        result records where the text came from."""
        name = finding.get("name") or finding.get("attack_name") or "Website finding"
        url = finding.get("url") or finding.get("endpoint") or ""
        prompt = self._build_website_prompt(finding, name, url)

        raw = ""
        try:
            if not use_ai:
                raise TimeoutError("the AI time limit for this file was used up")
            raw, source = self._call_llm(prompt)
            parsed = self._parse_model_json(
                raw, required=("recommendation", "explanation"))
            recommendation = str(parsed["recommendation"]).strip()
            explanation = str(parsed["explanation"]).strip()
            confidence = parsed.get("confidence", "low")
        except Exception as exc:    # connection refused, bad JSON, timeout...
            recommendation, explanation, confidence, source = \
                self._website_fallback(
                    finding, name, url,
                    reason=f"{type(exc).__name__}: {str(exc)[:200]}")

        verification = self._verify_website(finding, name, recommendation)
        if not verification.get("ok", False):
            confidence = "low"

        return {
            "name": name,
            "url": url,
            "recommendation": recommendation,
            "explanation": explanation,
            "confidence": confidence,
            "source": source,
            "raw_model_output": raw,
            "verification": verification,
        }

    def _build_website_prompt(self, finding: dict, name: str, url: str) -> str:
        severity = finding.get("severity", "unknown")
        evidence = finding.get("evidence", "")
        if isinstance(evidence, list):
            evidence = " | ".join(str(e) for e in evidence[:5])
        explanation = finding.get("explanation", "")
        source_ip = finding.get("source_ip", "")
        hit_count = finding.get("hit_count", "")

        context = f"Finding: {name}\nURL: {url}\nSeverity: {severity}\n"
        if source_ip:
            context += f"Source IP: {source_ip}\nHits: {hit_count}\n"
        context += f"Evidence: {evidence}\nWhat the check said: {explanation}\n\n"

        return (
            "You are a web security analyst. A passive check has produced the "
            "finding below. Write ONE practical, plain-language fix "
            "recommendation for the person who owns the site.\n\n"
            + context +
            "Reply with ONLY a JSON object (no markdown fences, no prose) with "
            "exactly these keys:\n"
            '  "recommendation": 1-3 sentences, concrete and plain\n'
            '  "explanation": 1-2 sentences on why this helps\n'
            '  "confidence": one of "high", "medium", "low"\n'
            "Do not invent URLs, header values, versions, or IPs that were not "
            "given to you."
        )

    def _website_fallback(self, finding: dict, name: str, url: str, reason: str):
        """Rule-based fix when Ollama is unavailable. Returns a 4-tuple."""
        # Website-log findings have an exact type: use it, so the name
        # "Sensitive file / admin PATH probe" is not mistaken for traversal.
        # Passive-check findings (no type) still match on their wording.
        exact = WEBSITE_TYPE_KEYWORD.get(finding.get("type"))
        text = exact or (f"{name} {finding.get('type', '')} "
                         f"{finding.get('category', '')}").lower()   # not the URL: "https" in it matched the TLS advice

        if ("content-security-policy" in text or "content security policy" in text
                or "csp" in text):
            rec = ("Add a Content-Security-Policy response header that allows "
                   "only your own site, for example: default-src 'self'.")
            expl = ("A strict CSP stops most injected scripts from running, "
                    "even if an attacker finds an XSS hole.")
            conf = "medium"
        elif ("strict-transport" in text or "strict transport" in text
              or "hsts" in text):
            rec = ("Keep HTTPS enabled and add Strict-Transport-Security: "
                   "max-age=31536000; includeSubDomains.")
            expl = ("HSTS tells browsers to always use HTTPS, preventing "
                    "downgrade and cookie-stripping attacks.")
            conf = "medium"
        elif "x-content-type" in text or "content type options" in text:
            rec = "Add X-Content-Type-Options: nosniff to every response."
            expl = ("This stops browsers from guessing a different file type "
                    "and executing uploaded content.")
            conf = "high"
        elif "server" in text and "header" in text:
            rec = ("Configure the web server to hide or genericize the Server "
                   "header (for example 'Server: webserver').")
            expl = ("Removing the exact version makes it harder for an attacker "
                    "to pick known exploits.")
            conf = "high"
        elif "tls" in text or "certificate" in text or "https" in text:
            rec = ("Serve the site over HTTPS with a valid, unexpired "
                   "certificate, and redirect HTTP to HTTPS.")
            expl = ("A valid certificate protects traffic in transit and avoids "
                    "browser warnings.")
            conf = "high"
        elif "command injection" in text:
            rec = ("Never pass user input to a system shell: call the program directly "
                   "with a fixed argument list (no shell), allow only expected values "
                   "(for example a valid IP address), and block the offending IP.")
            expl = ("Without a shell, characters like ; | && and $( ) are just text, so "
                    "an attacker cannot chain their own commands.")
            conf = "high"
        elif "ssrf" in text:
            rec = ("Only let the server fetch addresses from a fixed allow-list of outside sites, "
                   "block internal ranges (127.0.0.1, 10.x, 192.168.x, 169.254.169.254) and "
                   "schemes like file:// and gopher://, and block the offending IP.")
            expl = ("Without an allow-list the server can be used to read internal services "
                    "and cloud passwords that the attacker cannot reach directly.")
            conf = "high"
        elif "webshell" in text:
            rec = ("Take the uploaded script offline at once, check the server for other changed "
                   "files, stop scripts from running in upload folders, and block the IP.")
            expl = ("A webshell gives the attacker full command access to the server, so it "
                    "must be removed and the upload hole closed.")
            conf = "high"
        elif "crlf" in text:
            rec = ("Remove carriage-return and line-feed characters (%0d, %0a) from any value "
                   "that the site copies into a response header, such as a redirect address.")
            expl = ("Without line breaks an attacker cannot add their own headers or cookies "
                    "to the site's answers.")
            conf = "high"
        elif "method abuse" in text:
            rec = ("Allow only GET, POST and HEAD outside your API, turn off TRACE/TRACK, and "
                   "require login for any PUT or DELETE.")
            expl = ("Unused HTTP methods can leak cookies (TRACE) or let someone change files "
                    "on the server (PUT, DELETE).")
            conf = "medium"
        elif "distributed flood" in text:
            rec = ("Put the site behind a DDoS-protection service or CDN, rate-limit the "
                   "targeted page, and cache it if possible. Blocking single IPs will not "
                   "help because the requests come from many addresses.")
            expl = ("A distributed flood spreads its requests over many addresses, so only "
                    "protection in front of the server can absorb it.")
            conf = "medium"
        elif "malformed" in text:
            rec = ("Check that the web server rejects broken requests (it should answer "
                   "400), keep it updated, and watch these addresses: broken requests often "
                   "come from scanners and exploit tools.")
            expl = ("Up-to-date servers handle malformed requests safely; repeated ones "
                    "show someone is probing.")
            conf = "low"
        elif "sql" in text:
            rec = ("Use parameterised queries for every database call, validate "
                   "input, and add a web application firewall rule for the "
                   "offending IP.")
            expl = ("Parameterised queries keep SQL text separate from user "
                    "input, so injection payloads cannot change the query.")
            conf = "high"
        elif "xss" in text or "script" in text:
            rec = ("HTML-encode all user input when rendering it, add a "
                   "Content-Security-Policy, and validate input on the server.")
            expl = ("Encoding output stops injected script from executing in a "
                    "visitor's browser.")
            conf = "high"
        elif "traversal" in text or "path" in text:
            rec = ("Reject any path containing '..', canonicalise requested "
                   "paths, and serve files only from a fixed document root.")
            expl = ("This prevents reading files outside the web root such as "
                    "/etc/passwd.")
            conf = "high"
        elif "brute" in text or "login" in text:
            rec = ("Rate-limit the login endpoint, add multi-factor "
                   "authentication, and temporarily block the source IP if the "
                   "attempts continue.")
            expl = "Rate limiting and MFA make password guessing impractical."
            conf = "high"
        elif "flood" in text or "rate" in text:
            rec = ("Rate-limit requests per IP at the edge or CDN, and consider "
                   "blocking the source if the flood continues.")
            expl = "Per-IP limits stop one host from exhausting server resources."
            conf = "medium"
        elif ("sensitive" in text or "admin" in text or ".env" in text
              or ".git" in text):
            rec = ("Remove or protect the exposed file, deny access to it in "
                   "the web server configuration, and review who requested it.")
            expl = ("Sensitive configuration and backup files must never be "
                    "publicly readable.")
            conf = "high"
        elif "user agent" in text or "user-agent" in text or "bot" in text:
            rec = ("Challenge or block the automated user agent at the edge, "
                   "and keep an eye on the logs for repeated probing.")
            expl = ("Blocking known scanner user agents reduces noise and "
                    "reconnaissance.")
            conf = "low"
        else:
            rec = ("Review the finding by hand, apply the least-privilege fix "
                   "for the affected component, and record what changed.")
            expl = ("The automated check could not match this finding to a "
                    "known template, so a human review is the safe next step.")
            conf = "low"

        rec += " (Written by the built-in rules, not by an AI.)"
        return rec, expl, conf, "fallback-heuristic"

    def _verify_website(self, finding: dict, name: str, text: str) -> dict:
        """Reuse ExplanationChecker so a hallucinating model is caught.
        The finding's attacker IP and the site host are the only IPs the
        recommendation may mention."""
        attacker = finding.get("source_ip") or "0.0.0.0"
        host = ""
        url = finding.get("url") or finding.get("endpoint") or ""
        try:
            host = urlsplit(url).hostname or ""
        except Exception:
            host = ""
        try:
            ipaddress.ip_address(host)
        except ValueError:
            host = ""       # hostnames are not checked as IPs

        threat = DetectedThreat(
            threat_id="WEBSITE-001",
            source_ip=attacker,
            threat_type="website",
            evidence={"hit_count": finding.get("hit_count", 1), "ports": []},
            events=[ParsedEvent(timestamp="2026-01-01T00:00:00",
                                source_ip=attacker, dest_ip=host or None)],
        )
        analysis = AIAnalysis(
            threat_id="WEBSITE-001",
            attack_classification=name,
            explanation=text,
            confidence="low",
            source="website",
        )
        try:
            return self.explanation_checker.check(analysis, threat)
        except Exception as exc:
            return {"status": "UNVERIFIED", "ok": False,
                    "issues": [f"checker error: {exc}"]}


# --------------------------------------------------------------------- #
# standalone usage:  python ai_analyzer.py
# --------------------------------------------------------------------- #
if __name__ == "__main__":
    from mock_data import all_mock_threats
    analyzer = AIAnalyzer()
    for a in analyzer.analyze_batch(all_mock_threats()):
        print(json.dumps(a.to_dict(), indent=2))


# --------------------------------------------------------------------------
# Pipeline adapter (Member 3 contract): analyze(flagged) -> list[dict]
# Wraps the real AIAnalyzer class above (Ollama + ExplanationChecker audit)
# instead of a placeholder heuristic.
# --------------------------------------------------------------------------
_pipeline_analyzer = AIAnalyzer()


_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def analyze(flagged: list) -> list:
    """Explain every flagged finding. To keep uploads fast, the AI is asked
    only for the worst finding of each attack type (most severe, then most
    events), and only while AI_TIME_BUDGET lasts. Every other finding gets the
    built-in explanation, which is instant and uses that finding's own numbers."""
    ask_ai = set()
    seen_types = set()
    for f in sorted(flagged, key=lambda f: (_SEVERITY_RANK.get(str(f.get("severity", "")).lower(), 9),
                                            -int(f.get("hit_count") or 0))):
        if f.get("attack_type") not in seen_types:
            seen_types.add(f.get("attack_type"))
            ask_ai.add(id(f))
    deadline = time.monotonic() + AI_TIME_BUDGET

    results = []
    for f in flagged:
        threat = f.get("_threat_obj")
        if threat is None:
            continue
        if id(f) in ask_ai and time.monotonic() < deadline:
            a = _pipeline_analyzer.analyze(threat)
        else:
            why = ("the AI time limit for this file was used up" if id(f) in ask_ai
                   else "the AI already explained a worse finding of the same type")
            a = _pipeline_analyzer._verify(_pipeline_analyzer._heuristic_fallback(
                threat, reason=why,
                marker=f" (Built-in explanation: {why}.)"), threat)
        # Risk is NOT decided here. It comes from the detector's severity
        # (see pipeline.risk_from). The AI only reports how sure it is of its
        # own explanation, which is a different thing from how dangerous the
        # attack is.
        results.append({
            "ip": f["ip"],
            "attack_type": f["attack_type"],
            "threat_id": threat.threat_id,     # one IP can have several findings of one type
            "ai_confidence": a.confidence,
            "ai_verified": bool((a.verification or {}).get("ok", False)),
            "explanation": a.explanation,
            "analysis_source": a.source,
            "_analysis_obj": a,
        })
    return results


def ai_status() -> dict:
    """Used by app.py: which AI providers are working right now."""
    return _pipeline_analyzer.status()


def remediate_website(finding: dict, use_ai: bool = True) -> dict:
    """Pipeline adapter for website findings (used by app.py)."""
    return _pipeline_analyzer.remediate_website(finding, use_ai=use_ai)


def summarize_traffic(facts: dict):
    """Ask the AI for a short plain-language summary of a traffic report.
    Returns {"text", "source"} or None when no AI is available. The caller
    (traffic_report.ai_summary) checks the text and falls back to rules."""
    prompt = (
        "You are explaining a network capture to a non-expert computer owner. "
        "Below are facts measured from the capture.\n\n"
        f"{json.dumps(facts, indent=1)}\n\n"
        "Write 4 to 6 short, plain sentences: what the devices mostly did, then any "
        "privacy or security problems and what to do about them. Use ONLY the facts "
        "above; do not invent websites, numbers or threats. If there are no problems, say so.\n"
        'Reply with ONLY a JSON object: {"summary": "..."}'
    )
    try:
        raw, source = _pipeline_analyzer._call_llm(prompt)
        text = str(AIAnalyzer._parse_model_json(raw, required=("summary",))["summary"]).strip()
        return {"text": text[:1500], "source": source} if text else None
    except Exception:
        return None
