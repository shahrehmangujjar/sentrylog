"""
test_harness.py — end-to-end check of the Member 2 pipeline.

Run:  py scripts/test_harness.py
Runs an integration demo (normal path) plus two safety suites:
  A) Rule Safety Checker  — feeds the validator deliberately bad rules.
  B) Explanation Checker  — feeds it deliberately hallucinated AI text.
Exits non-zero if any safety-critical expectation fails (CI friendly).
Works fully offline (Ollama not required).
"""
from __future__ import annotations
import sys as _sys
from pathlib import Path as _Path
ROOT = _Path(__file__).resolve().parent.parent      # the project folder
_sys.path.insert(0, str(ROOT))
import os
os.environ.pop("GROQ_API_KEY", None)   # tests must never call the cloud

import json
import sys

from shared_schema import FirewallRule, ParsedEvent, AIAnalysis, parse_timestamp
from ai_analyzer import AIAnalyzer
from rule_generator import RuleGenerator
from rule_validator import RuleSafetyChecker, ExplanationChecker
from mock_data import (all_mock_threats, all_known_ips, make_hallucinated_threat,
                       make_brute_force_threat, make_port_scan_threat)


def _events(ip: str, port: int = 22, n: int = 10, step_sec: int = 30):
    """Helper: n synthetic events from ip, step_sec apart."""
    return [ParsedEvent(timestamp=f"2026-11-10T14:{(i * step_sec) // 60:02d}:{(i * step_sec) % 60:02d}",
                        source_ip=ip, dest_port=port) for i in range(n)]


def _ufw(ip: str, extra: str = "") -> FirewallRule:
    return FirewallRule(threat_id="T", source_ip=ip, rule_type="ufw",
                        command=f"sudo ufw deny from {ip}{extra}")


def integration_demo() -> None:
    print("=" * 70)
    print("INTEGRATION DEMO: threat -> AI analysis -> rule -> safety check")
    print("=" * 70)
    analyzer, gen, checker = AIAnalyzer(), RuleGenerator(), RuleSafetyChecker()
    known = all_known_ips()
    for threat in all_mock_threats():
        analysis = analyzer.analyze(threat)
        print(f"\n[{threat.threat_id}] {threat.source_ip} ({threat.threat_type})")
        print(f"  classification : {analysis.attack_classification} "
              f"(confidence={analysis.confidence}, source={analysis.source})")
        print(f"  explanation    : {analysis.explanation}")
        print(f"  verification   : {analysis.verification.get('status')} "
              f"{analysis.verification.get('issues') or ''}")
        for rule in gen.generate(threat, analysis):
            v = checker.validate(rule, threat.events, threat.evidence, known_ips=known)
            print(f"  suggested rule : {rule.command}")
            print(f"  safety verdict : {v.status}")
            for r in v.reasons:
                print(f"      - {r}")


def safety_test_suite() -> int:
    """Return number of failed expectations (0 == all good)."""
    print("\n" + "=" * 70)
    print("SUITE A: Rule Safety Checker must catch bad recommendations")
    print("=" * 70)
    failures = 0
    checker = RuleSafetyChecker()
    bf = make_brute_force_threat()
    ps = make_port_scan_threat()
    known = all_known_ips()

    def expect(name, cond):
        nonlocal failures
        if not cond:
            failures += 1
        print(f"  [{'PASS' if cond else 'FAIL'}] {name}")

    # ---------------- original tests ------------------------------------ #
    fake = make_hallucinated_threat()
    v = checker.validate(_ufw(fake.source_ip), fake.events, fake.evidence)
    expect("hallucinated IP is REJECTED", v.status == "REJECT")
    expect("reason mentions missing evidence", any("does not appear" in r for r in v.reasons))

    v = checker.validate(_ufw("203.0.113.99"), bf.events, bf.evidence)
    expect("IP/command mismatch is REJECTED", v.status == "REJECT")

    v = checker.validate(_ufw(bf.source_ip, "; rm -rf /"), bf.events, bf.evidence)
    expect("command with shell injection is REJECTED", v.status == "REJECT")

    weird = FirewallRule("T", bf.source_ip, "nft",
                         f"sudo nft add rule ip filter input drop saddr {bf.source_ip}")
    v = checker.validate(weird, bf.events, bf.evidence)
    expect("non-whitelisted rule family is REJECTED", v.status == "REJECT")

    v = checker.validate(_ufw(ps.source_ip, " to any port 9999 proto tcp"), ps.events, ps.evidence)
    expect("unsupported pinned port is at least FLAGGED", v.status in ("FLAG", "REJECT"))

    v = checker.validate(_ufw(bf.source_ip, " to any port 22 proto tcp"), bf.events, bf.evidence)
    expect("evidence-backed brute-force rule PASSES", v.status == "PASS")

    good2 = FirewallRule("T", ps.source_ip, "iptables",
                         f"sudo iptables -A INPUT -s {ps.source_ip} -j DROP")
    v = checker.validate(good2, ps.events, ps.evidence)
    expect("evidence-backed port-scan iptables rule PASSES", v.status == "PASS")

    # ---------------- NEW: dangerous / special IPs ----------------------- #
    for ip, label in (("127.0.0.1", "loopback"), ("0.0.0.0", "unspecified"),
                      ("224.0.0.1", "multicast"), ("169.254.1.1", "link-local"),
                      ("255.255.255.255", "broadcast"), ("::1", "IPv6 loopback")):
        v = checker.validate(_ufw(ip), _events(ip, n=30), None)
        expect(f"{label} address ({ip}) is REJECTED", v.status == "REJECT")

    v = checker.validate(_ufw("10.0.0.7"), _events("10.0.0.7", n=30), None)
    expect("private address (10.0.0.7) is FLAGGED, not silently passed", v.status == "FLAG")

    v = checker.validate(_ufw("203.0.113.10"), bf.events, bf.evidence)
    expect("documentation-range sample IP is still treated as public", v.status == "PASS")

    v = checker.validate(_ufw(bf.source_ip), bf.events, bf.evidence,
                         protected_ips=[bf.source_ip])
    expect("protected IP (own server/admin) is REJECTED", v.status == "REJECT")

    # ---------------- NEW: port range ------------------------------------ #
    v = checker.validate(_ufw("1.2.3.4", " to any port 99999 proto tcp"),
                         _events("1.2.3.4", 99999, 10), None)
    expect("port 99999 (out of range) is REJECTED", v.status == "REJECT")
    v = checker.validate(_ufw("1.2.3.4", " to any port 0 proto tcp"),
                         _events("1.2.3.4", 22, 10), None)
    expect("port 0 is REJECTED", v.status == "REJECT")

    # ---------------- NEW: whole-log evidence check ---------------------- #
    v = checker.validate(_ufw(bf.source_ip), bf.events, bf.evidence, known_ips=known)
    expect("IP present in whole-log set PASSES", v.status == "PASS")
    v = checker.validate(_ufw(bf.source_ip), bf.events, bf.evidence, known_ips={"8.8.8.8"})
    expect("IP absent from whole-log set is REJECTED", v.status == "REJECT")

    # ---------------- NEW: evidence-strength fairness -------------------- #
    v = checker.validate(good2, ps.events, ps.evidence)
    expect("fast 18-port scan in <60s is no longer 'thin' (PASS)",
           v.status == "PASS" and v.checks.get("evidence_support") == "strong")
    v = checker.validate(_ufw("5.5.5.5"), _events("5.5.5.5", n=2), None)
    expect("2 events only is still FLAGGED as thin", v.status == "FLAG")

    # ---------------- NEW: IPv6 / iptables ------------------------------- #
    v6 = FirewallRule("T", "2001:db8::5", "iptables",
                      "sudo iptables -A INPUT -s 2001:db8::5 -j DROP")
    v = checker.validate(v6, _events("2001:db8::5", n=30), None)
    expect("IPv6 inside an iptables rule is FLAGGED", v.status == "FLAG")

    gen = RuleGenerator()
    t6 = make_brute_force_threat()
    t6.source_ip = "2001:db8::5"
    rules = gen.generate(t6, None, rule_type="iptables")
    expect("generator switches IPv6 iptables request to ufw",
           len(rules) == 1 and rules[0].rule_type == "ufw")
    expect("generator returns nothing for a malformed IP",
           gen.generate(DetectedThreat_bad_ip()) == [])
    expect("every generated rule requires human review",
           all(r.requires_human_review for r in gen.generate(bf)))

    # ---------------- NEW: timestamps ------------------------------------ #
    try:
        a = parse_timestamp("Nov 10 14:03:11", default_year=2026)
        b = parse_timestamp("Nov  5 09:00:01", default_year=2026)
        c = parse_timestamp("2026-11-10T14:03:11")
        expect("syslog + ISO timestamps both parse",
               a == c and b.day == 5)
    except Exception as exc:
        expect(f"timestamp parsing ({exc})", False)
    return failures


def DetectedThreat_bad_ip():
    t = make_brute_force_threat()
    t.source_ip = "not-an-ip"
    return t


def explanation_test_suite() -> int:
    print("\n" + "=" * 70)
    print("SUITE B: Explanation Checker must catch hallucinated AI text")
    print("=" * 70)
    failures = 0
    chk = ExplanationChecker()
    bf = make_brute_force_threat()

    def expect(name, cond):
        nonlocal failures
        if not cond:
            failures += 1
        print(f"  [{'PASS' if cond else 'FAIL'}] {name}")

    def mk(label, text):
        return AIAnalysis("THREAT-001", label, text, "high", "ollama:test")

    ok = chk.check(mk("SSH brute-force",
                      "203.0.113.10 made 47 connection attempts to port 22 in 300 seconds."), bf)
    expect("truthful explanation is VERIFIED", ok["ok"])

    r = chk.check(mk("SSH brute-force", "The attacker 45.33.32.156 hit port 22 repeatedly."), bf)
    expect("invented IP is caught", "45.33.32.156" in r["unsupported_ips"] and not r["ok"])

    r = chk.check(mk("SSH brute-force", "203.0.113.10 targeted port 3389 many times."), bf)
    expect("invented port is caught", 3389 in r["unsupported_ports"])

    r = chk.check(mk("SSH brute-force", "203.0.113.10 made 500 connection attempts to port 22."), bf)
    expect("inflated event count is caught", not r["ok"] and any("500" in i for i in r["issues"]))

    r = chk.check(mk("Port scan", "203.0.113.10 probed the host."), bf)
    expect("label contradicting the detector (brute_force vs 'Port scan') is caught",
           r["classification_matches_detector"] is False)

    # Full-pipeline: a model that hallucinates must get downgraded to low confidence
    class LyingAnalyzer(AIAnalyzer):
        def _call_ollama(self, prompt):
            return json.dumps({"attack_classification": "SSH brute-force",
                               "explanation": "Attacker 6.6.6.6 sent 999 failed login attempts to port 22.",
                               "confidence": "high"})
    a = LyingAnalyzer().analyze(bf)
    expect("hallucinating LLM output is UNVERIFIED and confidence forced to low",
           a.verification["status"] == "UNVERIFIED" and a.confidence == "low"
           and a.source.startswith("ollama:"))

    class NestedJsonAnalyzer(AIAnalyzer):
        def _call_ollama(self, prompt):
            return ('Sure! ```json {"attack_classification": "SSH brute-force", '
                    '"explanation": "203.0.113.10 made 47 connection attempts to port 22.", '
                    '"meta": {"x": 1}, "confidence": "high"} ```')
    a = NestedJsonAnalyzer().analyze(bf)
    expect("JSON with chatter + nested object is parsed (not sent to fallback)",
           a.source.startswith("ollama:") and a.verification["ok"])

    class BrokenAnalyzer(AIAnalyzer):
        def _call_ollama(self, prompt):
            raise ConnectionError("Ollama down")
    a = BrokenAnalyzer().analyze(bf)
    expect("fallback is labelled and its error text is NOT in the explanation",
           a.source == "fallback-heuristic" and "ConnectionError" not in a.explanation
           and "ConnectionError" in a.fallback_reason)
    expect("fallback output itself passes verification", a.verification["ok"])
    return failures


def export_sample_pipeline_json() -> None:
    """Shows the exact dict shape Member 3 will receive per threat."""
    analyzer, gen, checker = AIAnalyzer(), RuleGenerator(), RuleSafetyChecker()
    known = all_known_ips()
    out = []
    for threat in all_mock_threats():
        analysis = analyzer.analyze(threat)
        rules = [r.to_dict() | {"validation": checker.validate(
            r, threat.events, threat.evidence, known_ips=known).to_dict()}
            for r in gen.generate(threat, analysis)]
        out.append({"threat": threat.to_dict(), "analysis": analysis.to_dict(),
                    "rules": rules})
    with open(_Path(__file__).resolve().parent / "sample_member2_output.json", "w") as f:
        json.dump(out, f, indent=2)
    print("\nWrote sample_member2_output.json (hand this contract to Member 3)")


if __name__ == "__main__":
    integration_demo()
    fails = safety_test_suite() + explanation_test_suite()
    export_sample_pipeline_json()
    print("\n" + "=" * 70)
    print("RESULT:", "ALL SAFETY TESTS PASSED" if fails == 0 else f"{fails} TEST(S) FAILED")
    print("=" * 70)
    sys.exit(1 if fails else 0)
