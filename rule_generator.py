"""
rule_generator.py — Member 2, module 2 of 3.

Turns a (threat, AIAnalysis) pair into a *suggested* FirewallRule.
Every rule is born with requires_human_review=True — this project never
auto-applies anything.

Supported command families:
  * UFW:      sudo ufw deny from <IP> [to any port <P> proto tcp]
  * iptables: sudo iptables -A INPUT -s <IP> [-p tcp --dport <P>] -j DROP

The generator only uses data that came from the DetectedThreat object;
it deliberately performs NO cross-checking — that is rule_validator.py's job
(keeping generation dumb and validation strict makes the safety boundary clear).

CHANGES (v2)
------------
* IPv6 sources are never emitted as iptables rules (iptables is IPv4-only);
  the generator switches that rule to ufw and says so in the rationale.
* A pinned port is only used if it is a valid port number (1-65535).
* The rationale now carries a short rule-ordering reminder for the reviewer.
"""
from __future__ import annotations
import ipaddress
from typing import List, Optional

from shared_schema import AIAnalysis, DetectedThreat, FirewallRule

SUPPORTED_RULE_TYPES = ("ufw", "iptables")

ORDERING_NOTE = {
    "ufw": " Note: if an earlier ALLOW rule matches this traffic, insert the "
           "rule at the top (e.g. 'ufw insert 1 deny from ...') so it takes effect.",
    "iptables": " Note: '-A' appends to the end of the chain; use '-I INPUT 1' "
                "if an earlier ACCEPT rule matches this traffic.",
}


class RuleGenerator:
    def __init__(self, default_rule_type: str = "ufw"):
        if default_rule_type not in SUPPORTED_RULE_TYPES:
            raise ValueError(f"rule_type must be one of {SUPPORTED_RULE_TYPES}")
        self.default_rule_type = default_rule_type

    # ------------------------------------------------------------------ #
    def generate(self, threat: DetectedThreat,
                 analysis: Optional[AIAnalysis] = None,
                 rule_type: Optional[str] = None) -> List[FirewallRule]:
        """Return one suggested rule (for the requested family). Ports are only
        pinned into the rule for brute-force patterns; a port_scan gets a
        full-IP block."""
        family = rule_type or self.default_rule_type
        if family not in SUPPORTED_RULE_TYPES:
            raise ValueError(f"rule_type must be one of {SUPPORTED_RULE_TYPES}")
        ip = threat.source_ip.strip()

        # --- sanity gate: never even draft a rule for a malformed IP ---- #
        try:
            ip_obj = ipaddress.ip_address(ip)
        except ValueError:
            return []   # validator would reject it anyway; don't waste a rule

        family_note = ""
        if family == "iptables" and ip_obj.version == 6:
            family = "ufw"      # iptables cannot filter IPv6
            family_note = " (Switched to ufw: iptables cannot filter IPv6.)"

        target_port: Optional[int] = None
        if threat.threat_type == "brute_force":
            ports = threat.evidence.get("ports") or []
            if len(ports) == 1:
                try:
                    p = int(ports[0])
                    if 1 <= p <= 65535:
                        target_port = p
                except (TypeError, ValueError):
                    pass

        rationale = (f"{analysis.attack_classification}: "
                     if analysis else f"{threat.threat_type}: ")
        rationale += (f"{threat.evidence.get('hit_count', '?')} events in "
                      f"{threat.evidence.get('time_window_sec', '?')}s "
                      f"from {ip}.")
        rationale += family_note + ORDERING_NOTE[family]

        rule = FirewallRule(
            threat_id=threat.threat_id,
            source_ip=ip,
            rule_type=family,
            command=self._format_command(family, ip, target_port),
            rationale=rationale,
            requires_human_review=True,
        )
        return [rule]

    # ------------------------------------------------------------------ #
    @staticmethod
    def _format_command(rule_type: str, ip: str,
                        port: Optional[int] = None) -> str:
        if rule_type == "ufw":
            if port:
                return f"sudo ufw deny from {ip} to any port {port} proto tcp"
            return f"sudo ufw deny from {ip}"
        if rule_type == "iptables":
            if port:
                return (f"sudo iptables -A INPUT -s {ip} -p tcp "
                        f"--dport {port} -j DROP")
            return f"sudo iptables -A INPUT -s {ip} -j DROP"
        raise ValueError(f"unsupported rule_type: {rule_type}")


# --------------------------------------------------------------------- #
if __name__ == "__main__":
    import json
    from mock_data import all_mock_threats
    from ai_analyzer import AIAnalyzer

    gen = RuleGenerator()
    analyzer = AIAnalyzer()
    for t in all_mock_threats():
        a = analyzer.analyze(t)
        for r in gen.generate(t, a):
            print(json.dumps(r.to_dict(), indent=2))


# --------------------------------------------------------------------------
# Pipeline adapter (Member 3 contract): generate_rules(analyzed) -> list[dict]
# Wraps the real RuleGenerator above AND the real RuleSafetyChecker: a
# REJECTed rule is dropped here and never reaches the UI as a recommendation.
# --------------------------------------------------------------------------
from rule_validator import RuleSafetyChecker  # noqa: E402
from block_rules import block_commands       # noqa: E402

_pipeline_gen = RuleGenerator()
_pipeline_checker = RuleSafetyChecker()

# Attacks where data goes OUT from one of your own devices (a "leak").
# Blocking the device itself ("deny from 192.168.1.5") would not stop the leak
# and would cut off your own machine, so the rule blocks OUTGOING traffic to
# the OUTSIDE address the device talks to instead.
OUTBOUND_TYPES = {"data_exfiltration", "dns_tunneling", "c2_beaconing"}
# The source of these is one of your own devices that is probably infected.
INFECTED_DEVICE_TYPES = OUTBOUND_TYPES | {"lateral_movement"}


def infected_device_advice(src: str, attack_type: str) -> str:
    if attack_type in OUTBOUND_TYPES:
        first = ("Blocking only stops data leaving to that address. It does NOT remove the "
                 "malware, which can switch to another address. ")
    else:
        first = "Blocking stops this device reaching others, but it does NOT remove the malware. "
    return (first + f"Scan {src} for malware: disconnect it from the network, run a full "
            "antivirus scan (or reinstall it), and change any passwords used on it.")


def _outbound_rule(item: dict) -> dict:
    """Outgoing block for a leak-type attack, checked by the Rule Safety Checker.
    If any command is rejected, no command is shown, only the advice."""
    src, dst, kind = item["ip"], item.get("dst_ip"), item["attack_type"]
    rule = {"ip": src, "attack_type": kind, "direction": "out", "target": dst or "",
            "ufw": "", "iptables": "", "windows": "", "caution": "",
            "advice": infected_device_advice(src, kind)}
    cmds = block_commands(dst, "out") if dst else None
    threat = item.get("_threat_obj")
    if not cmds or threat is None:
        return rule

    verdicts = [_pipeline_checker.validate_outbound(cmds[k], threat.events)
                for k in ("ufw", "iptables", "windows")]
    rejected = [v for v in verdicts if v.status == "REJECT"]
    if rejected:                       # never show a command the checker rejected
        rule["caution"] = "No block command shown: " + "; ".join(rejected[0].reasons)
        return rule

    notes = [cmds["caution"]] if cmds["caution"] else []
    flagged = [v for v in verdicts if v.status == "FLAG"]
    if flagged:
        notes.append("Needs human review: " + "; ".join(flagged[0].reasons))
    if kind == "dns_tunneling":
        notes.append(f"If {dst} is your normal DNS server, this also stops {src} "
                     "looking up any website until it is cleaned.")
    rule.update(ufw=cmds["ufw"], iptables=cmds["iptables"], windows=cmds["windows"],
                caution=" ".join(notes))
    return rule


def generate_rules(analyzed: list) -> list:
    rules = []
    for item in analyzed:
        if item.get("risk_level") == "low":
            continue
        if item.get("attack_type") in OUTBOUND_TYPES:
            rules.append(_outbound_rule(item))
            continue
        threat = item.get("_threat_obj")
        if threat is None:
            continue
        ufw_rules = _pipeline_gen.generate(threat, item.get("_analysis_obj"), rule_type="ufw")
        if not ufw_rules:
            continue
        iptables_rules = _pipeline_gen.generate(threat, item.get("_analysis_obj"), rule_type="iptables")

        verdict = _pipeline_checker.validate(ufw_rules[0], threat.events, threat.evidence,
                                             known_ips=item.get("_known_ips"))
        if verdict.status == "REJECT":
            continue  # Safety Checker: a rejected rule is never shown as a recommendation

        caution = ("Needs human review: " + "; ".join(verdict.reasons)) if verdict.status == "FLAG" else ""
        rules.append({
            "ip": item["ip"],
            "attack_type": item["attack_type"],
            "direction": "in",
            "ufw": ufw_rules[0].command,
            "iptables": iptables_rules[0].command if iptables_rules else ufw_rules[0].command,
            "caution": caution,
            "advice": (infected_device_advice(item["ip"], item["attack_type"])
                       if item["attack_type"] in INFECTED_DEVICE_TYPES else ""),
        })
    return rules
