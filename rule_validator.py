"""
rule_validator.py — Member 2, module 3 of 3  (AI Rule Safety Checker).

This is the project's trust boundary. Every generated FirewallRule must pass
through RuleSafetyChecker.validate() before Member 3 is allowed to display it
as a recommendation. Independent checks, each able to sink the rule:

  1. ip_format_ok        — the IP in the command is a valid IPv4/IPv6 address.
  2. ip_safe_target      — NEW: not loopback / 0.0.0.0 / multicast / link-local /
                           reserved / broadcast, and not in the optional
                           protected_ips list (e.g. the server's own IP).
  3. ip_in_evidence      — that exact IP appears in the parsed events of THIS threat.
  4. ip_in_log           — NEW: if the full parsed log's IP set (known_ips) is
                           supplied, the IP must exist anywhere in that log.
  5. command_format_ok   — strict whitelist regex per family (ufw / iptables),
                           plus NEW: any pinned port must be 1-65535.

Verdict logic:
  REJECT — any hard check failed.
  FLAG   — structurally fine but needs a human look: thin evidence, a pinned
           port the log never showed, a non-public (private) source IP, or an
           IPv6 address in an iptables (IPv4-only) rule.
  PASS   — everything checks out and the evidence is strong.

Status semantics for Member 3:
  PASS/FLAG -> safe_to_display (FLAG must be visually marked "needs review")
  REJECT    -> must NOT be shown as a recommendation (log it, show the reason)

This file also contains ExplanationChecker (NEW) — it audits the *LLM's text*
(IPs, ports, counts, classification) against the detector's evidence, so a
hallucinating model is caught instead of trusted.
"""
from __future__ import annotations
import ipaddress
import re
from typing import Iterable, List, Optional, Set

from shared_schema import (AIAnalysis, DetectedThreat, FirewallRule,
                           ParsedEvent, ValidationResult, parse_timestamp)

# Strict, anchored allow-lists. Order matters: port-specific variants first.
_UFW_PATTERNS = [
    r"^sudo ufw deny from (?P<ip>\S+) to any port (?P<port>\d{1,5}) proto tcp$",
    r"^sudo ufw deny from (?P<ip>\S+)$",
]
_IPTABLES_PATTERNS = [
    r"^sudo iptables -A INPUT -s (?P<ip>\S+) -p tcp --dport (?P<port>\d{1,5}) -j DROP$",
    r"^sudo iptables -A INPUT -s (?P<ip>\S+) -j DROP$",
]

# OUTGOING blocks (data exfiltration, DNS tunneling, C2 beaconing): stop one of
# your own devices sending data OUT to an outside address. Same strict idea:
# only these exact shapes are accepted.
_OUT_PATTERNS = [
    r"^sudo ufw deny out to (?P<ip>\S+)$",
    r"^sudo ip6?tables -A OUTPUT -d (?P<ip>\S+) -j DROP$",
    r'^netsh advfirewall firewall add rule name="SentryLog block \S+" dir=out action=block remoteip=(?P<ip>\S+)$',
]

MIN_EVENTS_FOR_PASS = 5        # normal attack: >= 5 events ...
MIN_WINDOW_SEC_FOR_PASS = 60   # ... spread over >= 60 s
HIGH_VOLUME_EVENTS = 20        # OR a burst of >= 20 events (fast brute force)
MIN_PORTS_FOR_PASS = 10        # OR >= 10 distinct ports (fast port scan)

# RFC 5737 / RFC 3849 documentation ranges. Python calls them "not global", but
# they are what our sample logs use as stand-ins for real attackers, so they
# are treated as public.
_DOC_NETS = [ipaddress.ip_network(n) for n in
             ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]


def _norm_ip(value: Optional[str]) -> Optional[str]:
    """Canonical text form of an IP (so '2001:DB8::1' == '2001:db8::1')."""
    if value is None:
        return None
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        return str(value).strip()


class RuleSafetyChecker:
    # ------------------------------------------------------------------ #
    def validate(self, rule: FirewallRule,
                 threat_events: List[ParsedEvent],
                 threat_evidence: Optional[dict] = None,
                 known_ips: Optional[Iterable[str]] = None,
                 protected_ips: Optional[Iterable[str]] = None
                 ) -> ValidationResult:
        """
        known_ips     : every source IP in the WHOLE parsed log (from Member 1).
                        Optional, but strongly recommended: it makes the
                        evidence check non-circular.
        protected_ips : IPs that must never be blocked (server's own IP,
                        gateway, admin workstation...). Optional.
        """
        checks: dict = {}
        reasons: List[str] = []

        # ---- Check 1: IP format --------------------------------------- #
        ip = self._extract_ip(rule)
        checks["ip_format_ok"] = False
        if ip is None:
            reasons.append("Could not extract an IP address from the command "
                           "(command does not match any approved template).")
            return self._verdict(rule, checks, reasons)

        try:
            parsed_ip = ipaddress.ip_address(ip)
            checks["ip_format_ok"] = True
            checks["ip_normalized"] = str(parsed_ip)
        except ValueError:
            reasons.append(f"'{ip}' is not a valid IP address.")
            return self._verdict(rule, checks, reasons)
        ip_norm = str(parsed_ip)

        # ---- Check 2: IP is a sane thing to block ---------------------- #
        hard_reason, soft_reason = self._target_risk(parsed_ip)
        protected = {_norm_ip(p) for p in (protected_ips or [])}
        if hard_reason is None and ip_norm in protected:
            hard_reason = (f"{ip} is on the protected-IP list (own server / "
                           "gateway / admin). It must never be blocked.")
        checks["ip_safe_target"] = hard_reason is None
        if hard_reason:
            reasons.append(hard_reason)
            return self._verdict(rule, checks, reasons)

        # ---- Check 3: IP is backed by this threat's parsed events ------ #
        matching = [e for e in threat_events if _norm_ip(e.source_ip) == ip_norm]
        checks["ip_in_evidence"] = len(matching) > 0
        checks["matching_event_count"] = len(matching)
        if not matching:
            reasons.append(
                f"IP {ip} does not appear in the parsed log events for this "
                "threat. Recommendation is unsupported and will not be shown."
            )
            return self._verdict(rule, checks, reasons)

        # ---- Check 4: IP exists somewhere in the WHOLE parsed log ------ #
        if known_ips is not None:
            known = {_norm_ip(k) for k in known_ips}
            checks["ip_in_log"] = ip_norm in known
            if ip_norm not in known:
                reasons.append(f"IP {ip} is not present anywhere in the parsed "
                               "log. Recommendation will not be shown.")
                return self._verdict(rule, checks, reasons)

        # ---- Check 5: command matches the strict format ---------------- #
        m = self._match_command(rule)
        checks["command_format_ok"] = m is not None
        if m is None:
            reasons.append(
                f"Command does not match the approved {rule.rule_type} "
                "template. Rejected to prevent malformed/unsafe commands."
            )
            return self._verdict(rule, checks, reasons)

        cmd_port = m.groupdict().get("port")
        if cmd_port is not None and not (1 <= int(cmd_port) <= 65535):
            checks["command_format_ok"] = False
            reasons.append(f"Port {cmd_port} is outside the valid range 1-65535.")
            return self._verdict(rule, checks, reasons)

        # ---- Evidence strength (PASS vs FLAG) -------------------------- #
        # The events passed in are only the few sample lines kept as evidence
        # (MAX_EVIDENCE), so they undercount. The detector's own totals
        # (hit_count, ports) describe the whole attack: use the larger number.
        ev = threat_evidence or {}
        n_events = len(matching)
        try:
            n_events = max(n_events, int(ev.get("hit_count") or 0))
        except (TypeError, ValueError):
            pass
        window = self._evidence_window(matching, threat_evidence)
        observed_ports = {e.dest_port for e in matching if e.dest_port}
        for p in ev.get("ports") or []:
            try:
                observed_ports.add(int(p))
            except (TypeError, ValueError):
                pass
        n_ports = len(observed_ports)

        checks["event_count"] = n_events
        checks["time_window_sec"] = window
        checks["rule_pinned_port"] = cmd_port
        checks["observed_ports"] = sorted(observed_ports)

        sustained = n_events >= MIN_EVENTS_FOR_PASS and window >= MIN_WINDOW_SEC_FOR_PASS
        burst = n_events >= HIGH_VOLUME_EVENTS or n_ports >= MIN_PORTS_FOR_PASS

        if cmd_port is not None and int(cmd_port) not in observed_ports:
            reasons.append(
                f"Rule pins port {cmd_port}, but the log shows {ip} only on "
                f"{sorted(observed_ports)}. Flagged for human review."
            )
            checks["evidence_support"] = "weak"
        elif not (sustained or burst):
            reasons.append(
                f"Thin evidence ({n_events} events / {n_ports} ports / "
                f"{window}s window). Flagged for human review."
            )
            checks["evidence_support"] = "thin"
        else:
            checks["evidence_support"] = "strong"

        # ---- Extra "needs a human look" notes -------------------------- #
        if soft_reason:
            reasons.append(soft_reason)
            checks["needs_review"] = True
        if rule.rule_type == "iptables" and parsed_ip.version == 6:
            reasons.append("iptables only filters IPv4; an IPv6 source needs "
                           "ip6tables (or ufw). Flagged for human review.")
            checks["needs_review"] = True

        return self._verdict(rule, checks, reasons)

    # ------------------------------------------------------------------ #
    def validate_outbound(self, command: str,
                          threat_events: List[ParsedEvent]) -> ValidationResult:
        """Check one OUTGOING block command (deny out to <outside address>).

        REJECT if the command is not an approved shape, the address is not a
        real IP, it is unsafe to block (loopback, multicast...), or it never
        appears as a DESTINATION in this threat's evidence.
        FLAG   if the address is private (e.g. your own DNS server or router).
        """
        rule = FirewallRule(threat_id="OUTBOUND", source_ip="", rule_type="outbound",
                            command=command, rationale="", requires_human_review=True)
        checks: dict = {"direction": "out"}
        reasons: List[str] = []

        m = next((re.match(p, command.strip()) for p in _OUT_PATTERNS
                  if re.match(p, command.strip())), None)
        checks["command_format_ok"] = m is not None
        if m is None:
            reasons.append("Command does not match an approved outgoing-block template.")
            return self._verdict(rule, checks, reasons)

        try:
            ip_obj = ipaddress.ip_address(m.group("ip"))
            checks["ip_format_ok"] = True
        except ValueError:
            checks["ip_format_ok"] = False
            reasons.append(f"'{m.group('ip')}' is not a valid IP address.")
            return self._verdict(rule, checks, reasons)

        hard_reason, soft_reason = self._target_risk(ip_obj)
        checks["ip_safe_target"] = hard_reason is None
        if hard_reason:
            reasons.append(hard_reason)
            return self._verdict(rule, checks, reasons)

        # The blocked address must really be where this device sent data.
        dests = {_norm_ip(e.dest_ip) for e in threat_events if e.dest_ip}
        checks["ip_in_evidence"] = str(ip_obj) in dests
        if str(ip_obj) not in dests:
            reasons.append(f"{ip_obj} is not a destination in this threat's evidence.")
            return self._verdict(rule, checks, reasons)

        if soft_reason:
            reasons.append(soft_reason)
            checks["needs_review"] = True
        return self._verdict(rule, checks, reasons)

    # ------------------------------------------------------------------ #
    @staticmethod
    def _target_risk(ip_obj):
        """Return (hard_reject_reason, soft_flag_reason); either may be None."""
        if ip_obj.is_loopback:
            return f"{ip_obj} is a loopback address; blocking it would cut off the host itself.", None
        if ip_obj.is_unspecified:
            return f"{ip_obj} is the unspecified address (not a real source).", None
        if ip_obj.is_multicast:
            return f"{ip_obj} is a multicast address, not an attacker host.", None
        if ip_obj.is_link_local:
            return f"{ip_obj} is a link-local address.", None
        if ip_obj.is_reserved:
            return f"{ip_obj} is in a reserved/broadcast range.", None
        in_doc = any(ip_obj in net for net in _DOC_NETS if net.version == ip_obj.version)
        if not ip_obj.is_global and not in_doc:
            return None, (f"{ip_obj} is a private/non-public address. Make sure "
                          "it is not a legitimate internal host before blocking. "
                          "Flagged for human review.")
        return None, None

    @staticmethod
    def _extract_ip(rule: FirewallRule) -> Optional[str]:
        for pat in _UFW_PATTERNS + _IPTABLES_PATTERNS:
            m = re.match(pat, rule.command.strip())
            if m:
                return m.group("ip")
        return None

    @staticmethod
    def _match_command(rule: FirewallRule):
        pats = {"ufw": _UFW_PATTERNS, "iptables": _IPTABLES_PATTERNS}.get(rule.rule_type)
        if not pats:
            return None
        for pat in pats:
            m = re.match(pat, rule.command.strip())
            if m:
                return m
        return None

    @staticmethod
    def _evidence_window(events: List[ParsedEvent],
                         evidence: Optional[dict]) -> int:
        """Seconds between first and last observed event (falls back to the
        detector's own window if event timestamps are unparsable)."""
        try:
            ts = sorted(parse_timestamp(e.timestamp) for e in events)
            return max(int((ts[-1] - ts[0]).total_seconds()), 0)
        except Exception:
            return int((evidence or {}).get("time_window_sec", 0))

    @staticmethod
    def _verdict(rule: FirewallRule, checks: dict,
                 reasons: List[str]) -> ValidationResult:
        hard_keys = ("ip_format_ok", "ip_safe_target", "ip_in_evidence",
                     "ip_in_log", "command_format_ok")
        if any(checks.get(k) is False for k in hard_keys):
            status = "REJECT"
        elif checks.get("evidence_support") in ("weak", "thin") or checks.get("needs_review"):
            status = "FLAG"
        else:
            status = "PASS"
        return ValidationResult(rule_command=rule.command,
                                status=status, checks=checks, reasons=reasons)


# ====================================================================== #
#  ExplanationChecker — audits the LLM's TEXT against the evidence
# ====================================================================== #
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_PORT_RE = re.compile(r"\bports?\s+(\d{1,5}(?:\s*(?:,|and|&)\s*\d{1,5})*)", re.I)
_COUNT_RE = re.compile(
    r"\b(\d+)\s+(?:[a-z]+\s+){0,2}?(?:attempts|events|hits|requests|connections)\b", re.I)
_DISTINCT_RE = re.compile(r"\b(\d+)\s+(?:distinct|different|unique)\s+ports\b", re.I)

_TYPE_KEYWORDS = {
    "brute_force": ("brute", "password", "login", "credential", "ssh", "guess"),
    "port_scan": ("scan", "probe", "probing", "recon", "sweep", "enumerat"),
}


class ExplanationChecker:
    """Flags AI explanations that mention IPs / ports / counts the detector
    never reported, or whose label contradicts the detected pattern."""

    def check(self, analysis: AIAnalysis, threat: DetectedThreat) -> dict:
        text = f"{analysis.attack_classification} {analysis.explanation}"
        ev = threat.evidence or {}
        issues: List[str] = []

        # --- IPs mentioned must belong to this threat's evidence --------- #
        allowed_ips: Set[str] = {_norm_ip(threat.source_ip)}
        for e in threat.events:
            allowed_ips.add(_norm_ip(e.source_ip))
            if e.dest_ip:
                allowed_ips.add(_norm_ip(e.dest_ip))
        unsupported_ips = []
        for raw in sorted(set(_IP_RE.findall(text))):
            if _norm_ip(raw) not in allowed_ips:
                unsupported_ips.append(raw)
        if unsupported_ips:
            issues.append(f"Explanation mentions IP(s) not in the evidence: {unsupported_ips}")

        # --- Ports mentioned ("port 22", "ports 22, 80") ------------------ #
        allowed_ports = {int(p) for p in (ev.get("ports") or [])}
        allowed_ports |= {e.dest_port for e in threat.events if e.dest_port}
        unsupported_ports = []
        if allowed_ports:
            for group in _PORT_RE.findall(text):
                for p in re.findall(r"\d+", group):
                    if int(p) not in allowed_ports and int(p) not in unsupported_ports:
                        unsupported_ports.append(int(p))
        if unsupported_ports:
            issues.append(f"Explanation mentions port(s) never seen in the evidence: {unsupported_ports}")

        # --- Inflated counts --------------------------------------------- #
        hit = ev.get("hit_count")
        if isinstance(hit, int):
            for c in _COUNT_RE.findall(text):
                if int(c) > hit:
                    issues.append(f"Explanation claims {c} events but the detector counted {hit}.")
                    break
        n_ports = len(ev.get("ports") or [])
        if n_ports:
            for c in _DISTINCT_RE.findall(text):
                if int(c) > n_ports:
                    issues.append(f"Explanation claims {c} distinct ports but only {n_ports} were seen.")
                    break

        # --- Classification vs detector's pattern ------------------------- #
        matches: Optional[bool] = None
        kws = _TYPE_KEYWORDS.get(threat.threat_type)
        if kws:
            label = analysis.attack_classification.lower()
            matches = any(k in label for k in kws)
            if not matches:
                issues.append(f"AI label '{analysis.attack_classification}' does not "
                              f"match the detector's pattern '{threat.threat_type}'.")

        ok = not issues
        return {"status": "VERIFIED" if ok else "UNVERIFIED", "ok": ok,
                "issues": issues, "unsupported_ips": unsupported_ips,
                "unsupported_ports": unsupported_ports,
                "classification_matches_detector": matches}
