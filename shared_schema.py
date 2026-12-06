"""
shared_schema.py — SentryLog AI: shared data contracts (Member 1 -> Member 2 -> Member 3)

Member 1 (log_parser.py / detector.py) produces ParsedEvent + DetectedThreat objects
and hands them to you either as Python objects or as JSON via to_dict()/from_dict().
Member 3 consumes your AIAnalysis / FirewallRule / ValidationResult objects
and displays them in the web interface / attack replay.

CHANGES (v2):
  * parse_timestamp(): understands ISO-8601 AND raw syslog stamps such as
    "Nov 10 14:03:11" (real UFW logs carry no year).
  * AIAnalysis gained two OPTIONAL fields (defaults keep old code working):
      - fallback_reason : why the heuristic fallback was used (kept OUT of the
                          explanation text shown to the analyst)
      - verification    : result of the explanation-vs-evidence check
"""
from __future__ import annotations
from dataclasses import dataclass, field, asdict
from datetime import datetime
from typing import Any, Dict, List, Optional


def parse_timestamp(ts: str, default_year: Optional[int] = None) -> datetime:
    """Parse ISO-8601 or syslog-style ('Nov 10 14:03:11' / 'Nov  5 09:00:01').
    Syslog stamps have no year, so default_year (else the current year) is used.
    Raises ValueError if the format is unknown."""
    ts = " ".join(str(ts).split())
    try:
        return datetime.fromisoformat(ts)
    except ValueError:
        pass
    year = default_year or datetime.now().year
    for fmt in ("%b %d %H:%M:%S", "%b %d %H:%M"):
        try:
            return datetime.strptime(f"{year} {ts}", f"%Y {fmt}")
        except ValueError:
            continue
    raise ValueError(f"unrecognised timestamp format: {ts!r}")


# ---------- Inputs produced by Member 1 ----------

@dataclass
class ParsedEvent:
    """One line of the firewall log, parsed."""
    timestamp: str          # ISO-8601, e.g. "2026-11-10T14:03:11" (syslog stamps also tolerated)
    source_ip: str          # e.g. "203.0.113.10"
    dest_ip: Optional[str] = None
    dest_port: Optional[int] = None
    protocol: Optional[str] = None   # "TCP" / "UDP" / "ICMP"
    action: str = "BLOCK"            # "BLOCK" / "ALLOW" / "DENY"
    raw_line: str = ""               # original log line, for traceability

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @staticmethod
    def from_dict(d: Dict[str, Any]) -> "ParsedEvent":
        return ParsedEvent(**d)


@dataclass
class DetectedThreat:
    """One flagged source IP, as produced by detector.py."""
    threat_id: str                      # e.g. "THREAT-001"
    source_ip: str
    threat_type: str                    # "brute_force" | "port_scan" | "other"
    evidence: Dict[str, Any] = field(default_factory=dict)
    # evidence example:
    # {"hit_count": 47, "time_window_sec": 300,
    #  "ports": [22], "first_seen": "...", "last_seen": "..."}
    events: List[ParsedEvent] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        return d

    @staticmethod
    def from_dict(d: Dict[str, Any]) -> "DetectedThreat":
        events = [ParsedEvent.from_dict(e) for e in d.get("events", [])]
        return DetectedThreat(
            threat_id=d["threat_id"],
            source_ip=d["source_ip"],
            threat_type=d["threat_type"],
            evidence=d.get("evidence", {}),
            events=events,
        )


# ---------- Outputs produced by Member 2 (consumed by Member 3) ----------

@dataclass
class AIAnalysis:
    """Result of sending a threat to the local LLM."""
    threat_id: str
    attack_classification: str        # e.g. "SSH brute-force"
    explanation: str                  # plain-language reasoning for a human analyst
    confidence: str                   # "high" | "medium" | "low"
    source: str                       # "ollama:<model>" or "fallback-heuristic"
    raw_model_output: str = ""        # keep for debugging / audit trail
    fallback_reason: str = ""         # NEW: why the fallback ran (debug only, not for display)
    verification: Dict[str, Any] = field(default_factory=dict)
    # NEW verification example:
    # {"status": "VERIFIED"|"UNVERIFIED", "ok": True, "issues": [],
    #  "unsupported_ips": [], "unsupported_ports": [],
    #  "classification_matches_detector": True}

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class FirewallRule:
    """A *suggested* firewall rule. Never auto-applied."""
    threat_id: str
    source_ip: str
    rule_type: str                    # "ufw" | "iptables"
    command: str                      # the exact CLI command text
    rationale: str = ""
    requires_human_review: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ValidationResult:
    """Output of the AI Rule Safety Checker."""
    rule_command: str
    status: str                       # "PASS" | "FLAG" | "REJECT"
    checks: Dict[str, Any] = field(default_factory=dict)
    # checks example: {"ip_format_ok": True, "ip_safe_target": True,
    #                  "ip_in_evidence": True, "command_format_ok": True,
    #                  "evidence_support": "strong"}
    reasons: List[str] = field(default_factory=list)

    @property
    def safe_to_display(self) -> bool:
        return self.status in ("PASS", "FLAG")  # FLAG = shown, but marked "needs review"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
