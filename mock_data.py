"""
mock_data.py — sample inputs so Member 2 can be developed and tested BEFORE
Member 1 finishes. Mirrors exactly what detector.py will eventually emit.

Also includes deliberately ADVERSARIAL fixtures used by the test harness:
a hallucinated threat (IP never seen in the log) and a malformed command,
so you can prove the safety checker catches bad output.

CHANGES (v2): raw_line now uses each event's real timestamp (it used to show
a wrong minute); added all_known_ips() to emulate "every IP in the parsed log".
"""
from __future__ import annotations
from datetime import datetime, timedelta
from typing import List, Set

from shared_schema import ParsedEvent, DetectedThreat

BASE = datetime(2026, 11, 10, 14, 0, 0)


def _dt(minutes: float) -> datetime:
    return BASE + timedelta(minutes=minutes)


def _ts(minutes: float) -> str:
    return _dt(minutes).isoformat(timespec="seconds")


def _raw(minutes: float, src: str, dst: str, port: int) -> str:
    stamp = _dt(minutes).strftime("%b %d %H:%M:%S")
    return f"{stamp} host kernel: [UFW BLOCK] SRC={src} DST={dst} DPT={port} PROTO=TCP"


def make_brute_force_threat() -> DetectedThreat:
    """47 blocked SSH attempts from one IP within 5 minutes."""
    src, dst = "203.0.113.10", "198.51.100.5"
    events = [
        ParsedEvent(
            timestamp=_ts(i * 0.1),
            source_ip=src,
            dest_ip=dst,
            dest_port=22,
            protocol="TCP",
            action="BLOCK",
            raw_line=_raw(i * 0.1, src, dst, 22),
        )
        for i in range(47)
    ]
    return DetectedThreat(
        threat_id="THREAT-001",
        source_ip=src,
        threat_type="brute_force",
        evidence={
            "hit_count": 47,
            "time_window_sec": 300,
            "ports": [22],
            "protocols": ["TCP"],
            "first_seen": _ts(0),
            "last_seen": _ts(46 * 0.1),
        },
        events=events,
    )


def make_port_scan_threat() -> DetectedThreat:
    """One IP probing 18 distinct destination ports."""
    src, dst = "198.51.100.77", "198.51.100.5"
    ports = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
             3306, 3389, 5432, 5900, 8080]
    events = [
        ParsedEvent(
            timestamp=_ts(i * 0.05),
            source_ip=src,
            dest_ip=dst,
            dest_port=p,
            protocol="TCP",
            action="BLOCK",
            raw_line=_raw(i * 0.05, src, dst, p),
        )
        for i, p in enumerate(ports)
    ]
    return DetectedThreat(
        threat_id="THREAT-002",
        source_ip=src,
        threat_type="port_scan",
        evidence={
            "hit_count": 18,
            "time_window_sec": 300,
            "ports": ports,
            "protocols": ["TCP"],
            "first_seen": _ts(0),
            "last_seen": _ts(17 * 0.05),
        },
        events=events,
    )


def make_hallucinated_threat() -> DetectedThreat:
    """ADVERSARIAL: simulates the AI (or a bug) inventing an IP that is
    NOT present anywhere in the parsed log. The validator must REJECT any
    rule generated for it."""
    return DetectedThreat(
        threat_id="THREAT-999",
        source_ip="192.0.2.250",       # never appears in any real event
        threat_type="brute_force",
        evidence={
            "hit_count": 30,
            "time_window_sec": 120,
            "ports": [22],
            "protocols": ["TCP"],
            "first_seen": _ts(0),
            "last_seen": _ts(2),
        },
        events=[],                      # no real ParsedEvents back this claim
    )


def all_mock_threats() -> List[DetectedThreat]:
    return [make_brute_force_threat(), make_port_scan_threat()]


def all_known_ips() -> Set[str]:
    """Emulates 'every source IP seen anywhere in the parsed log' (what
    Member 1's parser would provide as known_ips)."""
    ips = {e.source_ip for t in all_mock_threats() for e in t.events}
    ips |= {"192.0.2.15", "192.0.2.16"}      # benign hosts that were never flagged
    return ips
