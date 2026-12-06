"""
attack_replay.py  (Member 3)

Turns parsed log events plus detector output into an "Attack Replay":
only the suspicious events, oldest first, grouped into phases.

Input contract
--------------
events  : list[dict]  keys: timestamp (datetime or ISO-8601 str), src_ip,
                      dst_port (int or None), action (str)
flagged : list[dict]  keys: ip, attack_type ("brute_force", "port_scan", or other)
                      optional: risk_level, risk_score

Output: JSON-serialisable dict used by templates/results.html, static/replay.js
and the /api/replay/<id> endpoint.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime

ATTACK_LABELS = {
    "brute_force": "Brute force",
    "port_scan": "Port scan",
    "dos": "Denial of service (DoS)",
    "ddos": "Distributed denial of service (DDoS)",
    "dns_tunneling": "DNS tunneling",
    "c2_beaconing": "C2 beaconing (malware calling home)",
    "data_exfiltration": "Data exfiltration (data leaving)",
    "lateral_movement": "Lateral movement",
    "credential_compromise": "Credential compromise",
    "network_anomaly": "Unusual traffic spike",
}


def label_for(attack_type: str) -> str:
    return ATTACK_LABELS.get(attack_type, str(attack_type).replace("_", " ").capitalize())


def _to_dt(value) -> datetime:
    if isinstance(value, datetime):
        return value
    return datetime.fromisoformat(str(value))


def _note(attack_type: str, n: int, port, new_port: bool) -> str:
    port_txt = "n/a" if port is None else str(port)
    if attack_type == "port_scan":
        return f"Probe {n}: " + (f"new port {port_txt}" if new_port else f"port {port_txt} again")
    if attack_type == "brute_force":
        return f"Attempt {n} on port {port_txt}"
    return f"Event {n} on port {port_txt}"


def build_replay(events: list[dict], flagged: list[dict], gap_seconds: int = 120) -> dict:
    """Return the replay for `events`, restricted to the IPs in `flagged`.

    A new phase starts for an IP when it goes quiet for more than `gap_seconds`.
    """
    by_ip = {f["ip"]: f for f in flagged}
    rows = []
    for e in events:
        f = by_ip.get(e.get("src_ip"))
        if f is not None:
            rows.append((_to_dt(e["timestamp"]), e, f))
    rows.sort(key=lambda r: r[0])  # stable: ties keep original log order

    total = len(events)
    ips = [{"ip": f["ip"], "attack_type": f["attack_type"], "label": label_for(f["attack_type"])}
           for f in flagged]
    if not rows:
        return {
            "steps": [],
            "phases": [],
            "summary": {
                "total_events": total, "suspicious_events": 0, "noise_events": total,
                "first_seen": None, "last_seen": None, "duration_s": 0, "ips": ips,
            },
        }

    start = rows[0][0]
    hit_count: dict[str, int] = defaultdict(int)
    seen_ports: dict[str, set] = defaultdict(set)
    steps = []
    for i, (ts, e, f) in enumerate(rows):
        ip = e["src_ip"]
        port = e.get("dst_port")
        hit_count[ip] += 1
        new_port = port not in seen_ports[ip]
        seen_ports[ip].add(port)
        steps.append({
            "index": i,
            "time": ts.isoformat(timespec="seconds"),
            "clock": ts.strftime("%H:%M:%S"),
            "offset_s": (ts - start).total_seconds(),
            "ip": ip,
            "port": port,
            "action": e.get("action", ""),
            "attack_type": f["attack_type"],
            "label": label_for(f["attack_type"]),
            "risk_level": f.get("risk_level", ""),
            "note": _note(f["attack_type"], hit_count[ip], port, new_port),
        })

    # Group into phases: consecutive activity from one IP with no long silence.
    open_phase: dict[str, dict] = {}
    phases: list[dict] = []
    last_offset: dict[str, float] = {}
    for s in steps:
        ip = s["ip"]
        cur = open_phase.get(ip)
        if cur is None or s["offset_s"] - last_offset[ip] > gap_seconds:
            cur = {
                "ip": ip, "attack_type": s["attack_type"], "label": s["label"],
                "start": s["time"], "start_clock": s["clock"],
                "end": s["time"], "end_clock": s["clock"],
                "count": 0, "ports": set(), "first_step": s["index"], "last_step": s["index"],
                "_start_offset": s["offset_s"],
            }
            open_phase[ip] = cur
            phases.append(cur)
        cur["count"] += 1
        cur["end"], cur["end_clock"], cur["last_step"] = s["time"], s["clock"], s["index"]
        if s["port"] is not None:
            cur["ports"].add(s["port"])
        last_offset[ip] = s["offset_s"]

    for p in phases:
        p["duration_s"] = int(steps[p["last_step"]]["offset_s"] - p.pop("_start_offset"))
        p["ports"] = sorted(p["ports"])
    phases.sort(key=lambda p: p["first_step"])

    last = rows[-1][0]
    return {
        "steps": steps,
        "phases": phases,
        "summary": {
            "total_events": total,
            "suspicious_events": len(steps),
            "noise_events": total - len(steps),
            "first_seen": start.isoformat(timespec="seconds"),
            "last_seen": last.isoformat(timespec="seconds"),
            "duration_s": int((last - start).total_seconds()),
            "ips": ips,
        },
    }
