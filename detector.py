"""
detector.py
-----------
Purpose: take the events produced by the parser and detect 10 kinds of
suspicious activity.

Basic    : brute force, port scan, DoS, DDoS
Advanced : data exfiltration, DNS tunneling, lateral movement, C2 beaconing,
           credential compromise, network anomaly

Each detection is a function that returns a list of findings.
To add a new detection: write a function and add it to ALL_DETECTORS.

Important: the advanced detections are heuristics (educated guesses) because a
firewall log only contains metadata, so their confidence is "possible".
"""

import ipaddress
import statistics
from collections import Counter, defaultdict
from datetime import timedelta

import thresholds as T
from log_parser import parse_log

# --------------------------------------------------------------------------
# Small helper functions
# --------------------------------------------------------------------------

# Only the real private ranges. (Python's is_private also treats documentation
# IPs such as 203.0.113.x as private, so we use our own list.)
INTERNAL_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
SERVICES = {21: "FTP", 22: "SSH", 23: "Telnet", 3389: "RDP"}


def is_internal(ip):
    """Is this IP inside our own (private) network?"""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in INTERNAL_NETS)


def is_external(ip):
    """Is this IP on the internet (outside our network)?"""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if is_internal(ip):
        return False
    return not (addr.is_loopback or addr.is_multicast or addr.is_link_local or addr.is_unspecified)


def group_by(events, key_fn):
    """Split events into groups by some key (for example the source IP)."""
    groups = defaultdict(list)
    for e in events:
        groups[key_fn(e)].append(e)
    return groups


def best_window(evs, window_sec, key_fn):
    """
    Sliding window: find the place where a time window contains the most UNIQUE keys.
    key_fn = id    -> counts events (every event is unique)
    key_fn = dport -> counts different ports
    Returns (unique_count, start_index, end_index)
    """
    counts = {}
    best = (0, 0, 0)
    left = 0
    for right, e in enumerate(evs):
        k = key_fn(e)
        counts[k] = counts.get(k, 0) + 1
        while (e["time"] - evs[left]["time"]).total_seconds() > window_sec:
            kl = key_fn(evs[left])
            counts[kl] -= 1
            if counts[kl] == 0:
                del counts[kl]
            left += 1
        if len(counts) > best[0]:
            best = (len(counts), left, right)
    return best


def count_window(evs, window_sec):
    """The most events inside any window: (count, start, end)."""
    return best_window(evs, window_sec, id)


def best_byte_window(evs, window_sec):
    """The largest total of packet LEN (bytes) inside any window: (bytes, start, end)."""
    total, left, best = 0, 0, (0, 0, 0)
    for right, e in enumerate(evs):
        total += e["length"]
        while (e["time"] - evs[left]["time"]).total_seconds() > window_sec:
            total -= evs[left]["length"]
            left += 1
        if total > best[0]:
            best = (total, left, right)
    return best


def pick_evidence(evs, is_capture=False):
    """Pick the raw log lines kept as evidence for a finding.

    Firewall logs: first and last lines (byte-identical behaviour), because a
    firewall log line is already a distinct event.
    Captures: a finding's window is often a wall of near-identical
    retransmitted packets, so spread the evidence across the window to show
    different timestamps / flags / sizes where they exist.
    """
    lines = [e["raw"] for e in evs]
    if len(lines) <= T.MAX_EVIDENCE:
        return lines
    if not is_capture:
        return lines[: T.MAX_EVIDENCE - 2] + lines[-2:]
    step = max(1, len(lines) // (T.MAX_EVIDENCE - 1))
    idx = list(range(0, len(lines), step))[: T.MAX_EVIDENCE - 1]
    if idx[-1] != len(lines) - 1:
        idx.append(len(lines) - 1)
    return [lines[i] for i in idx]


def make_finding(ftype, severity, confidence, evs, src=None, dst=None, details=None,
                 is_capture=False):
    """Every detection returns the same dictionary format (ready for JSON)."""
    return {
        "type": ftype,
        "severity": severity,          # Low / Medium / High / Critical
        "confidence": confidence,      # likely / possible
        "src_ip": src,
        "dst_ip": dst,
        "event_count": len(evs),
        "first_seen": evs[0]["time_str"],
        "last_seen": evs[-1]["time_str"],
        "first_seen_iso": evs[0]["time"].isoformat(),
        "details": details or {},
        "evidence": pick_evidence(evs, is_capture=is_capture),
    }


# --------------------------------------------------------------------------
# 1. Brute force
# --------------------------------------------------------------------------
def detect_brute_force(events):
    found = []
    auth = [e for e in events if e["proto"] == "TCP" and e["dport"] in T.BRUTE_PORTS]
    for (src, dst, port), evs in group_by(auth, lambda e: (e["src"], e["dst"], e["dport"])).items():
        n, i, j = count_window(evs, T.BRUTE_WINDOW)
        if n >= T.BRUTE_ATTEMPTS:
            win = evs[i : j + 1]
            found.append(make_finding(
                "brute_force", "High", "likely", win, src, dst,
                {"target_port": port, "service": SERVICES.get(port, "?"),
                 "attempts": n, "window_sec": T.BRUTE_WINDOW,
                 "blocked": sum(1 for e in win if e["action"] == "BLOCK")},
            ))
            continue
        # Not fast enough for the rule above. Check for a SLOW brute force:
        # many attempts spread over a longer window (stays under rate limits).
        n, i, j = count_window(evs, T.SLOW_BRUTE_WINDOW)
        if n >= T.SLOW_BRUTE_ATTEMPTS:
            win = evs[i : j + 1]
            found.append(make_finding(
                "brute_force", "Medium", "possible", win, src, dst,
                {"target_port": port, "service": SERVICES.get(port, "?"),
                 "attempts": n, "window_sec": T.SLOW_BRUTE_WINDOW,
                 "blocked": sum(1 for e in win if e["action"] == "BLOCK"),
                 "pattern": "slow"},
            ))
    return found


# --------------------------------------------------------------------------
# 2. Port scan
# --------------------------------------------------------------------------
def detect_port_scan(events):
    found = []
    tcp_udp = [e for e in events if e["proto"] in ("TCP", "UDP") and e["dport"] is not None]
    for (src, dst), evs in group_by(tcp_udp, lambda e: (e["src"], e["dst"])).items():
        n, i, j = best_window(evs, T.SCAN_WINDOW, lambda e: e["dport"])
        if n >= T.SCAN_UNIQUE_PORTS:
            win = evs[i : j + 1]
            ports = sorted({e["dport"] for e in win})
            found.append(make_finding(
                "port_scan", "High" if n >= 20 else "Medium", "likely", win, src, dst,
                {"unique_ports": n, "ports_sample": ports[:20], "window_sec": T.SCAN_WINDOW,
                 "blocked": sum(1 for e in win if e["action"] == "BLOCK"),
                 "allowed": sum(1 for e in win if e["action"] == "ALLOW")},
            ))
    return found


# --------------------------------------------------------------------------
# 3. DoS (a single source sending a huge number of packets)
# --------------------------------------------------------------------------
def _capture_flood_signature(evs):
    """
    Capture-only: does this event stream look like a real flood rather than
    normal browsing / QUIC traffic? A genuine flood is dominated by bare SYNs
    (SYN without ACK), carries almost no ACKs (no completed handshakes, no
    replies) and tiny uniform packet sizes. Normal capture traffic to port 443
    mixes SYNs with data packets (which carry ACKs) and has varied sizes, so it
    fails this test and is not flagged.
    """
    total = len(evs)
    if total == 0:
        return False
    sizes = [e["length"] for e in evs if e.get("length")]
    mean_size = statistics.mean(sizes) if sizes else 0
    size_cv = (statistics.pstdev(sizes) / mean_size) if (sizes and mean_size) else 0
    tiny_uniform = mean_size < 250 and size_cv < 0.6
    bare_syn = sum(1 for e in evs if e["syn"])
    with_ack = sum(1 for e in evs if "ACK" in (e.get("flags") or []))
    return (bare_syn / total >= 0.70          # mostly bare SYNs
            and with_ack / total <= 0.30      # almost no ACKs (no handshakes/data)
            and tiny_uniform)                 # tiny, uniform packet sizes


def detect_dos(events, is_capture=False, protect_own_ips=False):
    found = []
    dos_packets = (T.CAPTURE_THRESHOLDS["DOS_PACKETS"] if is_capture
                   else T.DOS_PACKETS)
    for (src, dst), evs in group_by(events, lambda e: (e["src"], e["dst"])).items():
        if protect_own_ips and not is_external(src):
            # The user's own machine (or loopback / local traffic) is not an
            # inbound attack source: "this capture is from my PC" protects it.
            continue
        n, i, j = count_window(evs, T.DOS_WINDOW)
        if n < dos_packets:
            continue
        win = evs[i : j + 1]
        if is_capture and not _capture_flood_signature(win):
            # High packet count but looks like normal capture traffic (replies,
            # completed handshakes, varied sizes): not a flood.
            continue
        proto = Counter(e["proto"] for e in win).most_common(1)[0][0]
        port = Counter(e["dport"] for e in win).most_common(1)[0][0]
        syn_ratio = sum(1 for e in win if e["syn"]) / len(win)
        pattern = {"ICMP": "ICMP flood", "UDP": "UDP flood"}.get(proto, "packet flood")
        if proto == "TCP" and syn_ratio > 0.8:
            pattern = "SYN flood"
        found.append(make_finding(
            "dos", "High", "likely", win, src, dst,
            {"packets": n, "window_sec": T.DOS_WINDOW, "protocol": proto,
             "target_port": port, "pattern": pattern},
            is_capture=is_capture,
        ))
    return found


# --------------------------------------------------------------------------
# 4. DDoS (many different source IPs hitting one target)
# --------------------------------------------------------------------------
def detect_ddos(events):
    found = []
    for (dst, port), evs in group_by(events, lambda e: (e["dst"], e["dport"])).items():
        n, i, j = best_window(evs, T.DDOS_WINDOW, lambda e: e["src"])
        win = evs[i : j + 1]
        if n >= T.DDOS_SOURCES and len(win) >= T.DDOS_PACKETS:
            top = Counter(e["src"] for e in win).most_common(5)
            found.append(make_finding(
                "ddos", "Critical", "likely", win, None, dst,
                {"unique_sources": n, "packets": len(win), "target_port": port,
                 "window_sec": T.DDOS_WINDOW, "top_sources": [ip for ip, _ in top]},
            ))
    return found


# --------------------------------------------------------------------------
# 5. Data exfiltration (a lot of data leaving the internal network)
# --------------------------------------------------------------------------
def detect_data_exfiltration(events, is_capture=False):
    found = []
    out = [e for e in events
           if e["action"] == "ALLOW" and is_internal(e["src"]) and is_external(e["dst"])]
    if is_capture:
        return _capture_exfiltration(out)
    for (src, dst), evs in group_by(out, lambda e: (e["src"], e["dst"])).items():
        total, i, j = best_byte_window(evs, T.EXFIL_WINDOW)
        if total >= T.EXFIL_BYTES:
            win = evs[i : j + 1]
            port = Counter(e["dport"] for e in win).most_common(1)[0][0]
            found.append(make_finding(
                "data_exfiltration", "Critical", "possible", win, src, dst,
                {"total_bytes": total, "total_kb": round(total / 1000), "packets": len(win),
                 "target_port": port, "window_sec": T.EXFIL_WINDOW,
                 "note": "Estimate: based on the sum of packet sizes (LEN), not the real data volume"},
            ))
    return found


def _capture_exfiltration(out):
    """Capture version: one finding per DEVICE, adding up everything it sent
    to all outside addresses, with a much higher limit (see thresholds.py).
    Reported as Medium / possible, because volume alone can't tell a theft
    from a normal upload (backup, video call)."""
    found = []
    limit = T.CAPTURE_THRESHOLDS["EXFIL_BYTES"]
    for src, evs in group_by(out, lambda e: e["src"]).items():
        total, i, j = best_byte_window(evs, T.EXFIL_WINDOW)
        if total < limit:
            continue
        win = evs[i : j + 1]
        per_dst = Counter()
        for e in win:
            per_dst[e["dst"]] += e["length"]
        top_dst = per_dst.most_common(1)[0][0]
        port = Counter(e["dport"] for e in win).most_common(1)[0][0]
        found.append(make_finding(
            "data_exfiltration", "Medium", "possible", win, src, top_dst,
            {"total_bytes": total, "total_kb": round(total / 1000), "packets": len(win),
             "target_port": port, "window_sec": T.EXFIL_WINDOW,
             "destinations": len(per_dst),
             "top_destinations": [ip for ip, _ in per_dst.most_common(5)],
             "capture": True,
             "note": "Estimate: all data this device sent out, added up. Large uploads "
                     "(backups, video calls) can look the same."},
            is_capture=True,
        ))
    return found


# --------------------------------------------------------------------------
# 6. DNS tunneling (unusual volume on port 53)
# --------------------------------------------------------------------------
def detect_dns_tunneling(events):
    found = []
    dns = [e for e in events
           if e["dport"] == 53 and e["proto"] in ("UDP", "TCP") and is_internal(e["src"])]
    for (src, dst), evs in group_by(dns, lambda e: (e["src"], e["dst"])).items():
        n, i, j = count_window(evs, T.DNS_WINDOW)
        win = evs[i : j + 1]
        avg_len = sum(e["length"] for e in win) / len(win)
        if n >= T.DNS_PACKETS and avg_len >= T.DNS_AVG_LEN:
            found.append(make_finding(
                "dns_tunneling", "High", "possible", win, src, dst,
                {"dns_packets": n, "window_sec": T.DNS_WINDOW, "avg_packet_len": round(avg_len),
                 "note": "Estimate: the queried domain name is not in the firewall log, only volume and size"},
            ))
    return found


# --------------------------------------------------------------------------
# 7. Lateral movement (an internal host reaching many other internal hosts)
# --------------------------------------------------------------------------
def detect_lateral_movement(events):
    found = []
    inner = [e for e in events
             if is_internal(e["src"]) and is_internal(e["dst"]) and e["src"] != e["dst"]
             and e["dport"] in T.LATERAL_PORTS]
    for src, evs in group_by(inner, lambda e: e["src"]).items():
        n, i, j = best_window(evs, T.LATERAL_WINDOW, lambda e: e["dst"])
        if n >= T.LATERAL_HOSTS:
            win = evs[i : j + 1]
            found.append(make_finding(
                "lateral_movement", "High", "possible", win, src, None,
                {"hosts_contacted": n, "hosts": sorted({e["dst"] for e in win}),
                 "ports": sorted({e["dport"] for e in win}), "window_sec": T.LATERAL_WINDOW},
            ))
    return found


# --------------------------------------------------------------------------
# 8. C2 beaconing (regular contact with the same external IP)
# --------------------------------------------------------------------------
def detect_c2_beaconing(events):
    found = []
    out = [e for e in events
           if e["action"] == "ALLOW" and is_internal(e["src"]) and is_external(e["dst"])
           and e["dport"] not in T.BEACON_IGNORE_PORTS]
    for (src, dst, port), evs in group_by(out, lambda e: (e["src"], e["dst"], e["dport"])).items():
        # Treat packets that are very close together as one connection
        kept = [evs[0]]
        for e in evs[1:]:
            if (e["time"] - kept[-1]["time"]).total_seconds() >= T.BEACON_MIN_GAP:
                kept.append(e)
        if len(kept) < T.BEACON_MIN_CONNECTIONS:
            continue
        gaps = [(b["time"] - a["time"]).total_seconds() for a, b in zip(kept, kept[1:])]
        mean = statistics.mean(gaps)
        if not (T.BEACON_MIN_INTERVAL <= mean <= T.BEACON_MAX_INTERVAL):
            continue
        jitter = statistics.pstdev(gaps) / mean       # small value = very regular
        if jitter <= T.BEACON_MAX_JITTER:
            found.append(make_finding(
                "c2_beaconing", "High", "possible", kept, src, dst,
                {"target_port": port, "connections": len(kept),
                 "avg_interval_sec": round(mean, 1), "jitter_pct": round(jitter * 100, 1)},
            ))
    return found


# --------------------------------------------------------------------------
# 9. Credential compromise (many BLOCKs followed by an ALLOW)
# --------------------------------------------------------------------------
def detect_credential_compromise(events):
    found = []
    auth = [e for e in events if e["proto"] == "TCP" and e["dport"] in T.CRED_AUTH_PORTS]
    for (src, dst, port), evs in group_by(auth, lambda e: (e["src"], e["dst"], e["dport"])).items():
        fails = []
        for e in evs:
            if e["action"] == "BLOCK":
                fails.append(e)
            elif e["action"] == "ALLOW":
                recent = [f for f in fails
                          if 0 <= (e["time"] - f["time"]).total_seconds() <= T.CRED_WINDOW]
                if len(recent) >= T.CRED_FAILS:
                    found.append(make_finding(
                        "credential_compromise", "Critical", "possible", recent + [e], src, dst,
                        {"target_port": port, "service": SERVICES.get(port, "?"),
                         "failed_attempts_before_success": len(recent),
                         "note": "Estimate: UFW does not see login success, only BLOCKs followed by an ALLOW"},
                    ))
                    break
    return found


# --------------------------------------------------------------------------
# 10. Network anomaly (traffic spikes compared with the normal level)
# --------------------------------------------------------------------------
def detect_network_anomaly(events):
    if len(events) < T.ANOMALY_MIN_EVENTS:
        return []

    # Events for every minute
    buckets = defaultdict(list)
    for e in events:
        buckets[e["time"].replace(second=0, microsecond=0)].append(e)

    start, end = min(buckets), max(buckets)
    total_minutes = int((end - start).total_seconds() // 60) + 1
    if total_minutes <= T.ANOMALY_MAX_MINUTES:          # empty minutes are counted too
        keys = [start + timedelta(minutes=k) for k in range(total_minutes)]
    else:                                               # very long file: existing minutes only
        keys = sorted(buckets)

    counts = [len(buckets.get(k, [])) for k in keys]
    median = statistics.median(counts)
    mad = statistics.median([abs(c - median) for c in counts]) or 1   # robust spread measure

    flagged = [k for k, c in zip(keys, counts)
               if c >= T.ANOMALY_MIN_COUNT and 0.6745 * (c - median) / mad > T.ANOMALY_Z]

    # Merge consecutive flagged minutes into one finding
    runs, current = [], []
    for k in flagged:
        if current and (k - current[-1]) > timedelta(minutes=1):
            runs.append(current)
            current = []
        current.append(k)
    if current:
        runs.append(current)

    found = []
    for run in runs:
        evs = [e for k in run for e in buckets[k]]
        peak = max(len(buckets[k]) for k in run)
        top = Counter(e["src"] for e in evs).most_common(3)
        z = round(0.6745 * (peak - median) / mad, 1)
        found.append(make_finding(
            "network_anomaly", "Medium", "possible", evs, None, None,
            {"peak_events_per_min": peak, "normal_events_per_min": median, "z_score": z,
             "top_sources": [{"ip": ip, "events": n} for ip, n in top]},
        ))
    return found


# --------------------------------------------------------------------------
# List of all detections and the main function
# --------------------------------------------------------------------------
ALL_DETECTORS = [
    detect_brute_force,
    detect_port_scan,
    detect_dos,
    detect_ddos,
    detect_data_exfiltration,
    detect_dns_tunneling,
    detect_lateral_movement,
    detect_c2_beaconing,
    detect_credential_compromise,
    detect_network_anomaly,
]


def analyze_events(events, is_capture=False, protect_own_ips=False):
    """Run every detection on events that have already been parsed.

    `is_capture` and `protect_own_ips` are threaded only into the detections
    that need them (DoS signature gating, diverse evidence, own-IP
    suppression); every other detection keeps its firewall-log behaviour.
    """
    results = []
    for fn in ALL_DETECTORS:
        try:
            if fn.__name__ == "detect_dos":
                results += fn(events, is_capture=is_capture,
                              protect_own_ips=protect_own_ips)
            elif fn.__name__ == "detect_data_exfiltration":
                results += fn(events, is_capture=is_capture)
            else:
                results += fn(events)
        except Exception as exc:       # if one detection breaks, the others keep running
            print(f"[warning] {fn.__name__} failed: {exc}")
    results.sort(key=lambda f: f["first_seen_iso"])
    for n, f in enumerate(results, 1):
        f["id"] = n
    return results


def run_detection(path, year=None):
    """Main entry point for Member 2: give a log file, get a list of findings."""
    return analyze_events(parse_log(path, year))


# --------------------------------------------------------------------------
# Pipeline adapter (Member 3 contract): detect(events) -> list[dict]
# Wraps analyze_events() above (unchanged) and reshapes each finding into
# Member 3's flat per-IP dict, carrying a real DetectedThreat object forward
# so the real AI analyzer / safety checker (Member 2) have full evidence.
# --------------------------------------------------------------------------
from shared_schema import DetectedThreat, ParsedEvent  # noqa: E402
from log_parser import parse_line as _parse_line        # noqa: E402

# ddos (many source IPs) and network_anomaly (no single IP) don't fit the
# one-row-per-IP table, so detect() hands them back separately (network_out).
_NO_SINGLE_IP = {"ddos", "network_anomaly"}


def _finding_ports(details):
    for key in ("ports_sample", "ports", "target_port"):
        v = details.get(key)
        if v is not None:
            return v if isinstance(v, list) else [v]
    return []


def _reconstruct_events(finding):
    """Re-parse the finding's own (trimmed) evidence lines back into
    ParsedEvent objects, so the Safety Checker has real evidence to check
    against instead of just the summary numbers."""
    year = int(finding["first_seen_iso"][:4])
    out = []
    for raw in finding.get("evidence", []):
        ev = _parse_line(raw, year)
        if ev is None:
            continue
        out.append(ParsedEvent(timestamp=ev["time"].isoformat(), source_ip=ev["src"],
                               dest_ip=ev["dst"], dest_port=ev["dport"], protocol=ev["proto"],
                               action=ev["action"], raw_line=ev["raw"]))
    return out


def _network_summary(f):
    """A DDoS or traffic spike has no single attacker, so it gets its own
    'network-wide' card on the results page instead of a row per IP."""
    d = f.get("details") or {}
    if f["type"] == "ddos":
        sources = d.get("top_sources", [])
        text = (f"{d.get('unique_sources', '?')} different addresses sent {d.get('packets', f['event_count'])} "
                f"packets to {f['dst_ip']} port {d.get('target_port', '?')} within "
                f"{d.get('window_sec', '?')} seconds.")
        advice = ("Blocking one address will not stop a distributed attack. Ask your hosting or "
                  "internet provider for DDoS protection, or put the server behind a service such as "
                  "Cloudflare, and rate-limit the targeted port.")
    else:
        sources = [s["ip"] for s in d.get("top_sources", [])]
        text = (f"Up to {d.get('peak_events_per_min', '?')} events per minute, while "
                f"{d.get('normal_events_per_min', '?')} per minute is normal for this log.")
        advice = ("Look at what happened at that time: a backup, an update or a real attack. "
                  "The busiest addresses are listed so you can check them first.")
    return {"type": f["type"], "severity": f["severity"], "confidence": f["confidence"],
            "target": f.get("dst_ip") or "", "events": f["event_count"],
            "first_seen": f["first_seen"], "last_seen": f["last_seen"],
            "top_sources": [str(ip) for ip in sources][:5], "text": text, "advice": advice,
            "details": d}      # the numbers, used for the "Why flagged" line (reasons.py)


def detect(events, is_capture=False, protect_own_ips=False, network_out=None):
    """Pipeline adapter: give it parsed events, get Member 3's flagged-IP list.

    network_out: optional list. DDoS and traffic-spike findings (no single
    attacker IP) are appended to it so the results page can still show them.
    """
    findings = analyze_events(events, is_capture=is_capture,
                              protect_own_ips=protect_own_ips)
    known_ips = {e["src"] for e in events}
    out = []
    for f in findings:
        if f["type"] in _NO_SINGLE_IP or not f["src_ip"]:
            if network_out is not None and f["type"] in _NO_SINGLE_IP:
                network_out.append(_network_summary(f))
            continue
        details = f.get("details") or {}
        threat = DetectedThreat(
            threat_id=f"THREAT-{f['id']:03d}",
            source_ip=f["src_ip"],
            threat_type=f["type"],
            evidence={
                "hit_count": f["event_count"],
                "time_window_sec": details.get("window_sec", 0),
                "ports": _finding_ports(details),
                "protocols": [details.get("protocol", "TCP")],
                "first_seen": f["first_seen"],
                "last_seen": f["last_seen"],
            },
            events=_reconstruct_events(f),
        )
        out.append({
            "ip": f["src_ip"],
            "dst_ip": f.get("dst_ip"),
            "attack_type": f["type"],
            "severity": f["severity"],                  # Low / Medium / High / Critical
            "detector_confidence": f["confidence"],     # likely / possible
            "hit_count": f["event_count"],
            "ports": _finding_ports(details),
            "evidence": "; ".join(f.get("evidence", [])),
            "evidence_lines": list(f.get("evidence", [])),
            "first_seen": f["first_seen"],
            "last_seen": f["last_seen"],
            "details": details,                         # the numbers, used for "Why flagged"
            "_threat_obj": threat,
            "_known_ips": known_ips,
        })
    return out
