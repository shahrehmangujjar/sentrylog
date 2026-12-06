"""
reasons.py
----------
One short sentence per finding that says WHY it was flagged, using the
detector's own numbers and the limit that was crossed. For example:

    "12 login tries on port 22 (SSH) within 1 minute. The limit is 8."

No AI is used here. The numbers come from the finding's "details" and the
limits come from thresholds.py (firewall and Wireshark) or the constants at
the top of website_detector.py (website logs), so the sentence can never
disagree with the rule that really fired.

If a number is missing (an older saved result, or a stand-in module from
stubs/), the function returns "" and the page simply leaves the line out.
"""
from __future__ import annotations

import re

import thresholds as T
import website_detector as W


def _time(seconds) -> str:
    """60 -> '1 minute', 600 -> '10 minutes', 10 -> '10 seconds'."""
    try:
        s = int(seconds)
    except (TypeError, ValueError):
        return f"{seconds} seconds"
    if s >= 60 and s % 60 == 0:
        m = s // 60
        return f"{m} minute{'' if m == 1 else 's'}"
    return f"{s} second{'' if s == 1 else 's'}"


def _list(items, limit=4) -> str:
    items = [str(i) for i in (items or [])]
    text = ", ".join(items[:limit])
    return text + (f" and {len(items) - limit} more" if len(items) > limit else "")


def _port(d) -> str:
    port = d.get("target_port")
    service = d.get("service")
    if port is None:
        return ""
    return f" on port {port}" + (f" ({service})" if service and service != "?" else "")


# --------------------------------------------------------------------------
# Firewall log and Wireshark capture (detector.py)
# --------------------------------------------------------------------------
def firewall(attack_type: str, details: dict | None, is_capture: bool = False) -> str:
    d = details or {}
    try:
        if attack_type == "brute_force":
            if d.get("pattern") == "slow":
                return (f"{d['attempts']} login tries{_port(d)} spread over {_time(d['window_sec'])}. "
                        f"Slow guessing is flagged from {T.SLOW_BRUTE_ATTEMPTS} tries in "
                        f"{_time(T.SLOW_BRUTE_WINDOW)}.")
            return (f"{d['attempts']} login tries{_port(d)} within {_time(d['window_sec'])}. "
                    f"The limit is {T.BRUTE_ATTEMPTS} tries in {_time(T.BRUTE_WINDOW)}.")

        if attack_type == "port_scan":
            return (f"Tried {d['unique_ports']} different ports within {_time(d['window_sec'])}. "
                    f"The limit is {T.SCAN_UNIQUE_PORTS} ports in {_time(T.SCAN_WINDOW)}.")

        if attack_type == "dos":
            limit = T.CAPTURE_THRESHOLDS["DOS_PACKETS"] if is_capture else T.DOS_PACKETS
            text = (f"{d['packets']} packets to one target within {_time(d['window_sec'])}. "
                    f"The limit is {limit} packets in {_time(T.DOS_WINDOW)}.")
            if is_capture:
                text += (" In a capture the packets must also look like a flood: mostly "
                         "'hello' (SYN) packets with no replies.")
            return text

        if attack_type == "ddos":
            return (f"{d['unique_sources']} different addresses sent {d['packets']} packets to one "
                    f"target within {_time(d['window_sec'])}. The limit is {T.DDOS_SOURCES} "
                    f"addresses and {T.DDOS_PACKETS} packets in {_time(T.DDOS_WINDOW)}.")

        if attack_type == "data_exfiltration" and d.get("capture"):
            return (f"This device sent about {d['total_bytes'] / 1e6:.1f} MB to "
                    f"{d['destinations']} outside address(es) within {_time(d['window_sec'])}. "
                    f"In a capture the limit is {T.CAPTURE_THRESHOLDS['EXFIL_BYTES'] // 1_000_000} MB "
                    f"in {_time(T.EXFIL_WINDOW)}, because normal uploads (photos, video calls) "
                    "easily pass 200 KB.")

        if attack_type == "data_exfiltration":
            return (f"About {d['total_kb']} KB went to one outside address within "
                    f"{_time(d['window_sec'])}. The limit is {T.EXFIL_BYTES // 1000} KB in "
                    f"{_time(T.EXFIL_WINDOW)}.")

        if attack_type == "dns_tunneling":
            return (f"{d['dns_packets']} DNS packets within {_time(d['window_sec'])}, "
                    f"{d['avg_packet_len']} bytes each on average. Flagged from {T.DNS_PACKETS} "
                    f"packets with an average of {T.DNS_AVG_LEN} bytes or more "
                    "(normal DNS lookups are small).")

        if attack_type == "lateral_movement":
            return (f"Reached {d['hosts_contacted']} of your own computers on admin ports "
                    f"(such as SMB, RDP or SSH) within {_time(d['window_sec'])}. The limit is "
                    f"{T.LATERAL_HOSTS} computers in {_time(T.LATERAL_WINDOW)}.")

        if attack_type == "c2_beaconing":
            return (f"{d['connections']} connections to the same outside address, about every "
                    f"{d['avg_interval_sec']:g} seconds, and the timing changed by only "
                    f"{d['jitter_pct']:g}%. Timing this regular (under "
                    f"{T.BEACON_MAX_JITTER * 100:g}%) looks like a program, not a person.")

        if attack_type == "credential_compromise":
            return (f"{d['failed_attempts_before_success']} blocked login tries{_port(d)}, then one "
                    f"was allowed. Flagged when {T.CRED_FAILS} or more blocked tries are followed "
                    f"by an allowed one within {_time(T.CRED_WINDOW)}.")

        if attack_type == "network_anomaly":
            normal = d["normal_events_per_min"] or 1
            times = d["peak_events_per_min"] / normal
            return (f"Up to {d['peak_events_per_min']} events per minute, while {normal:g} per "
                    f"minute is normal for this log (about {times:.0f} times more). Flagged when a "
                    f"minute is far above normal and has at least {T.ANOMALY_MIN_COUNT} events.")
    except (KeyError, TypeError, ValueError):
        return ""
    return ""


# --------------------------------------------------------------------------
# Website access log (website_detector.py)
# --------------------------------------------------------------------------
def website(finding: dict) -> str:
    kind = finding.get("type")
    d = finding.get("details") or {}
    n = finding.get("hit_count", 0)
    try:
        if kind in ("sql_injection", "xss", "command_injection", "path_traversal"):
            what = {"sql_injection": "database (SQL) commands",
                    "xss": "script code",
                    "command_injection": "system commands",
                    "path_traversal": "folder-climbing paths"}[kind]
            return (f"{n} request(s) contained {what}: {_list(d.get('signatures'))}. "
                    "One such request is enough to flag it, because normal visitors never send this.")

        if kind == "ssrf":
            return (f"{n} request(s) had a parameter pointing at {_list(d.get('signatures'))}. "
                    "Normal visitors never ask the server to open its own internal addresses.")

        if kind == "webshell":
            return f"Seen: {_list(d.get('how'))}. One such request is enough to flag it."

        if kind == "crlf_injection":
            return (f"{n} request(s) had a hidden line break (%0d%0a) followed by a header name. "
                    "One such request is enough to flag it.")

        if kind == "http_method_abuse":
            text = (f"Used {_list(d.get('methods'))} outside the API. Normal web pages only "
                    "need GET, POST and HEAD.")
            if d.get("succeeded"):
                text += f" {d['succeeded']} PUT/DELETE request(s) succeeded."
            return text

        if kind == "sensitive_path":
            return (f"Asked for {n} secret file(s) or admin page(s): {_list(d.get('matched'))}. "
                    "Normal visitors don't ask for these.")

        if kind == "suspicious_user_agent":
            return (f"The browser name in {n} request(s) was a tool or empty: "
                    f"{_list(d.get('user_agents'))}.")

        if kind == "malformed_request":
            return f"{n} line(s) had a request that is not a normal web request."

        if kind == "brute_force_login":
            text = (f"{d['attempts']} login tries within {_time(d['window_sec'])}. Flagged from "
                    f"{W.BRUTE_FORCE_ATTEMPTS_ANY_SPEED} tries, or from {W.BRUTE_FORCE_ATTEMPTS} "
                    f"when they come faster than a person can type.")
            if d.get("account_takeover"):
                text += " After the failed tries, one login worked."
            if d.get("tool"):
                text += f" The password-guessing tool '{d['tool']}' was named in the browser field."
            return text

        if kind == "http_flood":
            rate = d.get("rate") or f"{d['peak_requests']} requests in a short time"
            rate = re.sub(r"in (\d+)s\b", r"in \1 seconds", rate)      # "in 10s" -> "in 10 seconds"
            return (f"{rate[:1].upper()}{rate[1:]}. Flagged from {W.FLOOD_REQUESTS} requests in "
                    f"{_time(W.FLOOD_WINDOW)}, or {W.FLOOD_SAME_PATH_5S} to the same page in "
                    f"{_time(W.FLOOD_SHORT_WINDOW)}.")

        if kind == "distributed_http_flood":
            return (f"{d['requests']} requests from {d['distinct_ips']} different addresses within "
                    f"{_time(d['window_sec'])}, about {d['times_higher']:g} times the page's normal "
                    f"rate. Flagged from {W.DIST_FLOOD_RATIO} times the normal rate.")
    except (KeyError, TypeError, ValueError):
        return ""
    return ""
