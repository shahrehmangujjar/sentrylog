"""
log_parser.py
-------------
Purpose: read a UFW / iptables firewall log file line by line and convert each
line into a clean dictionary (an "event").

A UFW line looks like this:
Nov 14 10:21:05 host kernel: [1234.5] [UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.9
DST=192.168.1.5 LEN=60 ... PROTO=TCP SPT=44321 DPT=22 WINDOW=64240 SYN URGP=0

Every event dictionary has these keys:
time (datetime), time_str, action (BLOCK/ALLOW/...), src, dst, proto, sport,
dport, length, in_if, out_if, syn (True/False), icmp_type, flags, raw
"""

import re
from datetime import datetime

# Timestamp at the start of the line: "Nov 14 10:21:05" (UFW pads single-digit days with a space)
TS_RE = re.compile(r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<hms>\d{2}:\d{2}:\d{2})")
# The "[UFW BLOCK]" or "[UFW ALLOW]" part
ACTION_RE = re.compile(r"\[UFW (?P<action>[A-Z ]+?)\]")
# KEY=value pairs (SRC=1.2.3.4, DPT=22, LEN=60 ...)
KV_RE = re.compile(r"\b([A-Z]+)=(\S*)")
TCP_FLAGS = {"SYN", "ACK", "FIN", "RST", "PSH", "URG"}


def _to_int(value):
    """Convert text to an integer, or return None if it is not a number."""
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def parse_line(line, year):
    """Convert one log line into an event dictionary, or None if the line is not usable."""
    ts = TS_RE.match(line)
    if not ts:
        return None

    kv = dict(KV_RE.findall(line))
    if "SRC" not in kv or "DST" not in kv:      # not a firewall packet line
        return None

    try:
        when = datetime.strptime(
            f"{year} {ts.group('mon')} {int(ts.group('day'))} {ts.group('hms')}",
            "%Y %b %d %H:%M:%S",
        )
    except ValueError:                           # invalid date (for example Feb 30)
        return None

    # Extract the action: [UFW BLOCK] -> BLOCK. If it is not a UFW line, use "LOG".
    m = ACTION_RE.search(line)
    action = m.group("action").split()[-1] if m else kv.get("ACTION", "LOG").upper()

    flags = [t for t in line.split() if t in TCP_FLAGS]

    return {
        "time": when,
        "time_str": when.strftime("%b %d %H:%M:%S"),
        "action": action,
        "src": kv["SRC"],
        "dst": kv["DST"],
        "proto": kv.get("PROTO", "").upper(),
        "sport": _to_int(kv.get("SPT")),
        "dport": _to_int(kv.get("DPT")),
        "length": _to_int(kv.get("LEN")) or 0,
        "in_if": kv.get("IN", ""),
        "out_if": kv.get("OUT", ""),
        "syn": "SYN" in flags and "ACK" not in flags,
        "icmp_type": _to_int(kv.get("TYPE")),
        "flags": flags,
        "raw": line.strip(),
    }


def parse_log_text(text, year=None, return_stats=False):
    """
    Parse log CONTENT (a string) and return a list of events sorted by time.
    This is what the web app uses: the uploaded text is never treated as a
    file path, so an upload can't make the server read a file from its disk.

    year         : UFW logs do not contain the year, so it is given here
                   (defaults to the current year)
    return_stats : if True, returns (events, total_lines, skipped_lines)
    """
    year = year or datetime.now().year
    events, total, skipped = [], 0, 0

    for line in (text or "").splitlines():
        if not line.strip():
            continue
        total += 1
        event = parse_line(line, year)
        if event is None:
            skipped += 1        # bad or irrelevant line: skip it, do not crash
        else:
            # Aliases for Member 3's attack_replay.py / pipeline.py, which read
            # timestamp/src_ip/dst_port/action instead of time/src/dst/dport.
            event["timestamp"] = event["time"].isoformat()
            event["src_ip"] = event["src"]
            event["dst_port"] = event["dport"]
            events.append(event)

    events.sort(key=lambda e: e["time"])
    if return_stats:
        return events, total, skipped
    return events


def parse_log(path, year=None, return_stats=False):
    """
    Read a log FILE from disk and parse it with parse_log_text().
    Only for command-line scripts and tests. The web app never calls this:
    uploaded content is always passed to parse_log_text(), so an upload can
    never make the server open a file.
    """
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        return parse_log_text(f.read(), year, return_stats)


if __name__ == "__main__":
    # Quick test: python log_parser.py sample_logs/attacks.log
    import sys

    if len(sys.argv) < 2:
        print("Usage: python log_parser.py <log_file>")
        sys.exit(1)
    evs, total, skipped = parse_log(sys.argv[1], return_stats=True)
    print(f"Total lines: {total}, parsed: {len(evs)}, skipped: {skipped}")
    for e in evs[:5]:
        print({k: v for k, v in e.items() if k not in ("raw", "time", "flags")})
