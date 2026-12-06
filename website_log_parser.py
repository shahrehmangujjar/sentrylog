"""
website_log_parser.py
---------------------
Purpose: read an Apache or Nginx web access log line by line and turn each
line into a clean dictionary (a "request").

Supported format: the common / combined log format.

    127.0.0.1 - - [14/Nov/2026:10:21:05 +0000] "GET /index.html HTTP/1.1" 200 2326
    127.0.0.1 - - [14/Nov/2026:10:21:05 +0000] "GET /index.html HTTP/1.1" 200 2326
        "http://example.com/" "Mozilla/5.0 (...)"

Every request dictionary has these keys:
    time (datetime), time_str, timestamp (ISO), source_ip, method, url, path,
    query, status, bytes, referrer, user_agent, decoded_url, raw

Malformed lines are skipped and counted, exactly like log_parser.py does for
firewall logs. Lines that still show an IP address but whose request can't be
read are also handed back (see parse_unreadable), so the detector can report
them instead of letting them vanish. This parser never raises on bad input.
"""
from __future__ import annotations

import re
from datetime import datetime
from urllib.parse import unquote, unquote_plus, urlsplit

# host ident user [date] "request" status bytes ["referrer" "agent"]
ACCESS_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<time>[^\]]+)\]\s+"(?P<request>[^"]*)"\s+'
    r'(?P<status>\d{3})\s+(?P<bytes>\S+)'
    r'(?:\s+"(?P<referrer>[^"]*)"\s+"(?P<agent>[^"]*)")?'
)

# "GET /index.html?x=1 HTTP/1.1"
# The URL is EVERYTHING between the method and the final " HTTP/x.y", so a
# request with spaces in it is still read, e.g.
#   GET /products?id=1' OR '1'='1 HTTP/1.1   ->  url = /products?id=1' OR '1'='1
# (attack payloads often contain spaces; requiring "no space" used to drop them).
REQUEST_RE = re.compile(
    r'^(?P<method>[A-Za-z]+)\s+(?P<url>\S.*?)(?:\s+(?P<protocol>HTTP/\d(?:\.\d)?))?$'
)

# Apache/Nginx timestamp: 14/Nov/2026:10:21:05 +0000
TIME_FORMATS = ("%d/%b/%Y:%H:%M:%S %z", "%d/%b/%Y:%H:%M:%S")


def _to_int(value):
    """Convert text to an integer, or return None if it is not a number."""
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def parse_time(text):
    """Parse the bracketed access-log timestamp. Raises ValueError if unknown."""
    text = " ".join(str(text).split())
    for fmt in TIME_FORMATS:
        try:
            return datetime.strptime(text, fmt)
        except ValueError:
            continue
    raise ValueError(f"unrecognised access-log timestamp: {text!r}")


def parse_line(line):
    """Convert one access-log line into a request dictionary, or None if unusable."""
    line = line.strip()
    if not line:
        return None

    m = ACCESS_RE.match(line)
    if not m:
        return None

    # The request part must look like "METHOD URL [PROTOCOL]".
    req = REQUEST_RE.match(m.group("request").strip())
    if not req:
        return None

    try:
        when = parse_time(m.group("time"))
    except ValueError:
        return None

    raw_url = req.group("url")
    try:
        parts = urlsplit(raw_url)
        path = parts.path or "/"
        query = parts.query or ""
    except ValueError:
        # urlsplit is very tolerant, but a malformed IPv6 literal can raise.
        path, query = raw_url, ""

    raw_bytes = m.group("bytes")
    status = _to_int(m.group("status"))

    return {
        "time": when,
        "time_str": when.strftime("%d/%b/%Y:%H:%M:%S %z"),
        "timestamp": when.isoformat(),
        "source_ip": m.group("ip"),
        "method": req.group("method"),
        # "HTTP/1.1", "HTTP/1.0", "HTTP/0.9" or "" (used by the method-abuse check)
        "protocol": req.group("protocol") or "",
        "url": raw_url,
        "path": path,
        "query": query,
        "status": status,
        # "-" means "no bytes"; treat it as 0 so the detector can still count it.
        "bytes": _to_int(raw_bytes) or 0,
        "referrer": m.group("referrer") or "",
        "user_agent": m.group("agent") or "",
        # Decoded copies let the detector see %3Cscript and %27 style payloads.
        "decoded_url": unquote(raw_url),
        "decoded_url_plus": unquote_plus(raw_url),
        "raw": line,
    }


def parse_unreadable(line):
    """For a line parse_line() rejected: if it still looks like an access-log
    line (IP, [date], "request", status), return what CAN be read, so the line
    can be reported as a malformed request. Otherwise None (e.g. binary junk)."""
    m = ACCESS_RE.match(line.strip())
    if not m:
        return None
    try:
        when = parse_time(m.group("time"))
    except ValueError:
        when = None                      # the date itself is broken
    return {"source_ip": m.group("ip"), "time": when, "request": m.group("request"),
            "status": _to_int(m.group("status")), "raw": line.strip()}


def parse_access_text(text, return_stats=False, unreadable=None):
    """
    Parse access-log CONTENT (a string) and return requests sorted by time.
    This is what the web app uses: the uploaded text is never treated as a
    file path, so an upload can't make the server read a file from its disk.

    return_stats : if True, returns (requests, total_lines, skipped_lines).
    unreadable   : optional list. Skipped lines that still show an IP address
                   are appended to it (see parse_unreadable).
    """
    requests, total, skipped = [], 0, 0
    for line_no, line in enumerate((text or "").splitlines(), 1):
        if not line.strip():
            continue
        total += 1
        request = parse_line(line)
        if request is None:
            skipped += 1        # malformed line: skip it, do not crash
            if unreadable is not None:
                info = parse_unreadable(line)
                if info:
                    unreadable.append(info)
        else:
            # The line number lets a finding say exactly WHICH lines it matched,
            # so one attacker's lines are never counted twice (see app.py).
            request["line_no"] = line_no
            requests.append(request)

    requests.sort(key=lambda r: r["time"])
    if return_stats:
        return requests, total, skipped
    return requests


def parse_access_log(path, return_stats=False, unreadable=None):
    """
    Read an access log FILE from disk and parse it with parse_access_text().
    Only for command-line scripts and tests. The web app never calls this:
    uploaded content is always passed to parse_access_text().
    """
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        return parse_access_text(f.read(), return_stats, unreadable)


if __name__ == "__main__":
    # Quick test: python website_log_parser.py sample_logs/sample_access.log
    import sys

    if len(sys.argv) < 2:
        print("Usage: python website_log_parser.py <access_log_file>")
        sys.exit(1)
    reqs, total, skipped = parse_access_log(sys.argv[1], return_stats=True)
    print(f"Total lines: {total}, parsed: {len(reqs)}, skipped: {skipped}")
    for r in reqs[:5]:
        print({k: v for k, v in r.items() if k not in ("raw", "time")})
