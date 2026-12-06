"""
update_lists.py
---------------
Downloads fresh copies of the lists the traffic report uses and saves them in
data/. Run it once in a while when you have internet:

    python update_lists.py

What it downloads (all free):

  data/trackers.json      Disconnect tracker list (ads, analytics, social,
                          fingerprinting, cryptomining). Licence: CC BY-NC-SA 4.0,
                          by Disconnect, Inc. Fine for a university project.
  data/geo_ipv4.csv.gz    IP -> country table (ip-location-db, CC0; source data
                          CC BY 4.0 by the NRO).
  data/threat_feed.txt    Known-bad domains and IPs from abuse.ch
                          (URLhaus malware hosts + Feodo Tracker botnet C2 IPs).

The project already ships with trackers.json and geo_ipv4.csv.gz, so the app
works offline. threat_feed.txt is NOT shipped: until you run this script, the
threat check only uses data/my_blocklist.txt (your own list + demo entries).

Uses only the standard library.
"""
from __future__ import annotations

import csv
import gzip
import io
import json
import sys
import urllib.request
from pathlib import Path

DATA = Path(__file__).resolve().parent / "data"

TRACKERS_URL = ("https://raw.githubusercontent.com/disconnectme/"
                "disconnect-tracking-protection/master/services.json")
GEO_URL = ("https://cdn.jsdelivr.net/npm/@ip-location-db/geo-whois-asn-country/"
           "geo-whois-asn-country-ipv4-num.csv")
THREAT_URLS = {
    "URLhaus (malware hosts)": "https://urlhaus.abuse.ch/downloads/hostfile/",
    "Feodo Tracker (botnet C2 IPs)": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
}

# Disconnect categories we report, with a plain-language name for each.
TRACKER_CATEGORIES = {
    "Advertising": "Advertising",
    "Analytics": "Analytics",
    "Social": "Social media tracking",
    "FingerprintingInvasive": "Fingerprinting",
    "FingerprintingGeneral": "Fingerprinting",
    "Cryptomining": "Cryptomining",
}


def _download(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "SentryLog-AI list updater"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.read()


def build_trackers(services_json: bytes) -> dict:
    """Disconnect services.json -> {domain: [company, category]}."""
    data = json.loads(services_json)
    out = {}
    # Earlier categories win when a domain is in several (dicts keep order).
    for category, nice in TRACKER_CATEGORIES.items():
        for entry in data["categories"].get(category, []):
            for company, sites in entry.items():
                for _homepage, domains in sites.items():
                    if not isinstance(domains, list):
                        continue
                    for d in domains:
                        d = str(d).lower().strip(".")
                        if d and d not in out:
                            out[d] = [company, nice]
    return out


def build_geo(csv_text: str) -> str:
    """ip-location-db 'num' CSV (start,end,CC) -> the same format with
    neighbouring ranges of the same country merged (smaller file)."""
    rows = []
    for start, end, cc in csv.reader(io.StringIO(csv_text)):
        start, end = int(start), int(end)
        if rows and rows[-1][2] == cc and rows[-1][1] + 1 == start:
            rows[-1][1] = end
        else:
            rows.append([start, end, cc])
    return "".join(f"{s},{e},{c}\n" for s, e, c in rows)


def build_threats(feeds: dict) -> str:
    """{feed name: raw text} -> one file of 'indicator  # feed name' lines."""
    lines = ["# Downloaded by update_lists.py. One domain or IP per line.\n"]
    for name, text in feeds.items():
        for raw in text.splitlines():
            raw = raw.strip()
            if not raw or raw.startswith("#"):
                continue
            parts = raw.split()
            value = parts[1] if len(parts) >= 2 and parts[0] in ("127.0.0.1", "0.0.0.0") else parts[0]
            lines.append(f"{value.lower()}  # {name}\n")
    return "".join(lines)


def main() -> int:
    DATA.mkdir(exist_ok=True)
    ok = True

    try:
        trackers = build_trackers(_download(TRACKERS_URL))
        (DATA / "trackers.json").write_text(json.dumps(trackers, separators=(",", ":")), encoding="utf-8")
        print(f"trackers.json: {len(trackers)} tracker domains")
    except Exception as exc:  # keep going with the other lists
        ok = False
        print(f"trackers: failed ({exc}); the old list is kept")

    try:
        merged = build_geo(_download(GEO_URL).decode("ascii"))
        with gzip.open(DATA / "geo_ipv4.csv.gz", "wt", encoding="ascii") as f:
            f.write(merged)
        print(f"geo_ipv4.csv.gz: {merged.count(chr(10))} IP ranges")
    except Exception as exc:
        ok = False
        print(f"country table: failed ({exc}); the old table is kept")

    feeds = {}
    for name, url in THREAT_URLS.items():
        try:
            feeds[name] = _download(url).decode("utf-8", errors="replace")
        except Exception as exc:
            ok = False
            print(f"{name}: failed ({exc})")
    if feeds:
        text = build_threats(feeds)
        (DATA / "threat_feed.txt").write_text(text, encoding="utf-8")
        print(f"threat_feed.txt: {text.count(chr(10)) - 1} indicators")

    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
