"""
traffic_report.py
-----------------
Turns what traffic_extract.py found into an easy-to-read report.

Sections (each one is a small function below, so each is easy to explain):

  1. websites()        which sites were visited, when, how much data
  2. trackers()        ad / analytics / social-media trackers that were contacted
  3. insecure()        passwords and pages sent WITHOUT encryption
  4. threats()         domains/IPs that are on a blocklist
  5. random_domains()  random-looking names, a common sign of malware
  6. countries()       which countries the data went to (for the world map)
  7. apps()            which kinds of programs made connections (JA4 fingerprints)
  8. graph()           who talked to whom (for the network picture)
  9. AI summary        a few plain sentences, written by the AI or by rules

Main function:  build_report(capture_bytes, use_ai=True) -> dict
"""
from __future__ import annotations

import ipaddress
import json
import math
import re
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

import geoip
from block_rules import block_commands
from traffic_extract import extract

DATA = Path(__file__).resolve().parent / "data"
VISIT_GAP = 120          # seconds of silence that end one visit to a site
RANDOM_SCORE_LIMIT = 60  # random-looking score (0-100) that gets flagged
MAX_ROWS = 400           # longest list shown in any one table

# Connections that are background plumbing, not websites.
NOT_WEBSITES = {"DNS", "DHCP", "NTP (clock)", "NetBIOS", "SSDP (device discovery)",
                "mDNS (local discovery)", "LLMNR"}

# Domain -> (friendly name, what it is). Matched on the main domain.
FRIENDLY = {
    "google.com": ("Google", "Search & services"), "gstatic.com": ("Google", "Search & services"),
    "googleapis.com": ("Google", "Search & services"), "googleusercontent.com": ("Google", "Search & services"),
    "google.com.pk": ("Google", "Search & services"),
    "youtube.com": ("YouTube", "Video"), "googlevideo.com": ("YouTube (video stream)", "Video"),
    "ytimg.com": ("YouTube (images)", "Video"),
    "facebook.com": ("Facebook", "Social media"), "fbcdn.net": ("Facebook", "Social media"),
    "instagram.com": ("Instagram", "Social media"), "cdninstagram.com": ("Instagram", "Social media"),
    "whatsapp.net": ("WhatsApp", "Messaging"), "whatsapp.com": ("WhatsApp", "Messaging"),
    "tiktok.com": ("TikTok", "Social media"), "tiktokcdn.com": ("TikTok", "Social media"),
    "x.com": ("X (Twitter)", "Social media"), "twitter.com": ("X (Twitter)", "Social media"),
    "twimg.com": ("X (Twitter)", "Social media"), "snapchat.com": ("Snapchat", "Social media"),
    "linkedin.com": ("LinkedIn", "Social media"), "licdn.com": ("LinkedIn", "Social media"),
    "reddit.com": ("Reddit", "Social media"), "redd.it": ("Reddit", "Social media"),
    "discord.com": ("Discord", "Messaging"), "discord.gg": ("Discord", "Messaging"),
    "discordapp.com": ("Discord", "Messaging"), "telegram.org": ("Telegram", "Messaging"),
    "zoom.us": ("Zoom", "Video calls"),
    "github.com": ("GitHub", "Development"), "githubusercontent.com": ("GitHub", "Development"),
    "githubassets.com": ("GitHub", "Development"), "github.io": ("GitHub Pages", "Development"),
    "stackoverflow.com": ("Stack Overflow", "Development"), "sstatic.net": ("Stack Overflow", "Development"),
    "pypi.org": ("Python packages (PyPI)", "Development"), "npmjs.org": ("npm packages", "Development"),
    "wikipedia.org": ("Wikipedia", "Reference"), "wikimedia.org": ("Wikipedia", "Reference"),
    "chatgpt.com": ("ChatGPT", "AI assistant"), "openai.com": ("ChatGPT", "AI assistant"),
    "claude.ai": ("Claude", "AI assistant"), "anthropic.com": ("Claude", "AI assistant"),
    "netflix.com": ("Netflix", "Video"), "nflxvideo.net": ("Netflix", "Video"),
    "spotify.com": ("Spotify", "Music"), "scdn.co": ("Spotify", "Music"),
    "microsoft.com": ("Microsoft", "System & updates"), "windowsupdate.com": ("Windows Update", "System & updates"),
    "msftconnecttest.com": ("Windows network check", "System & updates"),
    "msftncsi.com": ("Windows network check", "System & updates"),
    "live.com": ("Microsoft account", "System & updates"), "office.com": ("Microsoft Office", "Productivity"),
    "office.net": ("Microsoft Office", "Productivity"), "msn.com": ("MSN", "News"),
    "bing.com": ("Bing", "Search & services"), "microsoftonline.com": ("Microsoft account", "System & updates"),
    "apple.com": ("Apple", "System & updates"), "icloud.com": ("iCloud", "System & updates"),
    "amazon.com": ("Amazon", "Shopping"), "amazonaws.com": ("Amazon Web Services", "Cloud hosting"),
    "cloudfront.net": ("Amazon CloudFront", "Cloud hosting"), "cloudflare.com": ("Cloudflare", "Cloud hosting"),
    "akamaihd.net": ("Akamai", "Cloud hosting"), "akamaized.net": ("Akamai", "Cloud hosting"),
    "daraz.pk": ("Daraz", "Shopping"), "dawn.com": ("Dawn News", "News"), "geo.tv": ("Geo News", "News"),
    "neverssl.com": ("NeverSSL", "Test site"),
}

# Companies' own websites are not "trackers" when you visit them yourself.
FIRST_PARTY = {"facebook.com", "twitter.com", "x.com", "linkedin.com", "tiktok.com",
               "snapchat.com", "instagram.com", "pinterest.com", "reddit.com"}
EXTRA_TRACKERS = {"googletagmanager.com": ["Google", "Analytics"]}

SECOND_LEVEL = {"com", "net", "org", "gov", "edu", "ac", "co", "gob", "or", "ne", "go", "mil", "nic"}
HOSTING_SUFFIXES = {"github.io", "blogspot.com", "cloudfront.net", "amazonaws.com", "herokuapp.com",
                    "azurewebsites.net", "pages.dev", "vercel.app", "netlify.app", "web.app",
                    "firebaseapp.com", "workers.dev", "onrender.com"}


# ===========================================================================
# helpers
# ===========================================================================
def main_domain(name: str) -> str:
    """'rr3---sn-4g5e6nzz.googlevideo.com' -> 'googlevideo.com'; 'www.daraz.com.pk' -> 'daraz.com.pk'."""
    name = (name or "").lower().strip(".")
    try:
        ipaddress.ip_address(name)
        return name
    except ValueError:
        pass
    parts = name.split(".")
    if len(parts) <= 2:
        return name
    last2 = ".".join(parts[-2:])
    if last2 in HOSTING_SUFFIXES or (len(parts[-1]) == 2 and parts[-2] in SECOND_LEVEL):
        return ".".join(parts[-3:])
    return last2


def friendly(domain: str):
    return FRIENDLY.get(domain, (domain, ""))


def _suffix_match(name: str, table):
    """Find name or any parent domain of it in a dict/set. Returns the key or None."""
    parts = (name or "").lower().strip(".").split(".")
    for i in range(len(parts) - 1):
        key = ".".join(parts[i:])
        if key in table:
            return key
    return None


def human_bytes(n: int) -> str:
    for unit in ("bytes", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "bytes" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} GB"


def clock(ts: float) -> str:
    return datetime.fromtimestamp(ts).strftime("%H:%M:%S")


def day(ts: float) -> str:
    return datetime.fromtimestamp(ts).strftime("%d %b %Y")


def span_text(seconds: float) -> str:
    seconds = int(round(seconds))
    if seconds < 1:
        return "under 1s"
    if seconds < 60:
        return f"{seconds}s"
    m, s = divmod(seconds, 60)
    if m < 60:
        return f"{m}m {s:02d}s"
    h, m = divmod(m, 60)
    return f"{h}h {m:02d}m"


def _load_json(name, default):
    try:
        return json.loads((DATA / name).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


_tracker_db = None


def tracker_db() -> dict:
    global _tracker_db
    if _tracker_db is None:
        _tracker_db = {**_load_json("trackers.json", {}), **EXTRA_TRACKERS}
    return _tracker_db


def tracker_for(name: str):
    """(company, category) if this name is a tracker, else None."""
    if main_domain(name) in FIRST_PARTY and _suffix_match(name, tracker_db()) == main_domain(name):
        return None
    key = _suffix_match(name, tracker_db())
    return tuple(tracker_db()[key]) if key else None


def load_blocklists():
    """Read data/my_blocklist.txt and data/threat_feed.txt.
    Returns (domains {name: list}, networks [(net, list)], info for the page)."""
    domains, nets, info = {}, [], []
    for filename, label in (("my_blocklist.txt", "Your blocklist (data/my_blocklist.txt)"),
                            ("threat_feed.txt", "abuse.ch threat feeds")):
        path = DATA / filename
        if not path.exists():
            continue
        count = 0
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            value, _, comment = line.partition("#")
            value = value.strip().lower()
            if not value:
                continue
            source = comment.strip() if filename == "threat_feed.txt" and comment.strip() else label
            try:
                nets.append((ipaddress.ip_network(value, strict=False), source))
            except ValueError:
                domains[value.strip(".")] = source
            count += 1
        info.append({"name": label, "entries": count})
    return domains, nets, info


def randomness(name: str):
    """Score 0-100 for how random the main part of a domain looks.
    Malware often makes up names like 'xk3j9q2lmfzt.com' (a "DGA"), because
    one of thousands of made-up names can be registered by the attacker."""
    label = main_domain(name).split(".")[0]
    if len(label) < 7 or name in FRIENDLY or main_domain(name) in FRIENDLY:
        return 0, []
    letters = [c for c in label if c.isalpha()]
    digits = sum(c.isdigit() for c in label)
    counts = Counter(label)
    entropy = -sum(c / len(label) * math.log2(c / len(label)) for c in counts.values())
    longest_run = max((len(r) for r in re.findall(r"[bcdfghjklmnpqrstvwxz]+", label)), default=0)
    score, reasons = 0, []
    if entropy >= 3.0:
        score += 30
        reasons.append("many different characters")
    if letters and sum(c in "aeiouy" for c in letters) / len(letters) < 0.2:
        score += 30
        reasons.append("almost no vowels")
    if digits >= 2 and letters:
        score += 20
        reasons.append("letters and digits mixed together")
    if longest_run >= 5:
        score += 10
        reasons.append("long run of consonants")
    if len(label) >= 12:
        score += 10
        reasons.append("very long name")
    return min(score, 100), reasons


# ===========================================================================
# sections
# ===========================================================================
def websites(flows):
    """Group connections into sites and into 'visits' (a burst of connections
    to the same site; VISIT_GAP seconds of silence starts a new visit)."""
    sites, visits = {}, []
    by_device_site = defaultdict(list)
    for f in flows:
        if f["protocol"] in NOT_WEBSITES:
            continue
        domain = main_domain(f["name"]) if f["name"] else f["server"]
        s = sites.setdefault(domain, {
            "site": domain, "label": friendly(domain)[0] if f["name"] else f"Unnamed server {domain}",
            "kind": friendly(domain)[1], "named": bool(f["name"]), "names": set(), "how": set(),
            "protocols": set(), "devices": set(), "first": f["first"], "last": f["last"],
            "connections": 0, "up": 0, "down": 0, "servers": set()})
        if f["name"]:
            s["names"].add(f["name"])
            s["how"].add(f["name_from"])
        s["protocols"].add(f["protocol"])
        s["devices"].add(f["client"])
        s["servers"].add(f["server"])
        s["first"], s["last"] = min(s["first"], f["first"]), max(s["last"], f["last"])
        s["connections"] += 1
        s["up"] += f["up"]
        s["down"] += f["down"]
        by_device_site[(f["client"], domain)].append(f)

    for (device, domain), fl in by_device_site.items():
        fl.sort(key=lambda f: f["first"])
        current = None
        for f in fl:
            if current and f["first"] - current["end"] <= VISIT_GAP:
                current["end"] = max(current["end"], f["last"])
                current["bytes"] += f["up"] + f["down"]
                current["connections"] += 1
            else:
                current = {"start": f["first"], "end": f["last"], "device": device, "site": domain,
                           "label": sites[domain]["label"], "bytes": f["up"] + f["down"],
                           "connections": 1, "protocol": f["protocol"]}
                visits.append(current)
    visits.sort(key=lambda v: v["start"])
    return sites, visits


def trackers(sites):
    companies = {}
    for s in sites.values():
        for name in s["names"]:
            hit = tracker_for(name)
            if not hit:
                continue
            company, category = hit
            c = companies.setdefault(company, {"company": company, "categories": set(), "domains": set(),
                                               "connections": 0, "first": s["first"]})
            c["categories"].add(category)
            c["domains"].add(name)
            c["first"] = min(c["first"], s["first"])
        if any(tracker_for(n) for n in s["names"]):
            s["tracker"] = True
            for n in s["names"]:
                hit = tracker_for(n)
                if hit:
                    companies[hit[0]]["connections"] += s["connections"]
                    break
    return sorted(companies.values(), key=lambda c: (-len(c["domains"]), c["company"]))


def insecure(x):
    sites = {}
    for r in x["http"]:
        s = sites.setdefault(r["host"], {"host": r["host"], "requests": 0, "pages": [], "first": r["ts"]})
        s["requests"] += 1
        if len(s["pages"]) < 8:
            s["pages"].append(r["url"])
    services = {}
    for c in x["cleartext"]:
        key = (c["service"], c["server"])
        services.setdefault(key, {"service": c["service"], "server": c["server"], "port": c["port"],
                                  "sessions": 0, "first": c["ts"]})["sessions"] += 1
    return {"logins": x["logins"], "http_sites": sorted(sites.values(), key=lambda s: s["first"]),
            "services": list(services.values())}


def threats(x, sites):
    domains, nets, info = load_blocklists()
    matches = {}

    def hit(indicator, kind, how, source, ts, device):
        m = matches.setdefault(indicator, {"indicator": indicator, "kind": kind, "how": set(),
                                           "source": source, "first": ts, "times": 0, "devices": set()})
        m["how"].add(how)
        m["first"] = min(m["first"], ts)
        m["times"] += 1
        m["devices"].add(device)

    for d in x["dns"]:
        key = _suffix_match(d["name"], domains)
        if key:
            hit(d["name"], "domain", "looked up", domains[key], d["ts"], d["client"])
        for ip in d["answers"]:
            for net, source in nets:
                if _in(ip, net):
                    hit(ip, "IP address", f"returned by DNS for {d['name']}", source, d["ts"], d["client"])
    for f in x["flows"]:
        if f["name"]:
            key = _suffix_match(f["name"], domains)
            if key:
                hit(f["name"], "domain", "connected to", domains[key], f["first"], f["client"])
        for net, source in nets:
            if _in(f["server"], net):
                hit(f["server"], "IP address", "connected to", source, f["first"], f["client"])
    for s in sites.values():
        if any(_suffix_match(n, domains) for n in s["names"]) or any(
                _in(ip, net) for ip in s["servers"] for net, _ in nets):
            s["threat"] = True
    for m in matches.values():               # how to block it (shown, never run)
        if m["kind"] == "IP address":
            m["block"] = block_commands(m["indicator"], "out")
        else:
            m["hosts_line"] = f"0.0.0.0 {m['indicator']}"
    real_feed = any(i["name"].startswith("abuse.ch") for i in info)
    return {"matches": sorted(matches.values(), key=lambda m: m["first"]), "lists": info,
            "real_feed": real_feed}


def _in(ip, net):
    try:
        return ipaddress.ip_address(ip) in net
    except (ValueError, TypeError):
        return False


def random_domains(x, sites):
    names = {}
    for d in x["dns"]:
        n = names.setdefault(d["name"], {"name": d["name"], "failed": False, "first": d["ts"],
                                        "devices": set(), "lookups": 0})
        n["failed"] = n["failed"] or d["failed"]
        n["devices"].add(d["client"])
        n["lookups"] += 1
    for f in x["flows"]:
        if f["name"]:
            n = names.setdefault(f["name"], {"name": f["name"], "failed": False, "first": f["first"],
                                            "devices": set(), "lookups": 0})
            n["devices"].add(f["client"])
    flagged = []
    for n in names.values():
        score, reasons = randomness(n["name"])
        if score >= RANDOM_SCORE_LIMIT and not tracker_for(n["name"]):
            flagged.append({**n, "score": score, "reasons": reasons})
            for s in sites.values():
                if n["name"] in s["names"]:
                    s["random"] = True
    failed_by_device = Counter()
    for d in x["dns"]:
        if d["failed"]:
            failed_by_device[d["client"]] += 1
    return {"domains": sorted(flagged, key=lambda d: d["first"]),
            "failed_lookups": sum(failed_by_device.values()),
            "failed_by_device": dict(failed_by_device)}


def countries(flows):
    out = {}
    for f in flows:
        cc = geoip.country(f["server"])
        if cc == "LOCAL":
            continue
        c = out.setdefault(cc, {"cc": cc, "name": geoip.country_name(cc), "up": 0, "down": 0,
                                "connections": 0, "sites": set()})
        c["up"] += f["up"]
        c["down"] += f["down"]
        c["connections"] += 1
        c["sites"].add(friendly(main_domain(f["name"]))[0] if f["name"] else f["server"])
    return sorted(out.values(), key=lambda c: -(c["up"] + c["down"]))


def apps(flows, sites):
    groups = {}
    flagged_sites = {d for d, s in sites.items() if s.get("threat") or s.get("random")}
    for f in flows:
        if not f["ja4"]:
            continue
        g = groups.setdefault(f["ja4"], {"ja4": f["ja4"], "guess": f["app"], "devices": set(),
                                         "connections": 0, "sites": Counter(), "first": f["first"],
                                         "warning": ""})
        g["devices"].add(f["client"])
        g["connections"] += 1
        domain = main_domain(f["name"]) if f["name"] else f["server"]
        g["sites"][domain] += 1
        if domain in flagged_sites:
            g["warning"] = "This program contacted a blocklisted or random-looking domain."
    out = []
    for g in groups.values():
        labels = [friendly(d)[0] for d, _ in g["sites"].most_common()]
        g["top_sites"] = list(dict.fromkeys(labels))[:6]          # no repeats, keep order
        del g["sites"]
        out.append(g)
    return sorted(out, key=lambda g: (not g["warning"], -g["connections"]))


def graph(flows, sites, devices, limit=24):
    """Nodes: your devices + the busiest sites. Links: data between them."""
    totals = Counter()
    links = Counter()
    for f in flows:
        if f["protocol"] in NOT_WEBSITES or f["client"] not in devices:
            continue
        domain = main_domain(f["name"]) if f["name"] else f["server"]
        totals[domain] += f["up"] + f["down"]
        links[(f["client"], domain)] += f["up"] + f["down"]
    keep = {d for d, _ in totals.most_common(limit)}
    nodes = [{"id": d, "label": d, "kind": "device", "bytes": 0} for d in devices]
    for d in keep:
        s = sites.get(d, {})
        kind = ("threat" if s.get("threat") else "random" if s.get("random") else
                "tracker" if s.get("tracker") else "insecure" if any("not encrypted" in p for p in s.get("protocols", ())) else "site")
        nodes.append({"id": d, "label": s.get("label", d), "kind": kind, "bytes": totals[d]})
    seen = Counter(n["label"] for n in nodes)
    for n in nodes:                       # two sites with the same friendly name: show the domain too
        if seen[n["label"]] > 1 and n["kind"] != "device" and n["label"] != n["id"]:
            n["label"] = f"{n['label']} ({n['id']})"
    other = Counter()
    out_links = []
    for (dev, d), b in links.items():
        if d in keep:
            out_links.append({"source": dev, "target": d, "bytes": b})
        else:
            other[dev] += b
    if other:
        n_other = len(set(totals) - keep)
        nodes.append({"id": "_other", "label": f"{n_other} other sites", "kind": "other",
                      "bytes": sum(other.values())})
        out_links += [{"source": dev, "target": "_other", "bytes": b} for dev, b in other.items()]
    return {"nodes": nodes, "links": out_links}


# ===========================================================================
# AI summary
# ===========================================================================
def facts_for_summary(rep) -> dict:
    s = rep["summary"]
    top = sorted((x for x in rep["sites"] if x["named"]), key=lambda x: -x["bytes"])[:5]
    return {
        "capture_length": s["span"], "devices": len(rep["devices"]),
        "websites_named": s["sites_named"], "total_data": s["total_data"],
        "busiest_sites": [f"{x['label']}: {x['data']}" for x in top],
        "tracker_companies": [c["company"] for c in rep["trackers"]][:6],
        "tracker_domains": s["tracker_domains"],
        "unencrypted_logins": len(rep["insecure"]["logins"]),
        # WHERE each login happened, so the AI does not have to guess
        # (e.g. "demo-shop.example (website form)", "198.51.100.21 (FTP)").
        "unencrypted_login_locations": sorted({_login_label(l) for l in rep["insecure"]["logins"]}),
        "unencrypted_websites": [x["host"] for x in rep["insecure"]["http_sites"]],
        "blocklisted_matches": [m["indicator"] for m in rep["threats"]["matches"]],
        "random_looking_domains": len(rep["random_domains"]["domains"]),
        "failed_lookups": rep["random_domains"]["failed_lookups"],
        "top_countries": [f"{c['name']}: {c['data']}" for c in rep["countries"][:3]],
    }


def _login_label(login: dict) -> str:
    """'demo-shop.example (website form)' or '198.51.100.21 (FTP)'."""
    service = login.get("service", "")
    kind = "website form" if service == "HTTP website" else service or "login"
    return f"{_login_place(login)} ({kind})"


def _login_place(login: dict) -> str:
    """'http://demo-shop.example/login' -> 'demo-shop.example'; '198.51.100.21:21' -> '198.51.100.21'."""
    where = str(login.get("where", ""))
    host = urlsplit(where).hostname if "://" in where else where.rsplit(":", 1)[0]
    return (host or where).lower()


_LOGIN_WORDS = re.compile(r"\b(log ?ins?|passwords?|credentials?|sign[- ]?ins?)\b", re.I)
_NAME = re.compile(r"\b[a-z0-9-]+(?:\.[a-z0-9-]+)+\b")


def wrong_login_claims(text: str, places) -> list:
    """Names the AI ties to a login that are NOT where a login really happened.
    Example: 'logins were seen to neverssl.com' when neverssl.com had no login."""
    places = {p.lower() for p in places}
    wrong = []
    # Checked per CLAUSE, not per sentence, so "two logins were on demo-shop.example
    # - and the device also reached malware-c2.example" is not a false alarm.
    # Clauses end at . ! ? ; a dash, ", and", "and the" or "while".
    clauses = re.split(r"(?<=[.!?])\s+|;|\s-\s|,\s+and\s|\s+and the\s|\s+while\s", text)
    for clause in clauses:
        if not _LOGIN_WORDS.search(clause):
            continue
        for name in _NAME.findall(clause.lower()):
            if name not in places and not any(name.endswith("." + p) or p.endswith("." + name) for p in places):
                wrong.append(name)
    return wrong


def rule_summary(f: dict) -> str:
    """The summary used when no AI is available. Plain, factual sentences."""
    parts = [f"In {f['capture_length']}, {f['devices']} device(s) used {f['total_data']} "
             f"and reached {f['websites_named']} named websites."]
    if f["busiest_sites"]:
        parts.append("Most data went to " + ", ".join(f["busiest_sites"][:3]) + ".")
    if f["tracker_companies"]:
        parts.append(f"{f['tracker_domains']} tracker domain(s) were contacted, from "
                     + ", ".join(f["tracker_companies"][:4]) + ".")
    if f["unencrypted_logins"]:
        parts.append(f"{f['unencrypted_logins']} login(s) were sent without encryption, so anyone "
                     "on the same network could have read those passwords.")
    if f["blocklisted_matches"]:
        parts.append("A blocklisted address was contacted (" + ", ".join(f["blocklisted_matches"][:2])
                     + "); check that device for unwanted software.")
    if f["random_looking_domains"]:
        parts.append(f"{f['random_looking_domains']} random-looking domain name(s) were looked up, "
                     "which is a common sign of malware.")
    if not (f["unencrypted_logins"] or f["blocklisted_matches"] or f["random_looking_domains"]):
        parts.append("No security problems were found.")
    return " ".join(parts)


def ai_summary(rep, use_ai=True) -> dict:
    facts = facts_for_summary(rep)
    fallback = {"text": rule_summary(facts), "source": "built-in rules", "note": ""}
    if not use_ai:
        return fallback
    from ai_analyzer import summarize_traffic       # imported here: keeps tests light
    result = summarize_traffic(facts)
    if not result:
        return {**fallback, "note": "No AI was available, so the built-in summary is shown."}
    # Check the AI only names things that are really in the capture. AIs often
    # write Unicode hyphens (demo‑shop), so they are made plain "-" first.
    checked = re.sub(r"[‐-―−]", "-", result["text"])
    allowed = " ".join(json.dumps(facts).lower().split())
    unknown = [d for d in re.findall(r"\b[a-z0-9-]+(?:\.[a-z0-9-]+)+\b", checked.lower())
               if d not in allowed and not re.fullmatch(r"[\d.]+", d)]
    if unknown:
        return {**fallback, "note": "The AI mentioned names that are not in this capture ("
                + ", ".join(unknown[:3]) + "), so the built-in summary is shown instead."}
    places = [label.rsplit(" (", 1)[0] for label in facts["unencrypted_login_locations"]]
    wrong = wrong_login_claims(checked, places)
    if wrong:
        return {**fallback, "note": "The AI linked a login to the wrong place ("
                + ", ".join(wrong[:3]) + "), so the built-in summary is shown instead."}
    return {"text": result["text"], "source": result["source"], "note": ""}


# ===========================================================================
# main
# ===========================================================================
def _plain(obj):
    """Sets -> sorted lists, so the report can be saved as JSON."""
    if isinstance(obj, dict):
        return {k: _plain(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_plain(v) for v in obj]
    if isinstance(obj, set):
        return sorted(_plain(v) for v in obj)
    return obj


def build_report(data: bytes, use_ai: bool = True) -> dict:
    x = extract(data)
    flows = x["flows"]
    devices = x["devices"] or sorted({f["client"] for f in flows})[:3]
    site_map, visits = websites(flows)
    tracker_list = trackers(site_map)
    insecure_info = insecure(x)
    threat_info = threats(x, site_map)
    random_info = random_domains(x, site_map)
    country_list = countries(flows)
    app_list = apps(flows, site_map)
    net = graph(flows, site_map, set(devices))

    for v in visits:
        s = site_map[v["site"]]
        v["flag"] = ("threat" if s.get("threat") else "random" if s.get("random") else
                     "tracker" if s.get("tracker") else
                     "insecure" if any("not encrypted" in p for p in s["protocols"]) else "")
        v["time"], v["duration"], v["data"] = clock(v["start"]), span_text(v["end"] - v["start"]), human_bytes(v["bytes"])
    sites = []
    for s in sorted(site_map.values(), key=lambda s: s["first"]):
        s["bytes"] = s["up"] + s["down"]
        s["data"], s["time"] = human_bytes(s["bytes"]), clock(s["first"])
        s["countries"] = sorted({geoip.country_name(geoip.country(ip)) for ip in s.pop("servers")})
        sites.append(s)
    for c in country_list:
        c["data"] = human_bytes(c["up"] + c["down"])
    for row in insecure_info["logins"] + x["http"]:
        row["time"] = clock(row["ts"])
    for m in threat_info["matches"]:
        m["time"] = clock(m["first"])
    for d in random_info["domains"]:
        d["time"] = clock(d["first"])
    for c in tracker_list:
        c["time"] = clock(c["first"])

    times = [f["first"] for f in flows] + [f["last"] for f in flows] + [d["ts"] for d in x["dns"]]
    start, end = (min(times), max(times)) if times else (0, 0)
    total = sum(f["up"] + f["down"] for f in flows)
    tracker_domains = sum(len(c["domains"]) for c in tracker_list)
    rep = {
        "summary": {"start": f"{day(start)} {clock(start)}" if start else "", "span": span_text(end - start),
                    "total_data": human_bytes(total), "connections": len(flows),
                    "sites_named": sum(1 for s in sites if s["named"]),
                    "sites_unnamed": sum(1 for s in sites if not s["named"]),
                    "tracker_domains": tracker_domains, "lookups": len(x["dns"])},
        "devices": devices,
        "sites": sites[:MAX_ROWS],
        "visits": visits[:MAX_ROWS],
        "pages": x["http"][:MAX_ROWS],
        "trackers": tracker_list,
        "insecure": insecure_info,
        "threats": threat_info,
        "random_domains": random_info,
        "countries": country_list,
        "apps": app_list,
        "graph": net,
        "stats": {**x["stats"], "geo_available": geoip.available()},
    }
    rep["cards"] = [
        {"id": "websites", "title": "Websites", "value": rep["summary"]["sites_named"],
         "text": f"named sites, {rep['summary']['total_data']} in total", "level": "info"},
        {"id": "trackers", "title": "Trackers", "value": len(tracker_list),
         "text": "tracking companies contacted", "level": "warn" if tracker_list else "ok"},
        {"id": "insecure", "title": "Unencrypted", "value": len(insecure_info["logins"]),
         "text": f"exposed login(s), {len(insecure_info['http_sites'])} site(s) without HTTPS",
         "level": "alert" if insecure_info["logins"] else "warn" if insecure_info["http_sites"] else "ok"},
        {"id": "threats", "title": "Blocklisted", "value": len(threat_info["matches"]),
         "text": "known-bad domains or IPs", "level": "alert" if threat_info["matches"] else "ok"},
        {"id": "random", "title": "Random-looking", "value": len(random_info["domains"]),
         "text": f"domain names, {random_info['failed_lookups']} failed lookups",
         "level": "alert" if random_info["domains"] else "ok"},
        {"id": "countries", "title": "Countries", "value": len([c for c in country_list if c["cc"]]),
         "text": "countries your data went to", "level": "info"},
    ]
    rep = _plain(rep)
    rep["ai"] = ai_summary(rep, use_ai)
    return rep
