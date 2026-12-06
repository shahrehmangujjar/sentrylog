"""
geoip.py
--------
IP address -> country, fully offline, from data/geo_ipv4.csv.gz
(ip-location-db "geo-whois-asn-country", CC0; source data CC BY 4.0 by the NRO).

The table is a sorted list of IPv4 ranges (start, end, country code). A lookup
is a binary search (bisect), so it is fast even with 300,000+ ranges.

Accuracy: country level only, and it says where the network is REGISTERED.
Big services (Google, Cloudflare) answer from servers near you, so their IPs
may say "United States" even when the server is in another country.
IPv6 addresses are reported as "Unknown" (IPv6 table not shipped, to keep the
project small).
"""
from __future__ import annotations

import gzip
import ipaddress
from bisect import bisect_right
from pathlib import Path

GEO_FILE = Path(__file__).resolve().parent / "data" / "geo_ipv4.csv.gz"

_starts: list = []
_ends: list = []
_codes: list = []
_loaded = False


def _load() -> None:
    global _loaded
    _loaded = True
    if not GEO_FILE.exists():
        return
    with gzip.open(GEO_FILE, "rt", encoding="ascii") as f:
        for line in f:
            start, end, code = line.rstrip("\n").split(",")
            _starts.append(int(start))
            _ends.append(int(end))
            _codes.append(code)


# Networks that are "yours" (home/office LAN). Written out explicitly because
# Python's is_private also counts documentation ranges such as 203.0.113.0/24.
LOCAL_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",   # private + carrier NAT
    "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32",
    "::1/128", "fc00::/7", "fe80::/10", "ff00::/8")]


# Documentation-only ranges (used in examples and sample files): no country.
EXAMPLE_NETS = [ipaddress.ip_network(n) for n in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]


def is_local(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in LOCAL_NETS if net.version == addr.version)


def available() -> bool:
    if not _loaded:
        _load()
    return bool(_starts)


def country(ip: str) -> str:
    """Two-letter country code, 'LOCAL' for private addresses, or '' if unknown."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ""
    if is_local(ip):
        return "LOCAL"
    if any(addr in net for net in EXAMPLE_NETS if net.version == addr.version):
        return ""
    if addr.version != 4 or not available():
        return ""
    n = int(addr)
    i = bisect_right(_starts, n) - 1
    if i >= 0 and n <= _ends[i]:
        return _codes[i]
    return ""


# Names for the codes we show. Anything missing falls back to the code itself.
COUNTRY_NAMES = {
    "AE": "United Arab Emirates", "AU": "Australia", "BD": "Bangladesh", "BR": "Brazil",
    "CA": "Canada", "CH": "Switzerland", "CN": "China", "DE": "Germany", "DK": "Denmark",
    "ES": "Spain", "FI": "Finland", "FR": "France", "GB": "United Kingdom", "HK": "Hong Kong",
    "ID": "Indonesia", "IE": "Ireland", "IN": "India", "IR": "Iran", "IT": "Italy",
    "JP": "Japan", "KR": "South Korea", "KZ": "Kazakhstan", "MY": "Malaysia", "NL": "Netherlands",
    "NO": "Norway", "OM": "Oman", "PK": "Pakistan", "PL": "Poland", "QA": "Qatar",
    "RU": "Russia", "SA": "Saudi Arabia", "SE": "Sweden", "SG": "Singapore", "TR": "Turkey",
    "TW": "Taiwan", "UA": "Ukraine", "US": "United States", "ZA": "South Africa",
    "LOCAL": "Your local network", "": "Unknown",
}


def country_name(code: str) -> str:
    return COUNTRY_NAMES.get(code, code)
