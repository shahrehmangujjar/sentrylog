"""
block_rules.py
--------------
Builds copy-ready commands that block one IP address, for Linux (ufw and
iptables) and Windows (netsh). Used by the website-attack page and the
traffic report.

Commands are only DISPLAYED, never run. The IP is re-checked with the
ipaddress module first, because the text ends up in a shell command that
someone will paste.

direction "in"  = stop that address reaching you (an attacker hitting your server)
direction "out" = stop your computer reaching that address (malware calling home)
"""
from __future__ import annotations

import ipaddress

from geoip import is_local


def block_commands(ip: str, direction: str = "in", caution: str = "") -> dict | None:
    """Return {"ip", "ufw", "iptables", "windows", "caution"} or None if ip is not a real IP."""
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return None
    ip = str(addr)
    iptables = "ip6tables" if addr.version == 6 else "iptables"
    if direction == "out":
        ufw = f"sudo ufw deny out to {ip}"
        ipt = f"sudo {iptables} -A OUTPUT -d {ip} -j DROP"
        win = f'netsh advfirewall firewall add rule name="SentryLog block {ip}" dir=out action=block remoteip={ip}'
    else:
        ufw = f"sudo ufw deny from {ip}"
        ipt = f"sudo {iptables} -A INPUT -s {ip} -j DROP"
        win = f'netsh advfirewall firewall add rule name="SentryLog block {ip}" dir=in action=block remoteip={ip}'
    notes = [caution] if caution else []
    if is_local(ip):
        notes.append(f"{ip} is on your own network. Make sure it is not one of your own "
                     "devices or your router before blocking it.")
    return {"ip": ip, "ufw": ufw, "iptables": ipt, "windows": win, "caution": " ".join(notes)}
