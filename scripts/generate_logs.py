"""
generate_logs.py
----------------
Purpose: generate fake UFW log files for testing.

  sample_logs/normal.log  -> normal traffic only (the detector should find nothing)
  sample_logs/attacks.log -> normal traffic + a full attack story (10 attacks)

How to run:  py scripts/generate_logs.py

Attack story (in time order):
 10:05 port scan -> 10:07 brute force -> 10:09 login succeeds (credential compromise)
 -> 10:12 lateral movement -> 10:15 C2 beaconing starts -> 10:30 data exfiltration
 -> 10:40 DNS tunneling -> 10:45 DoS -> 10:50 DDoS
"""

import sys as _sys
from pathlib import Path as _Path
ROOT = _Path(__file__).resolve().parent.parent      # the project folder
_sys.path.insert(0, str(ROOT))
import os
import random
from datetime import datetime, timedelta

HOST = "sentry-host"
SERVER = "192.168.1.5"                                   # the machine we are protecting
INTERNAL_HOSTS = [f"192.168.1.{i}" for i in range(10, 31)]
EXTERNAL_SITES = ["142.250.185.78", "151.101.1.69", "104.16.132.229", "13.107.42.14",
                  "157.240.22.35", "23.220.75.245", "52.84.150.11", "185.199.108.153"]
DNS_SERVER = "8.8.8.8"
ADMIN_IP = "82.165.20.4"
START = datetime(2026, 11, 14, 10, 0, 0)

# Attackers
SCANNER = "203.0.113.50"
BRUTE_IP = "198.51.100.23"
C2_IP = "91.214.124.19"
EXFIL_IP = "185.234.219.7"
TUNNEL_DNS = "45.77.65.211"
DOS_IP = "185.143.223.10"
TUNNEL_HOST = "192.168.1.20"


def _is_inside(ip):
    return ip.startswith("192.168.") or ip.startswith("10.")


def ufw_line(ts, action, src, dst, proto="TCP", sport=None, dport=None,
             length=60, syn=False, icmp_type=None):
    """Build one realistic-looking UFW log line."""
    stamp = f"{ts:%b} {ts.day:>2} {ts:%H:%M:%S}"
    uptime = (ts - START).total_seconds() + 5000
    if _is_inside(src):
        ifaces = "IN=eth1 OUT=eth0"
    else:
        ifaces = "IN=eth0 OUT="
    base = (f"{stamp} {HOST} kernel: [{uptime:11.6f}] [UFW {action}] {ifaces} "
            f"MAC=00:0c:29:aa:bb:cc SRC={src} DST={dst} LEN={length} TOS=0x00 PREC=0x00 "
            f"TTL={random.randint(48, 64)} ID={random.randint(1, 65000)} ")
    if proto == "ICMP":
        return base + f"PROTO=ICMP TYPE={icmp_type if icmp_type is not None else 8} CODE=0 ID=1 SEQ=1"
    tail = f"PROTO={proto} SPT={sport or random.randint(1024, 65000)} DPT={dport} "
    if proto == "TCP":
        tail += "WINDOW=64240 RES=0x00 " + ("SYN " if syn else "ACK ") + "URGP=0"
    else:
        tail += f"LEN={length}"
    return base + "DF " + tail


def rand_time(minutes=60):
    return START + timedelta(seconds=random.uniform(0, minutes * 60))


# ------------------------------------------------------------------ normal
def normal_traffic(lines):
    # 1) internal users browsing the internet
    for _ in range(250):
        t = rand_time()
        lines.append((t, ufw_line(
            t, "ALLOW", random.choice(INTERNAL_HOSTS), random.choice(EXTERNAL_SITES),
            "TCP", dport=random.choice([443] * 8 + [80] * 2),
            length=random.choice([60, 120, 400, 900, 1400]), syn=random.random() < 0.3)))
    # 2) DNS queries (small packets)
    for _ in range(90):
        t = rand_time()
        lines.append((t, ufw_line(t, "ALLOW", random.choice(INTERNAL_HOSTS[:6]), DNS_SERVER,
                                  "UDP", dport=53, length=random.randint(70, 90))))
    # 3) visitors from the internet reaching the server's website
    visitors = [f"{random.choice([45, 62, 77, 89, 101, 176, 212])}.{random.randint(1, 250)}."
                f"{random.randint(1, 250)}.{random.randint(1, 250)}" for _ in range(40)]
    for _ in range(80):
        t = rand_time()
        lines.append((t, ufw_line(t, "ALLOW", random.choice(visitors), SERVER, "TCP",
                                  dport=random.choice([80, 443]),
                                  length=random.randint(60, 1200), syn=True)))
    # 4) random internet background noise (a single BLOCK each)
    for _ in range(40):
        t = rand_time()
        ip = f"{random.randint(100, 220)}.{random.randint(1, 250)}.{random.randint(1, 250)}.{random.randint(1, 250)}"
        lines.append((t, ufw_line(t, "BLOCK", ip, SERVER, "TCP",
                                  dport=random.choice([23, 445, 8080, 3389, 1433, 5900]), syn=True)))
    # 5) the admin logs in over SSH once in a while
    for _ in range(6):
        t = rand_time()
        lines.append((t, ufw_line(t, "ALLOW", ADMIN_IP, SERVER, "TCP", dport=22, length=52)))
    # 6) a few pings
    for _ in range(5):
        t = rand_time()
        lines.append((t, ufw_line(t, "ALLOW", random.choice(INTERNAL_HOSTS), DNS_SERVER,
                                  "ICMP", icmp_type=8, length=84)))


# ----------------------------------------------------------------- attacks
def attack_story(lines):
    def at(h, m, s=0):
        return datetime(2026, 11, 14, h, m, s)

    # 1. Port scan: 10:05, one IP probes 25 different ports
    ports = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 1433, 2049,
             3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200, 27017]
    t = at(10, 5)
    for p in ports:
        t += timedelta(seconds=0.4)
        action = "ALLOW" if p in (80, 443) else "BLOCK"
        lines.append((t, ufw_line(t, action, SCANNER, SERVER, "TCP", dport=p, syn=True)))

    # 2. Brute force: 10:07, one IP tries SSH 30 times, one attempt every 2 seconds
    t = at(10, 7)
    for _ in range(30):
        lines.append((t, ufw_line(t, "BLOCK", BRUTE_IP, SERVER, "TCP", dport=22, syn=True)))
        t += timedelta(seconds=2)

    # 3. Credential compromise: 10:09, the same IP finally gets an ALLOW (login worked)
    t = at(10, 9, 10)
    for k in range(3):
        lines.append((t, ufw_line(t, "ALLOW", BRUTE_IP, SERVER, "TCP", dport=22, length=52)))
        t += timedelta(seconds=3)

    # 4. Lateral movement: 10:12, the compromised server reaches other internal machines
    t = at(10, 12)
    for host in INTERNAL_HOSTS[:7]:
        lines.append((t, ufw_line(t, "ALLOW", SERVER, host, "TCP", dport=445, syn=True)))
        t += timedelta(seconds=12)
    for host in INTERNAL_HOSTS[:2]:
        lines.append((t, ufw_line(t, "ALLOW", SERVER, host, "TCP", dport=3389, syn=True)))
        t += timedelta(seconds=10)

    # 5. C2 beaconing: from 10:15, the same external IP is contacted every 60 seconds (+-2)
    t = at(10, 15)
    for _ in range(20):
        lines.append((t, ufw_line(t, "ALLOW", SERVER, C2_IP, "TCP", dport=8443, length=120)))
        t += timedelta(seconds=60 + random.uniform(-2, 2))

    # 6. Data exfiltration: 10:30, 350 large packets sent to one external IP
    t = at(10, 30)
    for _ in range(350):
        lines.append((t, ufw_line(t, "ALLOW", SERVER, EXFIL_IP, "TCP", dport=443, length=1400)))
        t += timedelta(seconds=0.7)

    # 7. DNS tunneling: 10:40, 120 large DNS packets in about one minute
    t = at(10, 40)
    for _ in range(120):
        lines.append((t, ufw_line(t, "ALLOW", TUNNEL_HOST, TUNNEL_DNS, "UDP", dport=53,
                                  length=random.randint(180, 250))))
        t += timedelta(seconds=0.5)

    # 8. DoS (SYN flood): 10:45, 400 packets from one IP in about 8 seconds
    t = at(10, 45)
    for _ in range(400):
        lines.append((t, ufw_line(t, "BLOCK", DOS_IP, SERVER, "TCP", dport=80, syn=True)))
        t += timedelta(seconds=0.02)

    # 9. DDoS: 10:50, 60 different IPs, 5 packets each, within 20 seconds
    sources = set()
    while len(sources) < 60:
        sources.add(f"{random.randint(100, 220)}.{random.randint(1, 250)}."
                    f"{random.randint(1, 250)}.{random.randint(1, 250)}")
    for ip in sorted(sources):              # sorted: a set's order changes every run
        for _ in range(5):
            t = at(10, 50) + timedelta(seconds=random.uniform(0, 20))
            lines.append((t, ufw_line(t, "BLOCK", ip, SERVER, "TCP", dport=443, syn=True)))


def generate(path, attacks=True, seed=42):
    random.seed(seed)                       # same log every time, so tests are repeatable
    lines = []
    normal_traffic(lines)
    if attacks:
        attack_story(lines)
    lines.sort(key=lambda x: x[0])
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", newline="\n") as f:   # same file on Windows and Linux
        f.write("\n".join(l for _, l in lines) + "\n")
    return len(lines)


if __name__ == "__main__":
    n1 = generate(str(ROOT / "sample_logs" / "normal.log"), attacks=False)
    n2 = generate(str(ROOT / "sample_logs" / "attacks.log"), attacks=True)
    print(f"sample_logs/normal.log  : {n1} lines (normal traffic only)")
    print(f"sample_logs/attacks.log : {n2} lines (normal traffic + 10 attacks)")
