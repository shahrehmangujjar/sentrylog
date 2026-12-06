"""Generate a deterministic demo UFW log plus a labels file for precision/recall checks.

Uses documentation-only address ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24),
so no real hosts are involved.
"""
import sys as _sys
from pathlib import Path as _Path
ROOT = _Path(__file__).resolve().parent.parent      # the project folder
_sys.path.insert(0, str(ROOT))
import json
import random
from datetime import datetime, timedelta
from pathlib import Path

random.seed(13)
OUT = ROOT / "sample_logs"
OUT.mkdir(exist_ok=True)
START = datetime(2026, 11, 13, 2, 0, 0)
events = []  # (datetime, src, dport, action)


def add(ts, src, dport, action="BLOCK"):
    events.append((ts, src, dport, action))


# Background noise: scattered single hits from many addresses.
noise_ports = [23, 80, 443, 8080, 3306, 5900, 21, 25, 53, 8443, 1433, 5060]
for _ in range(150):
    ip = f"203.0.113.{random.randint(100, 250)}" if random.random() < 0.5 else f"198.51.100.{random.randint(20, 120)}"
    add(START + timedelta(seconds=random.randint(0, 6000)), ip, random.choice(noise_ports))

# Allowed traffic from inside the network.
for _ in range(25):
    add(START + timedelta(seconds=random.randint(0, 6000)), f"192.168.1.{random.randint(10, 40)}", random.choice([22, 443]), "ALLOW")

# Benign near-miss: noisy but below every threshold (should NOT be flagged).
for i in range(5):
    add(START + timedelta(seconds=1900 + i * 110), "192.0.2.200", 443)

# Brute force 1: SSH password guessing.
t = START + timedelta(minutes=14)
for _ in range(46):
    add(t, "203.0.113.45", 22)
    t += timedelta(seconds=random.randint(4, 12))

# Brute force 2: RDP guessing, slower.
t = START + timedelta(minutes=51)
for _ in range(28):
    add(t, "198.51.100.7", 3389)
    t += timedelta(seconds=random.randint(10, 25))

# Port scan 1: sequential sweep of ports 20-119.
t = START + timedelta(minutes=33, seconds=10)
for port in range(20, 120):
    add(t, "192.0.2.88", port)
    t += timedelta(seconds=random.choice([0, 1, 1, 1, 2]))

# Port scan 2: random high ports.
t = START + timedelta(minutes=72)
for port in random.sample(range(1000, 9000), 40):
    add(t, "198.51.100.200", port)
    t += timedelta(seconds=random.randint(2, 4))

events.sort(key=lambda e: e[0])
lines = []
for ts, src, dport, action in events:
    uptime = 8000 + (ts - START).total_seconds() + random.random()
    lines.append(
        f"{ts.strftime('%b %d %H:%M:%S')} srv01 kernel: [{uptime:11.6f}] [UFW {action}] "
        f"IN=eth0 OUT= MAC=de:ad:be:ef:00:01:aa:bb:cc:dd:ee:ff:08:00 SRC={src} DST=10.0.0.5 "
        f"LEN=60 TOS=0x00 PREC=0x00 TTL={random.randint(40, 64)} ID={random.randint(1000, 65000)} DF "
        f"PROTO=TCP SPT={random.randint(1024, 65000)} DPT={dport} WINDOW=64240 RES=0x00 SYN URGP=0"
    )

(OUT / "sample_ufw.log").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
(OUT / "sample_ufw.labels.json").write_text(newline="\n", data=json.dumps({
    "attackers": {
        "203.0.113.45": "brute_force",
        "198.51.100.7": "brute_force",
        "192.0.2.88": "port_scan",
        "198.51.100.200": "port_scan",
    },
    "benign_near_miss": ["192.0.2.200"],
}, indent=2) + "\n", encoding="utf-8")
print(f"wrote {len(lines)} lines to {OUT / 'sample_ufw.log'}")
