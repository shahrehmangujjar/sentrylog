"""
generate_test_log.py
Creates a fake UFW log (sample_ufw.log) plus the answer key (labels.json).
Run:  py scripts/generate_test_log.py
Output files are saved in the same folder as this script.
"""
import sys as _sys
from pathlib import Path as _Path
ROOT = _Path(__file__).resolve().parent.parent      # the project folder
_sys.path.insert(0, str(ROOT))
import json
import os
import random
from datetime import datetime, timedelta

random.seed(42)  # same output every run

HERE = os.path.dirname(os.path.abspath(__file__))
HOST_IP = "192.168.1.10"
START = datetime(2026, 11, 12, 10, 0, 0)

lines = []  # list of (datetime, text)


def add(ts, src, proto, dpt):
    spt = random.randint(40000, 65000)
    text = (
        f"{ts.strftime('%b %d %H:%M:%S')} myhost kernel: [UFW BLOCK] IN=eth0 "
        f"SRC={src} DST={HOST_IP} PROTO={proto} SPT={spt} DPT={dpt}"
    )
    lines.append((ts, text))


# 1) Normal noise: many different IPs, only 1-2 hits each
normal_ips = [f"198.51.100.{i}" for i in range(10, 70)]
for ip in normal_ips:
    for _ in range(random.randint(1, 2)):
        ts = START + timedelta(seconds=random.randint(0, 3600))
        add(ts, ip, random.choice(["TCP", "UDP"]), random.choice([80, 443, 123, 53, 8080]))

# 2) Brute-force: same IP, same port 22, many hits in a short time
brute_ips = ["203.0.113.5", "203.0.113.44"]
for ip in brute_ips:
    t = START + timedelta(minutes=random.randint(10, 40))
    for _ in range(40):
        t += timedelta(seconds=random.randint(1, 3))
        add(t, ip, "TCP", 22)

# 3) Port scan: same IP, many different ports, very fast
scan_ips = ["192.0.2.99", "192.0.2.150"]
for ip in scan_ips:
    t = START + timedelta(minutes=random.randint(20, 50))
    for port in random.sample(range(1, 1025), 30):
        t += timedelta(seconds=random.choice([0, 0, 1]))
        add(t, ip, "TCP", port)

# Write log sorted by time
lines.sort(key=lambda x: x[0])
with open(os.path.join(HERE, "sample_ufw.log"), "w") as f:
    for _, text in lines:
        f.write(text + "\n")

# Write the answer key (used later for precision/recall)
labels = {
    "brute_force": brute_ips,
    "port_scan": scan_ips,
    "normal": normal_ips,
}
with open(os.path.join(HERE, "labels.json"), "w") as f:
    json.dump(labels, f, indent=2)

print(f"Wrote {len(lines)} log lines to sample_ufw.log")
print("Wrote answer key to labels.json")
