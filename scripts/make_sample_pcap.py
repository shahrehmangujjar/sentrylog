"""
make_sample_pcap.py
-------------------
Purpose: create SAMPLE Wireshark capture files, so you can test the Wireshark
feature without installing or using Wireshark. Uses only the standard library.

It writes two files into sample_logs/ (same traffic, two formats):
    sample_capture.pcap     classic pcap
    sample_capture.pcapng   pcapng (Wireshark's default format)

The traffic is fake (documentation IP ranges). It contains:
    * normal traffic: visitors, staff browsing, DNS, pings
    * a port scan            203.0.113.50   -> server (40 ports)
    * an SSH brute force     198.51.100.23  -> server port 22 (45 tries)
    * a SYN flood            185.143.223.10 -> server port 80 (450 SYNs in 9 s)
    * DNS tunneling          192.168.1.21   -> 45.77.65.211 port 53
    * a ~1 MB upload         server         -> 185.234.219.7 (700 big packets).
                             Flagged as exfiltration before v6.3; below the 20 MB
                             capture limit now, because normal PCs upload this much.
    * harmless look-alikes   (a visitor touching 6 ports)
    * damaged / unusable packets (ARP, IPv6, cut-off, GRE) to test skipping

Run:  py scripts/make_sample_pcap.py
The same seed always gives the same files.
"""
import sys as _sys
from pathlib import Path as _Path
ROOT = _Path(__file__).resolve().parent.parent      # the project folder
_sys.path.insert(0, str(ROOT))
import os
import random
import struct
from datetime import datetime, timezone

OUT = str(ROOT / "sample_logs")
SERVER = "192.168.1.5"
DNS_SERVER = "192.168.1.1"
BASE = datetime(2026, 11, 14, 10, 0, 0, tzinfo=timezone.utc).timestamp()


# ---------------------------------------------------------------------------
# Building one packet (Ethernet + IPv4 + TCP/UDP/ICMP). Checksums are left 0:
# Wireshark does not need them for reading and this reader ignores them.
# ---------------------------------------------------------------------------
def _ip(addr):
    return bytes(int(x) for x in addr.split("."))


def _ipv4(src, dst, proto, payload, frag=0):
    header = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), random.randint(0, 65535),
                         frag, 64, proto, 0, _ip(src), _ip(dst))
    return header + payload


def _eth(ip_packet, ethertype=0x0800):
    return b"\x00\x11\x22\x33\x44\x55" + b"\xaa\xbb\xcc\xdd\xee\xff" + struct.pack(">H", ethertype) + ip_packet


def tcp(src, sport, dst, dport, flags, data_len=0):
    segment = struct.pack(">HHIIBBHHH", sport, dport, random.getrandbits(32), 0,
                          5 << 4, flags, 64240, 0, 0) + bytes(data_len)
    return _eth(_ipv4(src, dst, 6, segment))


def udp(src, sport, dst, dport, data_len=20):
    datagram = struct.pack(">HHHH", sport, dport, 8 + data_len, 0) + bytes(data_len)
    return _eth(_ipv4(src, dst, 17, datagram))


def icmp(src, dst, icmp_type):
    return _eth(_ipv4(src, dst, 1, struct.pack(">BBHHH", icmp_type, 0, 0, 1, 1) + bytes(48)))


SYN, SYNACK, ACK, RSTACK, RST, PSHACK, FINACK = 0x02, 0x12, 0x10, 0x14, 0x04, 0x18, 0x11


def handshake(packets, t, client, cport, server, sport, data=(300, 1200)):
    """A full connection: handshake, a request, a reply, close."""
    packets.append((t, tcp(client, cport, server, sport, SYN)))
    packets.append((t + .02, tcp(server, sport, client, cport, SYNACK)))
    packets.append((t + .04, tcp(client, cport, server, sport, ACK)))
    packets.append((t + .06, tcp(client, cport, server, sport, PSHACK, data[0])))
    packets.append((t + .10, tcp(server, sport, client, cport, PSHACK, data[1])))
    packets.append((t + .14, tcp(client, cport, server, sport, FINACK)))


# ---------------------------------------------------------------------------
# The traffic story
# ---------------------------------------------------------------------------
def build_packets():
    random.seed(2026)
    p = []
    # ---- normal traffic -----------------------------------------------------
    for _ in range(30):                                    # visitors to our website
        visitor = f"{random.choice([45, 62, 77, 89, 101, 176])}.{random.randint(1, 250)}.{random.randint(1, 250)}.{random.randint(1, 250)}"
        handshake(p, BASE + random.uniform(0, 600), visitor, random.randint(20000, 60000), SERVER, random.choice([80, 443]))
    for _ in range(40):                                    # staff browsing the web
        handshake(p, BASE + random.uniform(0, 600), f"192.168.1.{random.randint(10, 30)}",
                  random.randint(20000, 60000), random.choice(["93.184.216.34", "142.250.74.14", "151.101.1.69"]), 443)
    for _ in range(40):                                    # DNS lookups + answers
        t, c = BASE + random.uniform(0, 600), f"192.168.1.{random.randint(10, 20)}"
        port = random.randint(20000, 60000)
        p.append((t, udp(c, port, DNS_SERVER, 53, 30)))
        p.append((t + .02, udp(DNS_SERVER, 53, c, port, 60)))
    for k in range(5):                                     # pings (request + reply)
        t = BASE + 30 + k * 60
        p.append((t, icmp("192.168.1.12", DNS_SERVER, 8)))
        p.append((t + .01, icmp(DNS_SERVER, "192.168.1.12", 0)))

    # ---- 1. port scan: 203.0.113.50, 40 ports, 0.4 s apart ------------------
    ports = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 161, 389, 443, 445,
             514, 587, 631, 873, 993, 995, 1080, 1433, 1521, 2049, 2375, 3000, 3306,
             3389, 4444, 5432, 5601, 5900, 5985, 6379, 8000, 8080, 8443, 9200, 27017]
    t = BASE + 120
    for port in ports:
        cport = random.randint(30000, 60000)
        p.append((t, tcp("203.0.113.50", cport, SERVER, port, SYN)))
        if port in (22, 80, 443):                          # open port answers, scanner resets
            p.append((t + .01, tcp(SERVER, port, "203.0.113.50", cport, SYNACK)))
            p.append((t + .02, tcp("203.0.113.50", cport, SERVER, port, RST)))
        else:                                              # closed port: reset
            p.append((t + .01, tcp(SERVER, port, "203.0.113.50", cport, RSTACK)))
        t += .4

    # ---- 2. SSH brute force: 198.51.100.23, 45 tries, dropped (no reply) ----
    t = BASE + 180
    for _ in range(45):
        p.append((t, tcp("198.51.100.23", random.randint(30000, 60000), SERVER, 22, SYN)))
        t += random.uniform(1, 3)

    # ---- 3. SYN flood: 185.143.223.10, 450 SYNs in about 9 seconds ----------
    t = BASE + 300
    for _ in range(450):
        p.append((t, tcp("185.143.223.10", random.randint(1024, 65000), SERVER, 80, SYN)))
        t += .02

    # ---- 4. DNS tunneling: 192.168.1.21 -> 45.77.65.211:53, big queries -----
    t = BASE + 360
    for _ in range(150):
        port = random.randint(30000, 60000)
        p.append((t, udp("192.168.1.21", port, "45.77.65.211", 53, random.randint(150, 230))))
        p.append((t + .05, udp("45.77.65.211", 53, "192.168.1.21", port, 60)))
        t += .4

    # ---- 5. data exfiltration: server -> 185.234.219.7, 700 x 1400 bytes ----
    t = BASE + 420
    cport = 40123
    p.append((t, tcp(SERVER, cport, "185.234.219.7", 443, SYN)))
    p.append((t + .02, tcp("185.234.219.7", 443, SERVER, cport, SYNACK)))
    p.append((t + .04, tcp(SERVER, cport, "185.234.219.7", 443, ACK)))
    t += .1
    for _ in range(700):
        p.append((t, tcp(SERVER, cport, "185.234.219.7", 443, PSHACK, 1360)))   # 1400 bytes in all
        t += .6

    # ---- harmless look-alike: a visitor touching only 6 ports ---------------
    t = BASE + 500
    for port in (21, 22, 80, 443, 8080, 3306):
        cport = random.randint(30000, 60000)
        p.append((t, tcp("192.0.2.200", cport, SERVER, port, SYN)))
        p.append((t + .01, tcp(SERVER, port, "192.0.2.200", cport, RSTACK)))
        t += 3

    # ---- damaged / unusable packets (must be skipped, never crash) ----------
    for k in range(3):
        p.append((BASE + 40 + k, _eth(bytes(28), 0x0806)))                       # ARP
        p.append((BASE + 41 + k, _eth(bytes(40), 0x86DD)))                       # IPv6
    for k in range(2):
        p.append((BASE + 50 + k, _eth(bytes(10))))                               # cut-off IP header
    p.append((BASE + 52, _eth(_ipv4("10.0.0.1", "10.0.0.2", 47, bytes(24)))))    # GRE, not TCP/UDP/ICMP
    p.append((BASE + 53, _eth(_ipv4("10.0.0.1", "10.0.0.2", 17, bytes(16), frag=100))))   # a later fragment

    p.sort(key=lambda item: item[0])
    return p


# ---------------------------------------------------------------------------
# Writing the two file formats
# ---------------------------------------------------------------------------
def to_pcap_bytes(packets, endian="<"):
    """Classic pcap. endian '<' or '>' (both exist in the wild)."""
    out = struct.pack(endian + "IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for ts, data in packets:
        sec = int(ts)
        out += struct.pack(endian + "IIII", sec, int((ts - sec) * 1e6), len(data), len(data)) + data
    return out


def _block(block_type, body):
    pad = (-len(body)) % 4
    total = 12 + len(body) + pad
    return struct.pack("<II", block_type, total) + body + bytes(pad) + struct.pack("<I", total)


def to_pcapng_bytes(packets):
    """pcapng: Section Header, Interface Description (microsecond clock), then
    one Enhanced Packet Block per packet."""
    out = _block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    options = struct.pack("<HH", 9, 1) + bytes([6, 0, 0, 0]) + struct.pack("<HH", 0, 0)   # if_tsresol = 10^-6
    out += _block(1, struct.pack("<HHI", 1, 0, 65535) + options)
    for ts, data in packets:
        micro = int(ts * 1e6)
        out += _block(6, struct.pack("<IIIII", 0, micro >> 32, micro & 0xFFFFFFFF, len(data), len(data)) + data)
    return out


if __name__ == "__main__":
    os.makedirs(OUT, exist_ok=True)
    packets = build_packets()
    for name, blob in (("sample_capture.pcap", to_pcap_bytes(packets)),
                       ("sample_capture.pcapng", to_pcapng_bytes(packets))):
        path = os.path.join(OUT, name)
        with open(path, "wb") as f:
            f.write(blob)
        print(f"{path}: {len(packets)} packets, {len(blob) / 1e6:.2f} MB")
