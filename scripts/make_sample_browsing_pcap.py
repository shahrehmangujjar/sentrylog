"""
make_sample_browsing_pcap.py
----------------------------
Creates sample_logs/sample_browsing.pcap: a FAKE 10-minute capture from a home
network, built to show every part of the traffic report. Nothing was really
sent: the packets are made up here. IP addresses were picked so the country map
has a few countries to show; they are not claims about who owns them.

What is inside:
  * Laptop 192.168.1.20 browsing with a Chrome-like browser:
      google.com, YouTube (over HTTP/3 QUIC), github.com, wikipedia.org,
      a Pakistani news site, plus the ad/analytics trackers those pages load
  * A plain-HTTP site (neverssl.com) and a fake shop login over plain HTTP
  * An FTP login (password sent in plain text)
  * A script on the laptop that looks up random-looking domains (most fail)
    and then connects to malware-c2.example (on the demo blocklist)
  * A phone 192.168.1.35 using an app (WhatsApp-like) in the background

Passwords in the sample are fake; the report masks them anyway.

Run:  py scripts/make_sample_browsing_pcap.py      (needs: pip install cryptography,
                                                only for the QUIC/YouTube part)
"""
import sys as _sys
from pathlib import Path as _Path
ROOT = _Path(__file__).resolve().parent.parent      # the project folder
_sys.path.insert(0, str(ROOT))
import os
import random
import struct
from datetime import datetime, timezone

from traffic_extract import QUIC_V1, quic_client_keys

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    HAVE_CRYPTO = True
except ImportError:
    HAVE_CRYPTO = False

random.seed(2026)
OUT = str(ROOT / "sample_logs" / "sample_browsing.pcap")
START = datetime(2026, 11, 17, 5, 0, 0, tzinfo=timezone.utc).timestamp()   # 10:00 in Pakistan
LAPTOP, PHONE, ROUTER = "192.168.1.20", "192.168.1.35", "192.168.1.1"
MSS = 1460

packets = []        # (time, frame bytes, original length)


# --------------------------------------------------------------------------- frames
def _ip(addr):
    return bytes(int(x) for x in addr.split("."))


def _frame(src, dst, proto, l4, declared_payload=None):
    """Ethernet + IPv4. declared_payload lets a big packet be stored cut short."""
    l4_len = declared_payload if declared_payload is not None else len(l4)
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + l4_len, random.getrandbits(16), 0x4000,
                     64, proto, 0, _ip(src), _ip(dst))
    return b"\x00\x11\x22\x33\x44\x55\xaa\xbb\xcc\xdd\xee\xff\x08\x00" + ip + l4, 14 + 20 + l4_len


def add(t, frame_and_len):
    frame, orig = frame_and_len           # big downloads are already stored short
    packets.append((t, frame, orig))


def tcp(src, sport, dst, dport, seq, ack, flags, data=b"", declared=None):
    hdr = struct.pack(">HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF,
                      5 << 4, flags, 64240, 0, 0)
    return _frame(src, dst, 6, hdr + data, None if declared is None else 20 + declared)


def udp(src, sport, dst, dport, data=b"", declared=None):
    size = len(data) if declared is None else declared
    return _frame(src, dst, 17, struct.pack(">HHHH", sport, dport, 8 + size, 0) + data,
                  None if declared is None else 8 + declared)


SYN, SYNACK, ACK, PSHACK, FINACK = 0x02, 0x12, 0x10, 0x18, 0x11


def tcp_session(t, client, server, sport, requests, down_bytes, duplicate_first=False):
    """Handshake, client data (split at MSS), a download, close. Returns end time."""
    cport = random.randint(49152, 65000)
    cseq, sseq = random.getrandbits(32), random.getrandbits(32)
    add(t, tcp(client, cport, server, sport, cseq, 0, SYN)); t += 0.03
    add(t, tcp(server, sport, client, cport, sseq, cseq + 1, SYNACK)); t += 0.03
    cseq += 1
    sseq += 1
    add(t, tcp(client, cport, server, sport, cseq, sseq, ACK)); t += 0.001
    for data in requests:
        for i in range(0, len(data), MSS):
            piece = data[i:i + MSS]
            add(t, tcp(client, cport, server, sport, cseq, sseq, PSHACK, piece))
            if duplicate_first and i == 0:
                add(t + 0.2, tcp(client, cport, server, sport, cseq, sseq, PSHACK, piece))  # retransmission
            cseq += len(piece)
            t += 0.002
        t += 0.05
        sent = 0
        while sent < down_bytes:
            size = min(1400, down_bytes - sent)
            add(t, tcp(server, sport, client, cport, sseq, cseq, ACK, bytes(min(size, 40)), declared=size))
            sseq += size
            sent += size
            t += 0.0008
        down_bytes = 1200                     # later requests get small replies
    add(t, tcp(client, cport, server, sport, cseq, sseq, FINACK)); t += 0.02
    add(t, tcp(server, sport, client, cport, sseq, cseq + 1, FINACK))
    return t


# --------------------------------------------------------------------------- DNS
def dns_name(name):
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"


def dns_exchange(t, client, name, ip=None):
    qid, port = random.getrandbits(16), random.randint(49152, 65000)
    question = dns_name(name) + struct.pack(">HH", 1, 1)
    add(t, udp(client, port, ROUTER, 53, struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + question))
    if ip is None:                                            # NXDOMAIN: name does not exist
        resp = struct.pack(">HHHHHH", qid, 0x8183, 1, 0, 0, 0) + question
    else:
        resp = (struct.pack(">HHHHHH", qid, 0x8180, 1, 1, 0, 0) + question +
                b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 300, 4) + _ip(ip))
    add(t + 0.02, udp(ROUTER, 53, client, port, resp))
    return t + 0.03


# --------------------------------------------------------------------------- TLS hellos
GREASE = [0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A]


def _ext(etype, body):
    return struct.pack(">HH", etype, len(body)) + body


def _u16list(values, len_bytes=2):
    raw = b"".join(struct.pack(">H", v) for v in values)
    return (struct.pack(">H", len(raw)) if len_bytes == 2 else bytes([len(raw)])) + raw


def client_hello(sni, style):
    """style: 'chrome' (GREASE, big post-quantum key share), 'script'
    (Python-like) or 'app' (mobile app library)."""
    alpn_list = {"chrome": ["h2", "http/1.1"], "script": ["http/1.1"], "app": ["h2"]}[style]
    alpn = b"".join(bytes([len(a)]) + a.encode() for a in alpn_list)
    sni_body = struct.pack(">HBH", len(sni) + 3, 0, len(sni)) + sni.encode()
    sigs = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601]
    if style == "chrome":
        g = random.sample(GREASE, 4)
        ciphers = [g[0], 0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8,
                   0xC013, 0xC014, 0x009C, 0x009D, 0x002F, 0x0035]
        key_share = (struct.pack(">HH", g[1], 1) + b"\x00" +
                     struct.pack(">HH", 0x11EC, 1216) + random.randbytes(1216) +
                     struct.pack(">HH", 0x001D, 32) + random.randbytes(32))
        exts = [
            _ext(g[2], b""), _ext(0x0000, sni_body), _ext(0x0017, b""), _ext(0xFF01, b"\x00"),
            _ext(0x000A, _u16list([g[1], 0x11EC, 0x001D, 0x0017, 0x0018])), _ext(0x000B, b"\x01\x00"),
            _ext(0x0023, b""), _ext(0x0010, struct.pack(">H", len(alpn)) + alpn),
            _ext(0x0005, b"\x01\x00\x00\x00\x00"), _ext(0x000D, _u16list(sigs)), _ext(0x0012, b""),
            _ext(0x0033, struct.pack(">H", len(key_share)) + key_share), _ext(0x002D, b"\x01\x01"),
            _ext(0x002B, _u16list([g[3], 0x0304, 0x0303], 1)), _ext(0x001B, b"\x02\x00\x02"),
            _ext(0x44CD, b"\x00\x03\x02h2"), _ext(g[3], b"\x00"),
        ]
    elif style == "script":
        ciphers = [0x1302, 0x1303, 0x1301, 0xC02C, 0xC030, 0xC02B, 0xC02F, 0xCCA9, 0xCCA8,
                   0x009F, 0x009E, 0xCCAA, 0xC0AF, 0xC0AD, 0xC0AE, 0xC0AC, 0xC024, 0xC028]
        key_share = struct.pack(">HH", 0x001D, 32) + random.randbytes(32)
        exts = [
            _ext(0x0000, sni_body), _ext(0x000B, b"\x03\x00\x01\x02"),
            _ext(0x000A, _u16list([0x001D, 0x0017, 0x001E, 0x0019, 0x0018])), _ext(0x0023, b""),
            _ext(0x0010, struct.pack(">H", len(alpn)) + alpn), _ext(0x0016, b""), _ext(0x0017, b""),
            _ext(0x000D, _u16list(sigs)), _ext(0x002B, _u16list([0x0304, 0x0303], 1)),
            _ext(0x002D, b"\x01\x01"), _ext(0x0033, struct.pack(">H", len(key_share)) + key_share),
        ]
    else:
        ciphers = [0x1301, 0x1302, 0x1303, 0xC02B, 0xC02C, 0xCCA9, 0xC02F, 0xC030, 0xCCA8]
        key_share = struct.pack(">HH", 0x001D, 32) + random.randbytes(32)
        exts = [
            _ext(0x0000, sni_body), _ext(0x0017, b""), _ext(0xFF01, b"\x00"),
            _ext(0x000A, _u16list([0x001D, 0x0017, 0x0018])), _ext(0x000B, b"\x01\x00"),
            _ext(0x0010, struct.pack(">H", len(alpn)) + alpn), _ext(0x000D, _u16list(sigs)),
            _ext(0x0033, struct.pack(">H", len(key_share)) + key_share),
            _ext(0x002B, _u16list([0x0304, 0x0303], 1)), _ext(0x002D, b"\x01\x01"),
        ]
    ext_bytes = b"".join(exts)
    body = (b"\x03\x03" + random.randbytes(32) + b"\x20" + random.randbytes(32) + _u16list(ciphers) +
            b"\x01\x00" + struct.pack(">H", len(ext_bytes)) + ext_bytes)
    return b"\x01" + len(body).to_bytes(3, "big") + body          # handshake message


def tls_record(handshake):
    return b"\x16\x03\x01" + struct.pack(">H", len(handshake)) + handshake


def https_visit(t, client, name, ip, down, style="chrome", dup=False):
    t = dns_exchange(t, client, name, ip)
    return tcp_session(t, client, ip, 443, [tls_record(client_hello(name, style))], down, dup)


# --------------------------------------------------------------------------- QUIC
def _varint2(v):
    return struct.pack(">H", 0x4000 | v)


def quic_initial(dcid, scid, handshake):
    """One encrypted client Initial carrying the ClientHello in two CRYPTO
    frames, second half first (real browsers shuffle them too)."""
    key, iv, hp = quic_client_keys(dcid)
    mid = len(handshake) // 2
    frames = (b"\x06" + _varint2(mid) + _varint2(len(handshake) - mid) + handshake[mid:] +
              b"\x06" + b"\x00" + _varint2(mid) + handshake[:mid])
    pn, pn_len = b"\x00\x00", 2
    head = (bytes([0xC0 | (pn_len - 1)]) + QUIC_V1 + bytes([len(dcid)]) + dcid +
            bytes([len(scid)]) + scid + b"\x00")
    pad = max(0, 1200 - (len(head) + 2 + pn_len + len(frames) + 16))
    payload = frames + bytes(pad)
    head += _varint2(pn_len + len(payload) + 16) + pn
    nonce = bytes(a ^ b for a, b in zip(iv, (0).to_bytes(12, "big")))
    packet = bytearray(head + AESGCM(key).encrypt(nonce, payload, head))
    pn_off = len(head) - pn_len
    enc = Cipher(algorithms.AES(hp), modes.ECB()).encryptor()
    mask = enc.update(bytes(packet[pn_off + 4:pn_off + 20])) + enc.finalize()
    packet[0] ^= mask[0] & 0x0F
    for i in range(pn_len):
        packet[pn_off + i] ^= mask[1 + i]
    return bytes(packet)


def quic_visit(t, client, name, ip, down):
    t = dns_exchange(t, client, name, ip)
    port = random.randint(49152, 65000)
    if HAVE_CRYPTO:
        hello = client_hello(name, "chrome")
        add(t, udp(client, port, ip, 443, quic_initial(random.randbytes(8), random.randbytes(8), hello)))
    else:
        add(t, udp(client, port, ip, 443, b"\xc3" + QUIC_V1 + bytes(1195)))
    t += 0.04
    sent = 0
    while sent < down:
        size = min(1250, down - sent)
        add(t, udp(ip, 443, client, port, b"\x40" + bytes(39), declared=size))
        sent += size
        t += 0.0006
        if sent % (1250 * 20) == 0:
            add(t, udp(client, port, ip, 443, b"\x40" + bytes(39), declared=60))
    return t


# --------------------------------------------------------------------------- the story
def build():
    t = START
    # 10:00 Google search, with Google's own analytics/ads
    t = https_visit(t, LAPTOP, "www.google.com", "142.250.181.228", 90_000)
    t = https_visit(t + 1, LAPTOP, "www.googletagmanager.com", "142.250.181.232", 40_000)
    t = https_visit(t + 1, LAPTOP, "www.google-analytics.com", "142.250.181.206", 3_000)

    # 10:01 YouTube over HTTP/3 (QUIC), with the video from a local cache in Pakistan
    t = quic_visit(START + 60, LAPTOP, "www.youtube.com", "142.250.181.238", 400_000)
    t = quic_visit(t + 0.5, LAPTOP, "rr3---sn-4g5e6nzz.googlevideo.com", "39.40.12.15", 2_500_000)
    t = https_visit(t + 1, LAPTOP, "securepubads.g.doubleclick.net", "142.250.181.226", 20_000)

    # 10:04 GitHub and Wikipedia (one GitHub packet is sent twice, like a real retransmission)
    t = https_visit(START + 240, LAPTOP, "github.com", "140.82.121.4", 600_000, dup=True)
    t = https_visit(t + 1, LAPTOP, "avatars.githubusercontent.com", "185.199.108.133", 150_000)
    t = https_visit(t + 20, LAPTOP, "en.wikipedia.org", "185.15.59.224", 300_000)

    # 10:05 A news site, which loads Facebook and Hotjar tracking
    t = https_visit(START + 300, LAPTOP, "www.dawn.com", "104.18.32.47", 450_000)
    t = https_visit(t + 0.5, LAPTOP, "connect.facebook.net", "31.13.70.36", 60_000)
    t = https_visit(t + 0.5, LAPTOP, "static.hotjar.com", "18.66.122.10", 30_000)
    t = https_visit(t + 0.5, LAPTOP, "sb.scorecardresearch.com", "18.66.122.30", 2_000)

    # 10:06 Plain-HTTP site, then a login on a shop that has no HTTPS
    t = dns_exchange(START + 360, LAPTOP, "neverssl.com", "34.223.124.45")
    t = tcp_session(t, LAPTOP, "34.223.124.45", 80, [
        b"GET / HTTP/1.1\r\nHost: neverssl.com\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0) Chrome/131\r\n\r\n",
        b"GET /online/ HTTP/1.1\r\nHost: neverssl.com\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0) Chrome/131\r\n\r\n",
    ], 4_000)
    t = dns_exchange(t + 5, LAPTOP, "demo-shop.example", "198.51.100.80")
    form = b"username=ali.khan&password=Summer2026%21&remember=on"
    t = tcp_session(t, LAPTOP, "198.51.100.80", 80, [
        b"GET /login HTTP/1.1\r\nHost: demo-shop.example\r\nUser-Agent: Mozilla/5.0 Chrome/131\r\n\r\n",
        b"POST /login HTTP/1.1\r\nHost: demo-shop.example\r\nUser-Agent: Mozilla/5.0 Chrome/131\r\n"
        b"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: " +
        str(len(form)).encode() + b"\r\n\r\n" + form,
    ], 8_000)

    # 10:07 FTP upload with a plain-text password
    t = tcp_session(START + 420, LAPTOP, "198.51.100.21", 21, [
        b"USER student\r\n", b"PASS hunter2\r\n", b"TYPE I\r\n", b"PASV\r\n"], 300)

    # 10:08 A script on the laptop: random-looking lookups (most fail), then a
    #       connection to a blocklisted server, repeated every 30 seconds
    t = START + 480
    for name in ("xk3j9q2lmfzt.com", "qzrtplkjhwvb.net", "a8f3k2j9d0s1.com", "wpzqxlrmnbvc.biz",
                 "j4h8k2m9x7q1.org", "zzkqprtvwmxl.com", "p0o9i8u7y6t5r.info"):
        t = dns_exchange(t + 0.4, LAPTOP, name)
    for i in range(4):
        t = https_visit(START + 500 + i * 30, LAPTOP, "malware-c2.example", "203.0.113.66", 1_500, style="script")

    # all the time: a phone with a messaging app in the background
    for i in range(5):
        https_visit(START + 30 + i * 110, PHONE, "g.whatsapp.net", "157.240.227.60", 6_000, style="app")
    https_visit(START + 200, PHONE, "graph.instagram.com", "157.240.227.174", 80_000, style="app")
    return sorted(packets, key=lambda p: p[0])


def write_pcap(path, pkts):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for ts, data, orig in pkts:
            sec = int(ts)
            f.write(struct.pack("<IIII", sec, int((ts - sec) * 1e6), len(data), orig) + data)


if __name__ == "__main__":
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    pkts = build()
    write_pcap(OUT, pkts)
    print(f"{OUT}: {len(pkts)} packets, {os.path.getsize(OUT) / 1e6:.2f} MB"
          + ("" if HAVE_CRYPTO else " (no QUIC hello: pip install cryptography)"))
