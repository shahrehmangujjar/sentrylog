"""
traffic_extract.py
------------------
Reads WHAT a Wireshark capture contains, not just who talked to whom.

capture_parser.py (the attack-detection side) keeps only addresses and ports.
This module looks a little deeper, but only at the parts of traffic that are
NOT encrypted anyway:

  * DNS lookups          "what is the IP of youtube.com?"  (+ the answers)
  * TLS ClientHello      the site name (SNI) every HTTPS connection sends in
                         the clear, plus a fingerprint of the app (JA4)
  * QUIC Initial         the same ClientHello for HTTP/3 (Chrome uses this for
                         Google/YouTube). Its "encryption" uses a public key
                         anyone can compute, so it can be read. Needs the
                         optional 'cryptography' package; without it QUIC
                         connections are still counted, just without a name.
  * Plain HTTP           the full URL of every unencrypted request
  * Plaintext logins     FTP / POP3 / IMAP / SMTP / Telnet / HTTP passwords.
                         They are MASKED here, inside this module, so a real
                         password never reaches the report, the page or disk.

Encrypted content (HTTPS pages, messages, files) is never readable, and this
module does not try.

Main function:  extract(capture_bytes) -> dict  (see the end of the file)
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import ipaddress
import re
import struct
from bisect import bisect_right
from urllib.parse import parse_qsl, urlsplit

from capture_parser import (MAX_TIME, MIN_TIME, PCAP_MAGICS, PCAPNG_MAGIC,
                            SUPPORTED_LINKS, CaptureError, _ip_bytes,
                            _read_pcap, _read_pcapng)
from geoip import is_local
from privacy import PASSWORD_KEYS, has_secret, mask_secrets

try:  # optional: only needed to read site names inside QUIC (HTTP/3)
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    HAVE_CRYPTO = True
except ImportError:  # pragma: no cover - depends on the machine
    HAVE_CRYPTO = False

MAX_STREAM_BYTES = 64 * 1024   # client->server bytes kept per TCP connection
MAX_FLOWS = 50_000             # connections tracked from one capture
MAX_HTTP_PER_FLOW = 50

# Port -> protocol name, for connections we can't name from their content.
PORT_NAMES = {
    20: "FTP data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP (email)",
    53: "DNS", 67: "DHCP", 68: "DHCP", 80: "HTTP", 110: "POP3 (email)",
    123: "NTP (clock)", 137: "NetBIOS", 138: "NetBIOS", 143: "IMAP (email)",
    443: "HTTPS", 445: "SMB (file sharing)", 465: "SMTP over TLS",
    587: "SMTP (email)", 853: "DNS over TLS", 993: "IMAP over TLS",
    995: "POP3 over TLS", 1900: "SSDP (device discovery)", 3389: "RDP",
    5353: "mDNS (local discovery)", 5355: "LLMNR",
}
# Services where everything, including passwords, travels unencrypted.
CLEARTEXT_PORTS = {21: "FTP", 23: "Telnet", 25: "SMTP", 110: "POP3", 143: "IMAP", 587: "SMTP"}
HTTP_METHODS = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"PATCH ")


# ===========================================================================
# 1. Packets with their payload
# ===========================================================================
def _packet(link, raw):
    """Decode one frame into a dict with the payload bytes, or None."""
    if link not in SUPPORTED_LINKS:
        return None
    ip, _reason, _family = _ip_bytes(link, raw)
    if not ip:
        return None
    version = ip[0] >> 4
    if version == 4:
        ihl = (ip[0] & 0x0F) * 4
        if ihl < 20 or len(ip) < ihl or struct.unpack(">H", ip[6:8])[0] & 0x1FFF:
            return None                                 # damaged, or a later fragment
        total = struct.unpack(">H", ip[2:4])[0] or len(ip)   # 0 = NIC offload
        proto = ip[9]
        src = ".".join(map(str, ip[12:16]))
        dst = ".".join(map(str, ip[16:20]))
        body = ip[ihl:total]
        length = total
    elif version == 6:
        if len(ip) < 40:
            return None
        plen, proto = struct.unpack(">H", ip[4:6])[0], ip[6]
        offset = 40
        while proto in (0, 43, 44, 60) and offset + 2 <= len(ip):   # skip extension headers
            proto, offset = ip[offset], offset + (ip[offset + 1] + 1) * 8
        src = str(ipaddress.IPv6Address(ip[8:24]))
        dst = str(ipaddress.IPv6Address(ip[24:40]))
        body = ip[offset:40 + plen]
        length = 40 + plen
    else:
        return None

    p = {"src": src, "dst": dst, "length": length, "sport": None, "dport": None,
         "flags": 0, "seq": 0, "payload": b""}
    if proto == 6 and len(body) >= 20:
        p["proto"] = "TCP"
        p["sport"], p["dport"], p["seq"] = struct.unpack(">HHI", body[:8])
        p["flags"] = body[13]
        p["payload"] = body[(body[12] >> 4) * 4:]
    elif proto == 17 and len(body) >= 8:
        p["proto"] = "UDP"
        p["sport"], p["dport"] = struct.unpack(">HH", body[:4])
        p["payload"] = body[8:]
    elif proto in (1, 58):
        p["proto"] = "ICMP"
    else:
        return None
    return p


def _packets(data: bytes, stats: dict):
    if data[:4] in PCAP_MAGICS:
        reader = _read_pcap
    elif data[:4] == PCAPNG_MAGIC:
        reader = _read_pcapng
    else:
        raise CaptureError("This does not look like a Wireshark capture (.pcap or .pcapng).")
    for ts, link, raw in reader(data, stats):
        stats["packets"] += 1
        if not MIN_TIME <= ts <= MAX_TIME:
            continue
        p = _packet(link, raw)
        if p is not None:
            p["ts"] = ts
            yield p


# ===========================================================================
# 2. Connections ("flows")
# ===========================================================================
class Flow:
    """One conversation: client <-> server on one port pair."""
    __slots__ = ("proto", "client", "cport", "server", "sport", "first", "last",
                 "up", "down", "packets", "base_seq", "segs", "seg_bytes",
                 "quic_dcid", "quic_crypto", "quic_seen")

    def __init__(self, p, client_is_src):
        self.proto = p["proto"]
        if client_is_src:
            self.client, self.cport, self.server, self.sport = p["src"], p["sport"], p["dst"], p["dport"]
        else:
            self.client, self.cport, self.server, self.sport = p["dst"], p["dport"], p["src"], p["sport"]
        self.first = self.last = p["ts"]
        self.up = self.down = self.packets = 0
        self.base_seq = None
        self.segs = {}            # seq -> (time, bytes): client->server TCP data
        self.seg_bytes = 0
        self.quic_dcid = None
        self.quic_crypto = {}     # offset -> bytes: CRYPTO frames from QUIC Initials
        self.quic_seen = False


def _client_is_src(p) -> bool:
    """Guess which side started the conversation from its first packet."""
    if p["proto"] == "TCP":
        if p["flags"] & 0x12 == 0x02:     # SYN without ACK: the client
            return True
        if p["flags"] & 0x12 == 0x12:     # SYN-ACK: the server
            return False
    sport, dport = p["sport"] or 0, p["dport"] or 0
    if sport in PORT_NAMES and dport not in PORT_NAMES:
        return False                      # reply from a well-known service port
    if dport in PORT_NAMES and sport not in PORT_NAMES:
        return True
    return sport >= dport                 # ephemeral (high) port is usually the client


def _flow_key(p):
    a, b = (p["src"], p["sport"]), (p["dst"], p["dport"])
    return (p["proto"],) + (a + b if a <= b else b + a)


def _stream(flow: Flow):
    """Put the client's TCP segments back in order. Returns (bytes, [(offset, time)])."""
    if not flow.segs:
        return b"", []
    items = sorted(flow.segs.items())
    cursor = flow.base_seq if flow.base_seq is not None else items[0][0]
    if items[0][0] > cursor:              # first segment missing: start where we can
        cursor = items[0][0]
    out, marks = bytearray(), []
    for seq, (ts, data) in items:
        end = seq + len(data)
        if end <= cursor:
            continue                       # retransmission we already have
        if seq > cursor:
            break                          # gap: stop at the missing piece
        marks.append((len(out), ts))
        out += data[cursor - seq:]
        cursor = end
    return bytes(out), marks


def _time_at(marks, offset):
    if not marks:
        return None
    i = bisect_right([m[0] for m in marks], offset) - 1
    return marks[max(i, 0)][1]


# ===========================================================================
# 3. DNS
# ===========================================================================
def _dns_name(msg, pos, depth=0):
    labels = []
    while pos < len(msg):
        n = msg[pos]
        if n == 0:
            return ".".join(labels), pos + 1
        if n & 0xC0 == 0xC0:               # compression pointer
            if depth > 10 or pos + 1 >= len(msg):
                raise ValueError("bad pointer")
            target = ((n & 0x3F) << 8) | msg[pos + 1]
            rest, _ = _dns_name(msg, target, depth + 1)
            labels.append(rest)
            return ".".join(l for l in labels if l), pos + 2
        labels.append(msg[pos + 1:pos + 1 + n].decode("ascii", "replace"))
        pos += 1 + n
    raise ValueError("name runs off the end")


def parse_dns(msg: bytes):
    """Return {response, rcode, questions: [(name, type)], answers: [(name, type, value)]} or None."""
    try:
        if len(msg) < 12:
            return None
        _id, flags, qd, an = struct.unpack(">HHHH", msg[:8])
        if qd == 0 or qd > 10 or an > 200:
            return None
        pos, questions, answers = 12, [], []
        for _ in range(qd):
            name, pos = _dns_name(msg, pos)
            qtype = struct.unpack(">H", msg[pos:pos + 2])[0]
            pos += 4
            questions.append((name.lower(), qtype))
        for _ in range(an):
            name, pos = _dns_name(msg, pos)
            rtype, _cls, _ttl, rdlen = struct.unpack(">HHIH", msg[pos:pos + 10])
            pos += 10
            rdata = msg[pos:pos + rdlen]
            if rtype == 1 and rdlen == 4:
                answers.append((name.lower(), "A", ".".join(map(str, rdata))))
            elif rtype == 28 and rdlen == 16:
                answers.append((name.lower(), "AAAA", str(ipaddress.IPv6Address(rdata))))
            elif rtype == 5:
                answers.append((name.lower(), "CNAME", _dns_name(msg, pos)[0].lower()))
            pos += rdlen
        return {"response": bool(flags & 0x8000), "rcode": flags & 0x000F,
                "questions": questions, "answers": answers}
    except (ValueError, struct.error, IndexError):
        return None


# ===========================================================================
# 4. TLS ClientHello + JA4 fingerprint
# ===========================================================================
def _is_grease(v: int) -> bool:
    """GREASE values (0x0a0a, 0x1a1a ...) are random filler Chrome adds."""
    return (v & 0x0F0F) == 0x0A0A and (v >> 8) == (v & 0xFF)


def tls_handshake_from_stream(data: bytes):
    """Join TLS handshake records at the start of a TCP stream. Returns the
    ClientHello body (may be partial) or None if it isn't TLS."""
    if len(data) < 6 or data[0] != 0x16 or data[1] != 0x03:
        return None
    hs, pos = bytearray(), 0
    while pos + 5 <= len(data) and data[pos] == 0x16:
        size = struct.unpack(">H", data[pos + 3:pos + 5])[0]
        hs += data[pos + 5:pos + 5 + size]
        pos += 5 + size
        if len(hs) >= 4 and len(hs) >= 4 + int.from_bytes(hs[1:4], "big"):
            break
    if len(hs) < 4 or hs[0] != 1:          # 1 = ClientHello
        return None
    return bytes(hs[4:4 + int.from_bytes(hs[1:4], "big")])


def parse_client_hello(body: bytes) -> dict:
    """Read the parts of a ClientHello we need. Works on a cut-off hello too
    (returns what it managed to read)."""
    h = {"sni": None, "alpn": [], "version": 0, "ciphers": [], "extensions": [],
         "sig_algs": [], "versions": []}
    try:
        h["version"] = struct.unpack(">H", body[0:2])[0]
        pos = 34                                      # version(2) + random(32)
        pos += 1 + body[pos]                          # session id
        n = struct.unpack(">H", body[pos:pos + 2])[0]
        h["ciphers"] = [struct.unpack(">H", body[i:i + 2])[0] for i in range(pos + 2, pos + 2 + n, 2)]
        pos += 2 + n
        pos += 1 + body[pos]                          # compression methods
        end = pos + 2 + struct.unpack(">H", body[pos:pos + 2])[0]
        pos += 2
        while pos + 4 <= min(end, len(body)):
            etype, elen = struct.unpack(">HH", body[pos:pos + 4])
            ext = body[pos + 4:pos + 4 + elen]
            h["extensions"].append(etype)
            if etype == 0 and len(ext) > 5 and ext[2] == 0:          # server_name
                nlen = struct.unpack(">H", ext[3:5])[0]
                h["sni"] = ext[5:5 + nlen].decode("ascii", "replace").lower()
            elif etype == 16 and len(ext) > 2:                       # ALPN
                i = 2
                while i < len(ext):
                    h["alpn"].append(ext[i + 1:i + 1 + ext[i]].decode("ascii", "replace"))
                    i += 1 + ext[i]
            elif etype == 13 and len(ext) > 2:                       # signature algorithms
                h["sig_algs"] = [struct.unpack(">H", ext[i:i + 2])[0] for i in range(2, len(ext) - 1, 2)]
            elif etype == 43 and len(ext) > 1:                       # supported versions
                h["versions"] = [struct.unpack(">H", ext[i:i + 2])[0] for i in range(1, len(ext) - 1, 2)]
            pos += 4 + elen
    except (struct.error, IndexError):
        pass
    return h


_TLS_VERSION_CODE = {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3"}


def ja4(h: dict, transport: str = "t") -> str:
    """JA4 TLS client fingerprint (FoxIO, BSD-3 licence). Same app = same
    JA4, even across different sites, because it only describes how the app's
    TLS library says hello."""
    versions = [v for v in h["versions"] if not _is_grease(v)] or [h["version"]]
    version = _TLS_VERSION_CODE.get(max(versions), "00")
    ciphers = [c for c in h["ciphers"] if not _is_grease(c)]
    exts = [e for e in h["extensions"] if not _is_grease(e)]
    alpn = h["alpn"][0] if h["alpn"] else ""
    if not alpn:
        alpn_code = "00"
    elif alpn[0].isalnum() and alpn[-1].isalnum() and alpn.isascii():
        alpn_code = alpn[0] + alpn[-1]
    else:
        hexed = alpn.encode().hex()
        alpn_code = hexed[0] + hexed[-1]
    part_a = (f"{transport}{version}{'d' if h['sni'] else 'i'}"
              f"{min(len(ciphers), 99):02d}{min(len(exts), 99):02d}{alpn_code}")

    def short_hash(text):
        return hashlib.sha256(text.encode()).hexdigest()[:12] if text else "000000000000"

    part_b = short_hash(",".join(f"{c:04x}" for c in sorted(ciphers)))
    ext_text = ",".join(f"{e:04x}" for e in sorted(e for e in exts if e not in (0x0000, 0x0010)))
    sigs = [s for s in h["sig_algs"] if not _is_grease(s)]
    if ext_text and sigs:
        ext_text += "_" + ",".join(f"{s:04x}" for s in sigs)
    return f"{part_a}_{part_b}_{short_hash(ext_text)}"


def guess_app(h: dict, transport: str = "t") -> str:
    """A plain-language guess of what KIND of program said hello. It is a
    guess from the shape of the handshake, not a certainty."""
    grease = any(_is_grease(v) for v in h["ciphers"] + h["extensions"])
    alpn = h["alpn"][0] if h["alpn"] else ""
    n_ext = len([e for e in h["extensions"] if not _is_grease(e)])
    if transport == "q":
        return "Web browser or app using HTTP/3 (QUIC)"
    if grease and alpn in ("h2", "h3"):
        return "Web browser (Chrome, Edge, Brave, Opera or Safari)"
    if alpn in ("h2", "h3") and n_ext >= 15:
        return "Web browser (probably Firefox)"
    if alpn in ("", "http/1.1") and n_ext <= 12:
        return "Script or command-line tool (e.g. Python, curl)"
    return "App or background service"


# ===========================================================================
# 5. QUIC Initial (HTTP/3): read the ClientHello inside it
# ===========================================================================
QUIC_V1 = b"\x00\x00\x00\x01"
QUIC_V1_SALT = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")   # RFC 9001 5.2


def _hkdf_expand_label(secret: bytes, label: bytes, length: int) -> bytes:
    full = b"tls13 " + label
    info = struct.pack(">H", length) + bytes([len(full)]) + full + b"\x00"
    out, block, i = b"", b"", 1
    while len(out) < length:
        block = hmac.new(secret, block + info + bytes([i]), hashlib.sha256).digest()
        out += block
        i += 1
    return out[:length]


def quic_client_keys(dcid: bytes):
    """RFC 9001 5.2: the client's Initial keys come only from the connection
    ID, which is in the packet. That is why the site name can be read."""
    initial = hmac.new(QUIC_V1_SALT, dcid, hashlib.sha256).digest()
    client = _hkdf_expand_label(initial, b"client in", 32)
    return (_hkdf_expand_label(client, b"quic key", 16),
            _hkdf_expand_label(client, b"quic iv", 12),
            _hkdf_expand_label(client, b"quic hp", 16))


def _varint(buf, pos):
    first = buf[pos]
    size = 1 << (first >> 6)
    value = first & 0x3F
    for b in buf[pos + 1:pos + size]:
        value = (value << 8) | b
    if pos + size > len(buf):
        raise IndexError("varint runs off the end")
    return value, pos + size


def quic_initial_header(dgram: bytes):
    """If this UDP payload starts with a QUIC v1 Initial packet, return
    (dcid, pn_offset, length); otherwise None."""
    try:
        if len(dgram) < 7 or not dgram[0] & 0x80 or dgram[1:5] != QUIC_V1 or (dgram[0] & 0x30):
            return None
        pos = 5
        dcid = dgram[pos + 1:pos + 1 + dgram[pos]]
        pos += 1 + dgram[pos]
        pos += 1 + dgram[pos]                          # source connection id
        token_len, pos = _varint(dgram, pos)
        pos += token_len
        length, pos = _varint(dgram, pos)
        return dcid, pos, length
    except IndexError:
        return None


_key_cache: dict = {}


def quic_crypto_frames(dgram: bytes, dcid: bytes):
    """Decrypt one client Initial packet and return its CRYPTO frames as
    [(offset, bytes)]. Needs the 'cryptography' package."""
    head = quic_initial_header(dgram)
    if head is None or not HAVE_CRYPTO:
        return []
    _pkt_dcid, pn_off, length = head
    if dcid not in _key_cache:
        _key_cache[dcid] = quic_client_keys(dcid)
    key, iv, hp = _key_cache[dcid]
    sample = dgram[pn_off + 4:pn_off + 20]
    if len(sample) < 16:
        return []
    enc = Cipher(algorithms.AES(hp), modes.ECB()).encryptor()
    mask = enc.update(sample) + enc.finalize()
    first = dgram[0] ^ (mask[0] & 0x0F)
    pn_len = (first & 0x03) + 1
    pn = bytes(dgram[pn_off + i] ^ mask[1 + i] for i in range(pn_len))
    header = bytearray(dgram[:pn_off + pn_len])
    header[0] = first
    header[pn_off:pn_off + pn_len] = pn
    nonce = bytes(a ^ b for a, b in zip(iv, int.from_bytes(pn, "big").to_bytes(12, "big")))
    try:
        plain = AESGCM(key).decrypt(nonce, bytes(dgram[pn_off + pn_len:pn_off + length]), bytes(header))
    except Exception:          # wrong key (not the first flight) or damaged
        return []
    frames, pos = [], 0
    try:
        while pos < len(plain):
            ftype = plain[pos]
            if ftype in (0x00, 0x01):                      # PADDING, PING
                pos += 1
            elif ftype in (0x02, 0x03):                    # ACK
                pos += 1
                _, pos = _varint(plain, pos)
                _, pos = _varint(plain, pos)
                count, pos = _varint(plain, pos)
                _, pos = _varint(plain, pos)
                for _ in range(count * 2):
                    _, pos = _varint(plain, pos)
                if ftype == 0x03:
                    for _ in range(3):
                        _, pos = _varint(plain, pos)
            elif ftype == 0x06:                            # CRYPTO
                off, pos = _varint(plain, pos + 1)
                size, pos = _varint(plain, pos)
                frames.append((off, plain[pos:pos + size]))
                pos += size
            else:
                break
    except IndexError:
        pass
    return frames


def _join_crypto(chunks: dict) -> bytes:
    out, cursor = bytearray(), 0
    for off in sorted(chunks):
        data = chunks[off]
        if off > cursor:
            break
        if off + len(data) > cursor:
            out += data[cursor - off:]
            cursor = off + len(data)
    return bytes(out)


# ===========================================================================
# 6. Plain HTTP and plaintext logins
# ===========================================================================
# PASSWORD_KEYS (which form/query keys are passwords) lives in privacy.py.
USER_KEYS = re.compile(r"^(user(name)?|login|email|e-mail|uname|account)$", re.I)
JSON_PASSWORD = re.compile(rb'"(pass(?:word|wd)?|pwd)"\s*:\s*"([^"]*)"', re.I)
JSON_USER = re.compile(rb'"(user(?:name)?|login|email)"\s*:\s*"([^"]*)"', re.I)


def mask_user(user: str) -> str:
    user = user or ""
    if len(user) <= 2:
        return "***" if user else "(none)"
    return f"{user[0]}***{user[-1]}"


def mask_secret(secret) -> str:
    return f"hidden ({len(secret or '')} characters)"


def _http_requests(stream: bytes):
    """Split a client->server stream into HTTP requests."""
    out, pos = [], 0
    while pos < len(stream) and len(out) < MAX_HTTP_PER_FLOW:
        if not stream.startswith(HTTP_METHODS, pos):
            break
        end = stream.find(b"\r\n\r\n", pos)
        if end < 0:
            end = len(stream)
        lines = stream[pos:end].decode("latin-1").split("\r\n")
        parts = lines[0].split(" ")
        if len(parts) < 3 or not parts[2].startswith("HTTP/"):
            break
        headers = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        try:
            body_len = min(int(headers.get("content-length", "0")), 65536)
        except ValueError:
            body_len = 0
        body = stream[end + 4:end + 4 + body_len]
        out.append((pos, parts[0], parts[1], headers, body))
        pos = end + 4 + body_len
    return out


def _form_login(pairs):
    user = next((v for k, v in pairs if USER_KEYS.match(k)), "")
    secret = next((v for k, v in pairs if PASSWORD_KEYS.match(k)), None)
    return (user, secret) if secret is not None else None


def http_login(target: str, headers: dict, body: bytes):
    """Find a username/password sent in an HTTP request. Returns (user, how) or None.
    The password itself is never returned."""
    auth = headers.get("authorization", "")
    if auth.lower().startswith("basic "):
        try:
            user, _, secret = base64.b64decode(auth[6:].strip()).decode("latin-1").partition(":")
            return user, f"password in the Authorization header, {mask_secret(secret)}"
        except (binascii.Error, ValueError):
            pass
    query = urlsplit(target).query
    found = _form_login(parse_qsl(query, keep_blank_values=True)) if query else None
    if found:
        return found[0], f"password in the web address (URL), {mask_secret(found[1])}"
    if body:
        found = _form_login(parse_qsl(body.decode("latin-1"), keep_blank_values=True))
        if not found:
            m = JSON_PASSWORD.search(body)
            if m:
                u = JSON_USER.search(body)
                found = (u.group(2).decode("latin-1") if u else "", m.group(2).decode("latin-1"))
        if found:
            return found[0], f"password in a submitted form, {mask_secret(found[1])}"
    return None


def cleartext_login(port: int, stream: bytes):
    """FTP/POP3/IMAP/SMTP logins. Returns (user, how) or None."""
    text = stream[:8192].decode("latin-1")
    lines = text.split("\r\n") if "\r\n" in text else text.split("\n")
    if port in (21, 110):
        user = next((l[5:].strip() for l in lines if l.upper().startswith("USER ")), None)
        secret = next((l[5:].strip() for l in lines if l.upper().startswith("PASS ")), None)
        if secret is not None:
            return user or "", f"password typed in plain text, {mask_secret(secret)}"
    if port == 143:
        for l in lines:
            parts = l.split(" ")
            if len(parts) >= 4 and parts[1].upper() == "LOGIN":
                return parts[2].strip('"'), f"password typed in plain text, {mask_secret(parts[3].strip(chr(34)))}"
    if port in (25, 587):
        for i, l in enumerate(lines):
            up = l.upper()
            try:
                if up.startswith("AUTH PLAIN ") :
                    _z, user, secret = base64.b64decode(l[11:].strip()).decode("latin-1").split("\x00", 2)
                    return user, f"email password sent in plain text, {mask_secret(secret)}"
                if up.strip() == "AUTH LOGIN" and i + 2 < len(lines):
                    user = base64.b64decode(lines[i + 1].strip()).decode("latin-1")
                    secret = base64.b64decode(lines[i + 2].strip()).decode("latin-1")
                    return user, f"email password sent in plain text, {mask_secret(secret)}"
            except (binascii.Error, ValueError):
                continue
    return None


# ===========================================================================
# 7. Main entry point
# ===========================================================================
def extract(data: bytes) -> dict:
    """Read a capture and return everything the traffic report needs.

    Returns a dict with:
      flows        one entry per connection (who, where, how much, site name, app)
      dns          every lookup (name, answers, failed or not)
      http         every unencrypted web request (full URL)
      logins       plaintext logins found (username masked, password hidden)
      cleartext    sessions on services that send everything unencrypted
      stats        counts for the page (and whether QUIC could be read)
    """
    if not data:
        raise CaptureError("The file is empty.")
    stats = {"packets": 0, "used": 0, "truncated_file": False, "skipped_damaged": 0,
             "skipped_other": 0, "quic_connections": 0, "quic_named": 0,
             "quic_readable": HAVE_CRYPTO, "flows_capped": False}
    flows: dict = {}
    dns, ip_names = [], {}

    for p in _packets(data, stats):
        stats["used"] += 1
        if p["proto"] == "ICMP":
            continue
        key = _flow_key(p)
        flow = flows.get(key)
        if flow is None:
            if len(flows) >= MAX_FLOWS:
                stats["flows_capped"] = True
                continue
            flow = flows[key] = Flow(p, _client_is_src(p))
        from_client = p["src"] == flow.client and p["sport"] == flow.cport
        flow.last = max(flow.last, p["ts"])
        flow.first = min(flow.first, p["ts"])
        flow.packets += 1
        if from_client:
            flow.up += p["length"]
        else:
            flow.down += p["length"]
        payload = p["payload"]

        if p["proto"] == "TCP":
            if from_client and p["flags"] & 0x02:            # client SYN: data starts at seq+1
                flow.base_seq = (p["seq"] + 1) & 0xFFFFFFFF
            if from_client and payload and flow.seg_bytes < MAX_STREAM_BYTES:
                if p["seq"] not in flow.segs:
                    flow.segs[p["seq"]] = (p["ts"], payload)
                    flow.seg_bytes += len(payload)
            continue

        # UDP
        if 53 in (p["sport"], p["dport"]) and payload:
            msg = parse_dns(payload)
            if msg and msg["response"]:
                qname = msg["questions"][0][0] if msg["questions"] else ""
                for _name, rtype, value in msg["answers"]:
                    if rtype in ("A", "AAAA") and qname:
                        ip_names.setdefault(value, qname)
                dns.append({"ts": p["ts"], "client": p["dst"], "server": p["src"], "name": qname,
                            "qtype": msg["questions"][0][1] if msg["questions"] else 0,
                            "answers": [v for _n, t, v in msg["answers"] if t in ("A", "AAAA")],
                            "failed": msg["rcode"] == 3, "response": True})
            elif msg:
                for name, qtype in msg["questions"]:
                    dns.append({"ts": p["ts"], "client": p["src"], "server": p["dst"], "name": name,
                                "qtype": qtype, "answers": [], "failed": False, "response": False})
        elif from_client and payload and 443 in (flow.sport,):
            head = quic_initial_header(payload)
            if head is not None:
                flow.quic_seen = True
                if flow.quic_dcid is None:
                    flow.quic_dcid = head[0]
                if len(flow.quic_crypto) < 64:
                    for off, chunk in quic_crypto_frames(payload, flow.quic_dcid):
                        flow.quic_crypto.setdefault(off, chunk)

    if stats["used"] == 0:
        raise CaptureError(f"No readable network traffic was found ({stats['packets']} packets read).")

    # Merge each DNS question with its answer, so one lookup = one row.
    lookups, pending = [], {}
    for d in sorted(dns, key=lambda d: d["ts"]):
        k = (d["client"], d["name"], d["qtype"])
        if not d["response"]:
            pending[k] = {**d}
            lookups.append(pending[k])
        elif k in pending:
            pending.pop(k).update(answers=d["answers"], failed=d["failed"], response=True)
        else:
            lookups.append(d)

    out_flows, http, logins, cleartext = [], [], [], []
    for flow in flows.values():
        f = {"client": flow.client, "cport": flow.cport, "server": flow.server,
             "sport": flow.sport, "transport": flow.proto, "first": flow.first,
             "last": flow.last, "up": flow.up, "down": flow.down, "packets": flow.packets,
             "name": None, "name_from": None, "ja4": None, "app": None, "alpn": None,
             "protocol": PORT_NAMES.get(flow.sport, f"{flow.proto} port {flow.sport}")}
        hello = None
        if flow.proto == "TCP":
            stream, marks = _stream(flow)
            body = tls_handshake_from_stream(stream)
            if body:
                hello, transport = parse_client_hello(body), "t"
                f["protocol"] = "HTTPS" if flow.sport == 443 else f"TLS (port {flow.sport})"
            elif stream.startswith(HTTP_METHODS):
                f["protocol"] = "HTTP (not encrypted)"
                for off, method, target, headers, req_body in _http_requests(stream):
                    host = headers.get("host", "").split(":")[0].lower() or flow.server
                    url = target if target.startswith("http") else f"http://{host}{target}"
                    ts = _time_at(marks, off) or flow.first
                    # A password in the web address (GET /login?password=...) is
                    # hidden HERE, before the URL reaches the page, the AI or disk.
                    http.append({"ts": ts, "client": flow.client, "server": flow.server,
                                 "host": host, "method": method,
                                 "url": mask_secrets(url[:500]),
                                 "password_hidden": has_secret(url[:500]),
                                 "user_agent": headers.get("user-agent", "")[:200]})
                    found = http_login(target, headers, req_body)
                    if found:
                        logins.append({"ts": ts, "client": flow.client, "server": flow.server,
                                       "service": "HTTP website", "where": url.split("?")[0][:300],
                                       "user": mask_user(found[0]), "how": found[1]})
                    if f["name"] is None and host:
                        f["name"], f["name_from"] = host, "HTTP request"
            if flow.sport in CLEARTEXT_PORTS and stream:
                service = CLEARTEXT_PORTS[flow.sport]
                cleartext.append({"ts": flow.first, "client": flow.client, "server": flow.server,
                                  "port": flow.sport, "service": service})
                found = cleartext_login(flow.sport, stream)
                if found:
                    logins.append({"ts": _time_at(marks, 0) or flow.first, "client": flow.client,
                                   "server": flow.server, "service": service,
                                   "where": f"{flow.server}:{flow.sport}",
                                   "user": mask_user(found[0]), "how": found[1]})
                elif service == "Telnet":
                    logins.append({"ts": flow.first, "client": flow.client, "server": flow.server,
                                   "service": "Telnet", "where": f"{flow.server}:23", "user": "(not read)",
                                   "how": "everything typed in a Telnet session, including the password, is readable"})
        elif flow.quic_seen:
            stats["quic_connections"] += 1
            f["protocol"] = "QUIC (HTTP/3)"
            data = _join_crypto(flow.quic_crypto)
            if len(data) >= 4 and data[0] == 1:
                hello, transport = parse_client_hello(data[4:4 + int.from_bytes(data[1:4], "big")]), "q"
                stats["quic_named"] += 1 if hello.get("sni") else 0

        if hello is not None:
            f["ja4"] = ja4(hello, transport)
            f["app"] = guess_app(hello, transport)
            f["alpn"] = hello["alpn"][0] if hello["alpn"] else None
            if hello["sni"]:
                f["name"], f["name_from"] = hello["sni"], "encrypted handshake (SNI)"
        if f["name"] is None and flow.server in ip_names:
            f["name"], f["name_from"] = ip_names[flow.server], "DNS answer"
        out_flows.append(f)

    out_flows.sort(key=lambda f: f["first"])
    http.sort(key=lambda r: r["ts"])
    logins.sort(key=lambda r: r["ts"])
    devices = sorted({f["client"] for f in out_flows if is_local(f["client"])})
    return {"flows": out_flows, "dns": lookups, "http": http, "logins": logins,
            "cleartext": cleartext, "devices": devices, "stats": stats}
