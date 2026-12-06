"""
capture_parser.py
-----------------
Purpose: read a Wireshark capture file (.pcap or .pcapng) and turn it into the
same kind of events the firewall detectors already understand.

HOW IT PLUGS IN (the whole trick)
    capture file --> this module --> firewall-style log TEXT --> the existing
    pipeline (log_parser -> detector -> AI -> rules -> replay -> results page)

So no detector was changed. A packet becomes one line like
    Nov 14 10:00:05 capture kernel: [UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.50
    DST=192.168.1.5 LEN=44 PROTO=TCP SPT=40000 DPT=22 SYN

Uses only the Python standard library (struct). No payload is ever kept: only
addresses, ports, protocol, packet size and TCP flags are read.

WHAT IT DOES NOT DO (be honest about this in your report)
* A capture is not a firewall log, so ALLOW/BLOCK is GUESSED: a TCP SYN that
  gets a SYN-ACK back = allowed; a SYN with no reply (or a reset) = blocked;
  a UDP query or ICMP echo with a matching reply = allowed, unanswered =
  blocked; data packets = allowed. This is a heuristic guess, not a firewall
  decision (see _build_events and the README).
* IPv6 packets are parsed from the fixed header (extension headers are skipped
  and counted) so they produce events instead of being dropped.
* Live capture, TLS decryption and website-layer attacks inside payloads are
  not supported. Future work.
* Timestamps are shown in UTC and, like the firewall logs, to the second.
"""
import ipaddress
import struct
from datetime import datetime, timezone

# ---- limits (so a huge file cannot freeze the app) -------------------------
MAX_EVENTS = 100_000          # most events kept from one capture
MAX_PACKET_BYTES = 262_144    # a record claiming more than this is damaged
MIN_TIME = 631_152_000        # 1990-01-01: an earlier time stamp means a damaged packet
MAX_TIME = 4_102_444_800      # 2100-01-01: a later one does too

# Capture-only deduplication: packets with the same 5-tuple + TCP flags whose
# timestamps fall within this window (seconds) are treated as one event, so
# retransmissions and duplicate frames do not inflate detection counts.
DEDUP_WINDOW = 1.0

# ---- link types we can read (the first bytes of each packet) ---------------
LINK_NULL = 0                 # loopback captured on macOS/BSD
LINK_ETHERNET = 1             # normal Wireshark capture
LINK_RAW = 101                # starts directly with the IP header
LINK_RAW_IPV4 = 228
LINK_LINUX_SLL = 113          # "any" interface on Linux
LINK_LINUX_SLL2 = 276
SUPPORTED_LINKS = {LINK_NULL, LINK_ETHERNET, LINK_RAW, LINK_RAW_IPV4,
                   LINK_LINUX_SLL, LINK_LINUX_SLL2}

# TCP flag bits -> the words the firewall log uses
TCP_FLAG_BITS = ((0x01, "FIN"), (0x02, "SYN"), (0x04, "RST"),
                 (0x08, "PSH"), (0x10, "ACK"), (0x20, "URG"))

PCAP_MAGICS = {                      # first 4 bytes -> (byte order, nanosecond?)
    b"\xd4\xc3\xb2\xa1": ("<", False), b"\x4d\x3c\xb2\xa1": ("<", True),
    b"\xa1\xb2\xc3\xd4": (">", False), b"\xa1\xb2\x3c\x4d": (">", True),
}
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"   # first block of every pcapng file


class CaptureError(ValueError):
    """The file cannot be used. The message is safe to show to the user."""


def looks_like_capture(data: bytes) -> bool:
    """True if the bytes start like a pcap or pcapng file."""
    return data[:4] in PCAP_MAGICS or data[:4] == PCAPNG_MAGIC


# ===========================================================================
# 1. Read the file container -> a stream of raw packets
# ===========================================================================
def _read_pcap(data, stats):
    """Classic pcap: a 24-byte header, then (16-byte record header + packet)."""
    endian, nano = PCAP_MAGICS[data[:4]]
    if len(data) < 24:
        raise CaptureError("The capture file is cut off before its header ends.")
    link = struct.unpack(endian + "I", data[20:24])[0]
    pos = 24
    while pos + 16 <= len(data):
        ts_sec, ts_sub, incl, _orig = struct.unpack(endian + "IIII", data[pos:pos + 16])
        pos += 16
        if incl > MAX_PACKET_BYTES or pos + incl > len(data):
            stats["truncated_file"] = True      # damaged or cut off: stop here
            return
        stamp = ts_sec + ts_sub / (1e9 if nano else 1e6)
        yield stamp, link, data[pos:pos + incl]
        pos += incl
    if pos != len(data):                         # a few stray bytes at the end
        stats["truncated_file"] = True


def _read_pcapng(data, stats):
    """pcapng (Wireshark's default): a list of blocks, each
    [type 4][length 4][body ...][length 4]."""
    endian = None
    interfaces = []              # one (link type, ticks per second) per interface
    pos = 0
    while pos + 12 <= len(data):
        if data[pos:pos + 4] == PCAPNG_MAGIC:          # Section Header Block
            order = data[pos + 8:pos + 12]
            if order == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif order == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            else:
                stats["truncated_file"] = True
                return
            interfaces = []
        if endian is None:
            raise CaptureError("This is not a valid pcapng file.")
        block_type, block_len = struct.unpack(endian + "II", data[pos:pos + 8])
        if block_len < 12 or block_len % 4 or pos + block_len > len(data):
            stats["truncated_file"] = True
            return
        body = data[pos + 8:pos + block_len - 4]

        if block_type == 1 and len(body) >= 8:          # Interface Description
            link = struct.unpack(endian + "H", body[:2])[0]
            interfaces.append((link, _ticks_per_second(body[8:], endian)))
        elif block_type == 6 and len(body) >= 20:       # Enhanced Packet
            iface, ts_hi, ts_lo, caplen, _orig = struct.unpack(endian + "IIIII", body[:20])
            if iface >= len(interfaces) or caplen > MAX_PACKET_BYTES or 20 + caplen > len(body):
                stats["skipped_damaged"] += 1
            else:
                link, ticks = interfaces[iface]
                yield ((ts_hi << 32) | ts_lo) / ticks, link, body[20:20 + caplen]
        elif block_type == 3:                           # Simple Packet: no time stamp
            stats["skipped_other"] += 1
        pos += block_len
    if pos != len(data):
        stats["truncated_file"] = True


def _ticks_per_second(options: bytes, endian: str) -> float:
    """Read the 'if_tsresol' option of an interface (default: microseconds)."""
    pos = 0
    while pos + 4 <= len(options):
        code, length = struct.unpack(endian + "HH", options[pos:pos + 4])
        if code == 0:
            break
        if code == 9 and length >= 1 and pos + 5 <= len(options):
            value = options[pos + 4]
            return float(2 ** (value & 0x7F)) if value & 0x80 else float(10 ** value)
        pos += 4 + ((length + 3) // 4) * 4
    return 1e6


# ===========================================================================
# 2. Decode one packet: link header -> IPv4 -> TCP / UDP / ICMP
# ===========================================================================
def _ip_bytes(link, pkt):
    """Return (the bytes starting at the IP header, reason it failed,
    ethertype family). The family lets _decode tell a truncated IPv4 header
    (damaged) from a 0x86DD frame that isn't valid IPv6 (skipped_ipv6)."""
    if link == LINK_ETHERNET:
        if len(pkt) < 14:
            return None, "damaged", None
        ethertype, offset = struct.unpack(">H", pkt[12:14])[0], 14
        while ethertype in (0x8100, 0x88A8):             # VLAN tag(s)
            if len(pkt) < offset + 4:
                return None, "damaged", None
            ethertype = struct.unpack(">H", pkt[offset + 2:offset + 4])[0]
            offset += 4
        if ethertype == 0x0800:
            return pkt[offset:], None, "ipv4"
        if ethertype == 0x86DD:                            # IPv6: hand the bytes to the decoder
            return pkt[offset:], None, "ipv6"
        return None, "other", None
    if link == LINK_LINUX_SLL:
        if len(pkt) < 16:
            return None, "damaged", None
        ethertype = struct.unpack(">H", pkt[14:16])[0]
        if ethertype == 0x0800:
            return (pkt[16:], None, "ipv4")
        if ethertype == 0x86DD:
            return (pkt[16:], None, "ipv6")
        return (None, "other", None)
    if link == LINK_LINUX_SLL2:
        if len(pkt) < 20:
            return None, "damaged", None
        ethertype = struct.unpack(">H", pkt[0:2])[0]
        if ethertype == 0x0800:
            return (pkt[20:], None, "ipv4")
        if ethertype == 0x86DD:
            return (pkt[20:], None, "ipv6")
        return (None, "other", None)
    if link == LINK_NULL:
        return (pkt[4:], None, "ipv4") if len(pkt) > 4 else (None, "damaged", None)
    return (pkt, None, "ipv4") if pkt else (None, "damaged", None)   # raw IP


# IPv6 extension headers we can skip over to reach TCP/UDP/ICMPv6.
_EXT_SKIP = {0, 43, 44, 60}   # hop-by-hop, routing, fragment, destination options


def _ipv6_str(raw16):
    """Format 16 raw bytes as a colon-separated IPv6 address."""
    return str(ipaddress.IPv6Address(raw16))


def _decode_ipv6(ip):
    """Parse an IPv6 fixed header (optionally skipping extension headers) into
    the same fields dict used for IPv4. Returns (fields, None) or (None,
    reason). Extension headers that were skipped are reported in
    fields["_ipv6_ext"] so the caller can count them."""
    if len(ip) < 40:
        return None, "damaged"
    payload_len = struct.unpack(">H", ip[4:6])[0]
    next_header = ip[6]
    offset = 40
    ext_count = 0
    while next_header in _EXT_SKIP and offset + 2 <= len(ip):
        next_header = ip[offset]
        ext_len = (ip[offset + 1] + 1) * 8
        if offset + ext_len > len(ip):
            return None, "damaged"
        offset += ext_len
        ext_count += 1
    body = ip[offset:]
    src = _ipv6_str(ip[8:24])
    dst = _ipv6_str(ip[24:40])
    fields = {"src": src, "dst": dst, "length": 40 + payload_len,
              "sport": None, "dport": None, "flags": 0,
              "icmp": None, "payload": 0, "_ipv6_ext": ext_count}
    if next_header == 6:                                   # TCP
        if len(body) < 14:
            return None, "damaged"
        fields["proto"] = "TCP"
        fields["sport"], fields["dport"] = struct.unpack(">HH", body[:4])
        fields["flags"] = body[13]
        fields["payload"] = max(payload_len - ((body[12] >> 4) * 4), 0)
    elif next_header == 17:                                # UDP
        if len(body) < 8:
            return None, "damaged"
        fields["proto"] = "UDP"
        fields["sport"], fields["dport"] = struct.unpack(">HH", body[:4])
    elif next_header == 58:                                # ICMPv6
        if len(body) < 1:
            return None, "damaged"
        fields["proto"] = "ICMP"
        fields["icmp"] = body[0]
    else:
        return None, "other"
    return fields, None


def _decode(link, pkt):
    """Return (fields, None) for a usable packet or (None, reason)."""
    if link not in SUPPORTED_LINKS:
        return None, "other"
    ip, reason, family = _ip_bytes(link, pkt)
    if ip is None:
        return None, reason
    version = ip[0] >> 4
    if family == "ipv4" or version == 4:
        if len(ip) < 20:
            return None, "damaged"
        ihl = (ip[0] & 0x0F) * 4
        if ihl < 20 or len(ip) < ihl:
            return None, "damaged"
        if struct.unpack(">H", ip[6:8])[0] & 0x1FFF:      # not the first fragment
            return None, "other"
        total = struct.unpack(">H", ip[2:4])[0] or len(ip)  # 0 happens with NIC offload
        proto = ip[9]
        src = ".".join(str(b) for b in ip[12:16])
        dst = ".".join(str(b) for b in ip[16:20])
        body = ip[ihl:]
        fields = {"src": src, "dst": dst, "length": total, "sport": None,
                  "dport": None, "flags": 0, "icmp": None, "payload": 0}
        if proto == 6:                                     # TCP
            if len(body) < 14:
                return None, "damaged"
            fields["proto"] = "TCP"
            fields["sport"], fields["dport"] = struct.unpack(">HH", body[:4])
            fields["flags"] = body[13]
            fields["payload"] = max(total - ihl - (body[12] >> 4) * 4, 0)
        elif proto == 17:                                  # UDP
            if len(body) < 8:
                return None, "damaged"
            fields["proto"] = "UDP"
            fields["sport"], fields["dport"] = struct.unpack(">HH", body[:4])
        elif proto == 1:                                   # ICMP
            if len(body) < 1:
                return None, "damaged"
            fields["proto"] = "ICMP"
            fields["icmp"] = body[0]
        else:
            return None, "other"
        return fields, None
    if family == "ipv6" or version == 6:                   # IPv6 -> parse it
        if version != 6:                                   # 0x86DD frame that isn't IPv6
            return None, "ipv6"
        return _decode_ipv6(ip)
    return None, "ipv6"


# ===========================================================================
# 3. Packets -> firewall-style events (this is where ALLOW/BLOCK is guessed)
# ===========================================================================
def _build_events(packets, stats):
    """
    A firewall log records connection ATTEMPTS going toward a service. A capture
    also contains the replies, so we keep only the 'toward the service' side:

    TCP  keep: a SYN (a new connection attempt) and packets that carry data.
         skip: replies, and ACK/RST/FIN packets with no data.
         action guess:  SYN that gets a SYN-ACK back  -> ALLOW
                        SYN with no SYN-ACK (dropped or reset) -> BLOCK
                        data packets -> ALLOW
    UDP  keep: queries (to a well-known port). skip: replies.
         action guess: ALLOW if a matching reply was seen, else BLOCK.
    ICMP keep: echo requests (ping).
         action guess: ALLOW if a matching echo reply was seen, else BLOCK.

    The ALLOW/BLOCK guess is clearly a heuristic, not a firewall decision.
    """
    # ---- pass 1: remember what was asked, so we can tell if it was answered --
    clients, answered = set(), set()        # TCP handshakes
    udp_queries, udp_answered = set(), set()  # UDP query -> set of queries with a reply
    icmp_requests, icmp_answered = set(), set()  # ICMP echo (src,dst) -> answered?
    for p in packets:
        proto = p["proto"]
        if proto == "TCP":
            syn, ack = p["flags"] & 0x02, p["flags"] & 0x10
            if syn and not ack:
                clients.add((p["src"], p["sport"], p["dst"], p["dport"]))
            elif syn and ack:
                answered.add((p["dst"], p["dport"], p["src"], p["sport"]))
        elif proto == "UDP":
            if p["dport"] < 1024 <= p["sport"]:            # a query toward a service
                udp_queries.add((p["src"], p["sport"], p["dst"], p["dport"]))
            elif p["sport"] < 1024 <= p["dport"]:          # likely a reply (well-known src port)
                # match it back to the query it answers
                q = (p["dst"], p["dport"], p["src"], p["sport"])
                if q in udp_queries:
                    udp_answered.add(q)
        elif proto == "ICMP":
            if p["icmp"] == 8:                              # echo request
                icmp_requests.add((p["src"], p["dst"]))
            elif p["icmp"] == 0:                            # echo reply
                if (p["dst"], p["src"]) in icmp_requests:
                    icmp_answered.add((p["dst"], p["src"]))

    events = []
    for p in packets:                                     # pass 2: build events
        proto = p["proto"]
        if proto == "TCP":
            flags = p["flags"]
            forward = (p["src"], p["sport"], p["dst"], p["dport"])
            reverse = (p["dst"], p["dport"], p["src"], p["sport"])
            if forward in clients:
                toward_service = True
            elif reverse in clients:
                toward_service = False
            else:                                         # handshake not captured: guess
                toward_service = p["dport"] < p["sport"] or (p["dport"] < 1024 <= p["sport"])
            is_syn = bool(flags & 0x02) and not flags & 0x10
            if not toward_service or not (is_syn or p["payload"] > 0):
                stats["skipped_responses"] += 1
                continue
            action = ("ALLOW" if forward in answered else "BLOCK") if is_syn else "ALLOW"
        elif proto == "UDP":
            if p["sport"] < 1024 <= p["dport"]:           # e.g. a DNS answer
                stats["skipped_responses"] += 1
                continue
            key = (p["src"], p["sport"], p["dst"], p["dport"])
            if key not in udp_queries:                    # not a query we track
                stats["skipped_responses"] += 1
                continue
            action = "ALLOW" if key in udp_answered else "BLOCK"
        else:                                             # ICMP
            if p["icmp"] != 8:                            # only echo requests
                stats["skipped_responses"] += 1
                continue
            action = "ALLOW" if (p["src"], p["dst"]) in icmp_answered else "BLOCK"
        events.append((p["ts"], action, p))
    events.sort(key=lambda e: e[0])
    events = _merge_events(events, stats)
    if len(events) > MAX_EVENTS:
        events = events[:MAX_EVENTS]
        stats["capped"] = True
    return events


def _merge_events(events, stats):
    """
    Capture-only deduplication. Several captured frames often describe the same
    packet: TCP retransmissions, Wi-Fi link-layer retries, or the same frame
    seen on more than one interface. Collapse consecutive events that share the
    5-tuple and TCP flags and fall inside DEDUP_WINDOW into a single event, so
    detection counts are not inflated by duplicates. Firewall logs are never
    merged (this runs only for captures). The kept event's length is the sum of
    the merged frames so byte-based detections (data exfiltration) are not
    under-counted.
    """
    merged = []
    for ts, action, p in events:
        if merged:
            last_ts, _, last_p = merged[-1]
            key = (p["src"], p["sport"], p["dst"], p["dport"], p["proto"], p["flags"])
            last_key = (last_p["src"], last_p["sport"], last_p["dst"],
                        last_p["dport"], last_p["proto"], last_p["flags"])
            if key == last_key and abs(ts - last_ts) <= DEDUP_WINDOW:
                last_p["length"] += p["length"]
                stats["duplicates_merged"] += 1
                continue
        merged.append((ts, action, p))
    stats["merged_events"] = len(merged)
    return merged


def _to_log_line(ts, action, p):
    """One event -> one firewall-style log line (the format log_parser reads)."""
    when = datetime.fromtimestamp(ts, timezone.utc)
    line = (f"{when:%b} {when.day:>2} {when:%H:%M:%S} capture kernel: [UFW {action}] "
            f"IN=eth0 OUT= SRC={p['src']} DST={p['dst']} LEN={p['length']} PROTO={p['proto']}")
    if p["proto"] in ("TCP", "UDP"):
        line += f" SPT={p['sport']} DPT={p['dport']}"
    else:
        line += f" TYPE={p['icmp']}"
    if p["proto"] == "TCP":
        line += "".join(f" {name}" for bit, name in TCP_FLAG_BITS if p["flags"] & bit)
    return line


# ===========================================================================
# 4. The one function the web app calls
# ===========================================================================
def parse_capture(data: bytes):
    """
    Read a .pcap/.pcapng file (as bytes) and return (log_text, stats).
    Raises CaptureError with a friendly message if nothing usable is found.
    Never raises for damaged packets: they are skipped and counted in `stats`.
    """
    if not data:
        raise CaptureError("The file is empty.")
    if data[:4] in PCAP_MAGICS:
        file_format, packets_iter = "pcap", _read_pcap
    elif data[:4] == PCAPNG_MAGIC:
        file_format, packets_iter = "pcapng", _read_pcapng
    else:
        raise CaptureError(
            "This does not look like a Wireshark capture. Save it from Wireshark "
            "as .pcap or .pcapng (File > Save As).")

    stats = {"format": file_format, "packets_read": 0, "events": 0,
             "skipped_responses": 0, "skipped_ipv6": 0, "skipped_ipv6_ext": 0,
             "skipped_other": 0, "skipped_damaged": 0, "duplicates_merged": 0,
             "truncated_file": False, "capped": False}

    packets = []
    for ts, link, raw in packets_iter(data, stats):
        stats["packets_read"] += 1
        if not MIN_TIME <= ts <= MAX_TIME:           # corrupted time stamp
            stats["skipped_damaged"] += 1
            continue
        fields, reason = _decode(link, raw)
        if fields is None:
            key = {"ipv6": "skipped_ipv6", "damaged": "skipped_damaged"}.get(reason, "skipped_other")
            stats[key] += 1
            continue
        ext_count = fields.pop("_ipv6_ext", 0) or 0
        if ext_count:
            stats["skipped_ipv6_ext"] += ext_count
        fields["ts"] = ts
        packets.append(fields)

    events = _build_events(packets, stats)
    stats["events"] = len(events)
    if not events:
        raise CaptureError(
            "No usable IPv4 TCP/UDP/ICMP traffic was found in this capture "
            f"({stats['packets_read']} packets read).")
    return "\n".join(_to_log_line(*e) for e in events) + "\n", stats
