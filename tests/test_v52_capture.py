"""
tests/test_v52_capture.py
-------------------------
Tests for the SentryLog v5.2 capture-hardening work:

(a) retransmitted / duplicate packets in a synthetic pcap count once
(b) an internal IP doing normal HTTPS/QUIC-like traffic (hundreds of packets
    to port 443 WITH replies, varying sizes, completed handshakes) produces
    NO DoS finding
(c) the planted SYN flood in make_sample_pcap.py is STILL detected
(d) the "this capture is from my PC" checkbox suppresses inbound-attack
    findings (DoS / port scan) attributed to the user's own machine
(e) with no AI available, DoS / DNS-tunneling / data-exfiltration findings
    still get a block-eligible risk (not "low")
(f) real IPv6 packets are parsed into events instead of being dropped

Run from the sentrylog folder:
    py -m unittest tests.test_v52_capture -v
"""
import ipaddress
import os
import struct
import unittest
from unittest import mock

from tests import support  # noqa: E402  (also puts scripts/ on the path)
import capture_parser as C
import make_sample_pcap as M
from pipeline import run_pipeline

os.environ.pop("GROQ_API_KEY", None)        # tests must never call the cloud

INTERNAL = "10.160.81.181"                   # the user's own PC (real bug report)
EXTERNAL = "93.184.216.34"


def _pcap(packets):
    return M.to_pcap_bytes(sorted(packets, key=lambda item: item[0]))


def _ipv6_tcp_syn(src, dst, sport, dport):
    """One valid IPv6 TCP SYN packet (Ethernet + IPv6 + TCP)."""
    hdr = bytearray(40)
    hdr[0] = 0x60                      # IP version 6
    hdr[4:6] = (20).to_bytes(2, "big")  # payload length: 20-byte TCP segment
    hdr[6] = 6                         # next header: TCP
    hdr[7] = 64                        # hop limit
    hdr[8:24] = ipaddress.IPv6Address(src).packed
    hdr[24:40] = ipaddress.IPv6Address(dst).packed
    seg = struct.pack(">HHIIBBHHH", sport, dport, 12345, 0, 5 << 4, 0x02, 64240, 0, 0)
    return (M.BASE + 1000, M._eth(bytes(hdr) + seg, 0x86DD))



def setUpModule():          # offline AI + temporary results file (tests/support.py)
    support.start()


def tearDownModule():
    support.stop()

class DedupTests(unittest.TestCase):
    """Task 1, root cause A: retransmitted/duplicate packets count once."""

    def test_retransmitted_syn_counts_once(self):
        packets = []
        base = M.BASE + 1000
        for k in range(6):                                    # 6 copies of the same SYN
            packets.append((base + k * 0.2,
                            M.tcp("10.0.0.5", 40000, "192.168.1.5", 443, 0x02)))
        packets.append((base + 10, M.tcp("10.0.0.6", 40001, "192.168.1.5", 443, 0x02)))
        _text, stats = C.parse_capture(_pcap(packets))
        self.assertEqual(stats["events"], 2)                  # 6 dups collapse to 1
        self.assertGreaterEqual(stats["duplicates_merged"], 5)


class NormalTrafficNotDOS(unittest.TestCase):
    """Task 1, root cause B: normal HTTPS/QUIC from the user's PC is not DoS."""

    def test_normal_https_quic_not_flagged_as_dos(self):
        packets = []
        base = M.BASE + 2000
        # completed HTTPS handshakes with data, varying sizes, replies
        for k in range(40):
            t = base + k * 2
            cport = 50000 + k
            packets.append((t, M.tcp(INTERNAL, cport, EXTERNAL, 443, 0x02)))         # SYN
            packets.append((t + 0.02, M.tcp(EXTERNAL, 443, INTERNAL, cport, 0x12)))  # SYN-ACK
            packets.append((t + 0.04, M.tcp(INTERNAL, cport, EXTERNAL, 443, 0x10)))  # ACK
            packets.append((t + 0.06, M.tcp(INTERNAL, cport, EXTERNAL, 443, 0x18, 300)))  # client data
            packets.append((t + 0.08, M.tcp(EXTERNAL, 443, INTERNAL, cport, 0x18, 900)))  # server data
        # QUIC-like UDP to 443 with replies and varying sizes
        for k in range(40):
            t = base + 200 + k * 2
            port = 50000 + k
            packets.append((t, M.udp(INTERNAL, port, EXTERNAL, 443, 400)))
            packets.append((t + 0.02, M.udp(EXTERNAL, 443, INTERNAL, port, 700)))
        text, _ = C.parse_capture(_pcap(packets))
        result = run_pipeline(text, "capture.pcap", is_capture=True)
        dos = {f["ip"] for f in result["flagged"] if f["attack_type"] == "dos"}
        self.assertNotIn(INTERNAL, dos,
                         f"{INTERNAL} was flagged for DoS despite normal HTTPS/QUIC traffic: {dos}")


class SynFloodStillDetected(unittest.TestCase):
    """Task 1 (c): the planted SYN flood is still detected on the capture path."""

    def test_syn_flood_still_detected_with_capture_flag(self):
        text, stats = C.parse_capture(M.to_pcap_bytes(M.build_packets()))
        result = run_pipeline(text, "sample_capture.pcap", is_capture=True)
        found = {(f["ip"], f["attack_type"]) for f in result["flagged"]}
        self.assertIn(("185.143.223.10", "dos"), found)


class OwnPCProtectionTests(unittest.TestCase):
    """Task 2: 'this capture is from my PC' suppresses own-IP inbound-attack findings."""

    def test_internal_syn_flood_not_flagged_when_own_pc(self):
        packets = []
        base = M.BASE + 3000
        for k in range(250):                                  # looks like a flood by count
            packets.append((base + k * 0.02,
                            M.tcp("10.0.0.5", 40000 + k, "203.0.113.50", 443, 0x02)))
        text, _ = C.parse_capture(_pcap(packets))
        without = run_pipeline(text, "a.pcap", is_capture=True, protect_own_ips=False)
        with_ = run_pipeline(text, "a.pcap", is_capture=True, protect_own_ips=True)
        self.assertTrue(any(f["ip"] == "10.0.0.5" and f["attack_type"] == "dos"
                            for f in without["flagged"]),
                        "without the option the flood should be detected")
        self.assertFalse(any(f["ip"] == "10.0.0.5" and f["attack_type"] == "dos"
                             for f in with_["flagged"]),
                         "with 'from my PC' the internal source is protected")


class IPv6Tests(unittest.TestCase):
    """Task 5: real IPv6 packets produce events instead of being dropped."""

    def test_ipv6_tcp_syn_is_parsed(self):
        text, stats = C.parse_capture(_pcap([_ipv6_tcp_syn("2001:db8::1", "2001:db8::2", 40000, 443)]))
        self.assertEqual(stats["skipped_ipv6"], 0)
        self.assertIn("SRC=2001:db8::1", text)
        self.assertIn("DST=2001:db8::2", text)
        self.assertIn("DPT=443", text)


class FallbackRiskTests(unittest.TestCase):
    """Task 3: with no AI available, high-impact findings keep block-eligible risk."""

    def test_dos_dns_exfil_risk_is_block_eligible_without_ai(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("GROQ_API_KEY", None)
            with mock.patch("ai_analyzer.requests.post",
                            side_effect=ConnectionError("offline")):
                text, _ = C.parse_capture(M.to_pcap_bytes(M.build_packets()))
                result = run_pipeline(text, "sample_capture.pcap", is_capture=False)
        by_type = {f["attack_type"]: f for f in result["flagged"]}
        for attack in ("dos", "dns_tunneling", "data_exfiltration"):
            self.assertIn(attack, by_type, f"{attack} should be detected")
            risk = by_type[attack]["risk_level"]
            self.assertIn(risk, ("high", "medium"),
                          f"{attack} risk {risk!r} is not block-eligible (rule generator skips 'low')")


if __name__ == "__main__":
    unittest.main()
