"""
thresholds.py
-------------
All detection limits (thresholds) in one place.

Keeping them here makes them easy to document in the report and easy to tune:
change a number here and detector.py does not need to be touched.

All time windows are in seconds.
"""

MAX_EVIDENCE = 5          # how many raw log lines to keep as evidence per finding

# 1. Brute force: one IP tried a login port this many times inside the window
BRUTE_PORTS = {21, 22, 23, 3389}      # FTP, SSH, Telnet, RDP
BRUTE_ATTEMPTS = 8
BRUTE_WINDOW = 60
# Slow ("low-and-slow") brute force: fewer tries per minute, but steady for minutes.
SLOW_BRUTE_ATTEMPTS = 20
SLOW_BRUTE_WINDOW = 600

# 2. Port scan: one IP tried this many DIFFERENT ports on one target inside the window
SCAN_UNIQUE_PORTS = 10
SCAN_WINDOW = 60

# 3. DoS: this many packets from one source to one target inside the window
DOS_PACKETS = 100
DOS_WINDOW = 10

# Capture-specific overrides, consulted only when the upload is a Wireshark
# capture (is_capture=True). A capture is not a firewall log: it carries
# retransmissions, duplicate frames and chatty sessions, so raw packet counts
# inflate. The capture bar is therefore higher; the real discrimination for
# captures is the flood *signature* in detector.detect_dos() (mostly bare SYNs,
# no ACKs/replies, tiny uniform packets), not the count alone. Firewall-log
# numbers above are intentionally left untouched.
CAPTURE_THRESHOLDS = {
    "DOS_PACKETS": 200,   # capture streams inflate counts; need more packets
    "DOS_WINDOW": 10,     # same observation window (10 s)
    # A normal PC uploads far more than a server's firewall log shows: photos,
    # video calls (1-3 MB a minute), cloud sync. 200 KB flagged ordinary HTTPS
    # uploads, so in a capture ALL data from one device to the outside is
    # added up and only a really large amount in 5 minutes is reported.
    "EXFIL_BYTES": 20_000_000,   # 20 MB in EXFIL_WINDOW
}

# 4. DDoS: this many DIFFERENT source IPs and packets hitting one target inside the window
DDOS_SOURCES = 15
DDOS_PACKETS = 60
DDOS_WINDOW = 30

# 5. Data exfiltration: bytes (sum of packet LEN) sent from an internal host to one
#    external IP inside the window
EXFIL_BYTES = 200_000
EXFIL_WINDOW = 300

# 6. DNS tunneling: many packets to port 53 AND a large average packet size
DNS_PACKETS = 40
DNS_WINDOW = 60
DNS_AVG_LEN = 150

# 7. Lateral movement: one internal host contacted this many DIFFERENT internal hosts
#    on administrative ports inside the window
LATERAL_PORTS = {22, 135, 139, 445, 3389, 5985, 5986}   # SSH, RPC, NetBIOS, SMB, RDP, WinRM
LATERAL_HOSTS = 4
LATERAL_WINDOW = 300

# 8. C2 beaconing: an internal host connects to the same external IP:port at regular intervals
BEACON_MIN_CONNECTIONS = 8     # at least this many connections
BEACON_MIN_GAP = 5             # packets closer than this (seconds) count as one connection
BEACON_MIN_INTERVAL = 10       # average gap must be at least this many seconds
BEACON_MAX_INTERVAL = 900      # and at most this many seconds
BEACON_MAX_JITTER = 0.15       # gap variation (std/mean) below this means "regular"
BEACON_IGNORE_PORTS = {53, 123}  # DNS and NTP are regular by nature

# 9. Credential compromise: this many BLOCKed attempts followed by an ALLOW from the same IP
CRED_AUTH_PORTS = {21, 22, 3389}
CRED_FAILS = 5
CRED_WINDOW = 600

# 10. Network anomaly: events per minute far above the normal level
ANOMALY_Z = 3.5            # modified z-score limit
ANOMALY_MIN_COUNT = 30     # the minute must have at least this many events
ANOMALY_MIN_EVENTS = 50    # the whole file must have at least this many events
ANOMALY_MAX_MINUTES = 20000
