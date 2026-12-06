"""
generate_complex_logs.py
------------------------
Purpose: build two LARGE, realistic, hard-to-read demo logs that exercise
every feature of SentryLog AI at the same time:

  sample_logs/complex_firewall.log  -> UFW firewall log (3 hours): a full
        attack kill chain + many extra attackers + harmless look-alikes
        + broken lines.   Upload it on the HOME page.
  sample_logs/complex_access.log    -> Apache/Nginx access log: every web
        attack type, multi-stage attackers, a distributed brute force,
        harmless look-alikes + broken lines.   Upload it on /website.

Everything is fake (documentation IP ranges, invented sites). The same seed
always gives the same files, so results are repeatable for your demo.

Run:  py scripts/generate_complex_logs.py
"""
import sys as _sys
from pathlib import Path as _Path
ROOT = _Path(__file__).resolve().parent.parent      # the project folder
_sys.path.insert(0, str(ROOT))
import os
import random
from datetime import datetime, timedelta
from urllib.parse import quote

import generate_logs as G          # re-use the firewall line builder

OUT = str(ROOT / "sample_logs")
D = datetime(2026, 11, 14)         # day of the logs


def at(h, m=0, s=0):
    return D + timedelta(hours=h, minutes=m, seconds=s)


# ===================================================================== #
#  FIREWALL LOG
# ===================================================================== #
SERVER = G.SERVER                              # 192.168.1.5
INTERNAL = G.INTERNAL_HOSTS                    # 192.168.1.10 .. 30


def fw(lines, t, action, src, dst, proto="TCP", **kw):
    lines.append((t, G.ufw_line(t, action, src, dst, proto, **kw)))


def fw_background(lines):
    span = 180 * 60                            # 3 hours
    rt = lambda: D + timedelta(hours=9, seconds=random.uniform(0, span))
    for _ in range(900):                       # staff browsing
        t = rt()
        fw(lines, t, "ALLOW", random.choice(INTERNAL), random.choice(G.EXTERNAL_SITES),
           dport=random.choice([443] * 8 + [80] * 2),
           length=random.choice([60, 120, 400, 900, 1400]), syn=random.random() < .3)
    for _ in range(320):                       # DNS lookups
        t = rt()
        fw(lines, t, "ALLOW", random.choice(INTERNAL[:8]), G.DNS_SERVER, "UDP",
           dport=53, length=random.randint(70, 90))
    for h in INTERNAL[:8]:                     # NTP, perfectly regular (ignored port)
        t = at(9, random.randint(0, 5))
        while t < at(12):
            fw(lines, t, "ALLOW", h, "129.6.15.28", "UDP", dport=123, length=76)
            t += timedelta(seconds=1024)
    for _ in range(260):                       # real visitors to the website
        t = rt()
        ip = f"{random.choice([45, 62, 77, 89, 101, 176, 212])}.{random.randint(1, 250)}." \
             f"{random.randint(1, 250)}.{random.randint(1, 250)}"
        fw(lines, t, "ALLOW", ip, SERVER, dport=random.choice([80, 443]),
           length=random.randint(60, 1200), syn=True)
    for _ in range(150):                       # internet background noise
        t = rt()
        ip = f"{random.randint(100, 220)}.{random.randint(1, 250)}.{random.randint(1, 250)}.{random.randint(1, 250)}"
        fw(lines, t, "BLOCK", ip, SERVER,
           dport=random.choice([23, 445, 8080, 3389, 1433, 5900, 5060]), syn=True)
    for _ in range(10):                        # admin logs in over SSH
        fw(lines, rt(), "ALLOW", G.ADMIN_IP, SERVER, dport=22, length=52)
    for _ in range(12):                        # pings
        fw(lines, rt(), "ALLOW", random.choice(INTERNAL), G.DNS_SERVER, "ICMP",
           icmp_type=8, length=84)
    # HARMLESS LOOK-ALIKES (should NOT be flagged):
    t = at(9, 40)                              # file server talks to ONE host over SMB
    for _ in range(40):
        fw(lines, t, "ALLOW", INTERNAL[3], INTERNAL[4], dport=445, length=1400)
        t += timedelta(seconds=random.uniform(5, 40))
    t = at(10, 20)                             # backup job: regular-ish but jittery
    for _ in range(14):
        fw(lines, t, "ALLOW", INTERNAL[5], "52.84.150.11", dport=443, length=900)
        t += timedelta(seconds=random.uniform(40, 400))
    t = at(11, 5)                              # curious visitor: 6 ports, 5 SSH tries
    for p in (21, 22, 80, 443, 8080, 3306):
        fw(lines, t, "BLOCK", "192.0.2.200", SERVER, dport=p, syn=True)
        t += timedelta(seconds=3)
    for _ in range(5):
        fw(lines, t, "BLOCK", "192.0.2.200", SERVER, dport=22, syn=True)
        t += timedelta(seconds=8)


def fw_attacks(lines):
    # ---------- CAMPAIGN 1: full kill chain (all 10 attack types) ------------
    SCAN, BRUTE, C2 = "203.0.113.50", "198.51.100.23", "91.214.124.19"
    EXFIL, TUN_DNS, TUN_HOST = "185.234.219.7", "45.77.65.211", INTERNAL[11]
    t = at(9, 30)                                         # 1 port scan, 40 ports
    ports = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 161, 389, 443, 445,
             514, 587, 631, 873, 993, 995, 1080, 1433, 1521, 2049, 2375, 3000, 3306,
             3389, 4444, 5432, 5601, 5900, 5985, 6379, 8000, 8080, 8443, 9200, 27017]
    for p in ports:
        t += timedelta(seconds=random.uniform(.2, .6))
        fw(lines, t, "ALLOW" if p in (80, 443) else "BLOCK", SCAN, SERVER, dport=p, syn=True)
    t = at(9, 34)                                         # 2 brute force SSH, 45 tries
    for _ in range(45):
        fw(lines, t, "BLOCK", BRUTE, SERVER, dport=22, syn=True)
        t += timedelta(seconds=random.uniform(1, 3))
    t = at(9, 36, 30)                                     # 3 credential compromise
    for _ in range(4):
        fw(lines, t, "ALLOW", BRUTE, SERVER, dport=22, length=52)
        t += timedelta(seconds=4)
    t = at(9, 40)                                         # 4 lateral movement
    for h in INTERNAL[:9]:
        fw(lines, t, "ALLOW", SERVER, h, dport=random.choice([445, 5985, 3389]), syn=True)
        t += timedelta(seconds=random.uniform(8, 16))
    t = at(9, 45)                                         # 5 C2 beaconing, every 45 s
    for _ in range(36):
        fw(lines, t, "ALLOW", SERVER, C2, dport=8443, length=120)
        t += timedelta(seconds=45 + random.uniform(-2, 2))
    t = at(10, 20)                                        # 6 data exfiltration
    for _ in range(700):
        fw(lines, t, "ALLOW", SERVER, EXFIL, dport=443, length=1400)
        t += timedelta(seconds=.6)
    t = at(10, 35)                                        # 7 DNS tunneling
    for _ in range(150):
        fw(lines, t, "ALLOW", TUN_HOST, TUN_DNS, "UDP", dport=53,
           length=random.randint(180, 260))
        t += timedelta(seconds=.4)
    # ---------- OTHER ATTACKERS, MIXED IN AT THE SAME TIME --------------------
    t = at(10, 45)                                        # 8 DoS #1: SYN flood
    for _ in range(450):
        fw(lines, t, "BLOCK", "185.143.223.10", SERVER, dport=80, syn=True)
        t += timedelta(seconds=.02)
    t = at(11, 22)                                        #   DoS #2, other port
    for _ in range(160):
        fw(lines, t, "BLOCK", "203.0.113.99", SERVER, dport=443, syn=True)
        t += timedelta(seconds=.05)
    srcs = set()                                          # 9 DDoS, 80 sources
    while len(srcs) < 80:
        srcs.add(f"{random.randint(100, 220)}.{random.randint(1, 250)}."
                 f"{random.randint(1, 250)}.{random.randint(1, 250)}")
    for ip in sorted(srcs):                 # sorted: a set's order changes every run
        for _ in range(5):
            fw(lines, at(11, 50) + timedelta(seconds=random.uniform(0, 25)),
               "BLOCK", ip, SERVER, dport=443, syn=True)
    # low-and-slow RDP brute force (under the fast rule, caught by the slow rule)
    t = at(9, 50)
    for _ in range(30):
        fw(lines, t, "BLOCK", "198.51.100.7", SERVER, dport=3389, syn=True)
        t += timedelta(seconds=random.uniform(18, 30))
    # second credential compromise: RDP guesses, then a successful login
    t = at(10, 55)
    for _ in range(12):
        fw(lines, t, "BLOCK", "198.51.100.150", SERVER, dport=3389, syn=True)
        t += timedelta(seconds=random.uniform(10, 20))
    fw(lines, t, "ALLOW", "198.51.100.150", SERVER, dport=3389, length=52)
    # slow second scanner + a UDP sweep
    t = at(11, 8)
    for p in random.sample(range(1000, 9000), 18):
        fw(lines, t, "BLOCK", "192.0.2.88", SERVER, dport=p, syn=True)
        t += timedelta(seconds=random.uniform(1.5, 3.2))
    t = at(11, 12)
    for p in (53, 69, 123, 161, 500, 1900, 5353, 11211, 19132, 27015, 3478, 4500):
        fw(lines, t, "BLOCK", "192.0.2.89", SERVER, "UDP", dport=p, length=60)
        t += timedelta(seconds=2)
    # traffic spike (anomaly): one busy minute of mixed junk
    for _ in range(260):
        t = at(11, 35) + timedelta(seconds=random.uniform(0, 59))
        ip = f"{random.randint(100, 220)}.{random.randint(1, 250)}.{random.randint(1, 250)}.{random.randint(1, 250)}"
        fw(lines, t, "BLOCK", ip, SERVER, dport=random.choice([80, 443, 8080]), syn=True)


def write_firewall():
    random.seed(2026)
    lines = []
    fw_background(lines)
    fw_attacks(lines)
    lines.sort(key=lambda x: x[0])
    text = [l for _, l in lines]
    # broken lines scattered in (the parser must skip and count them)
    junk = ["", "-- MARK --", "kernel: random driver message, nothing to see",
            "Nov 14 10:11:12 sentry-host kernel: [ 1.0] [UFW BLOCK] SRC=",
            "\x00\x00\x00 corrupted block \x00",
            "Nov 14 99:99:99 sentry-host kernel: [UFW BLOCK] SRC=1.2.3.4 DST=5.6.7.8 DPT=22",
            "Nov 14 10:11:13 sentry-host sshd[1442]: Failed password for root from 1.2.3.4",
            "Nov 14 10:11:13 sentry-host kernel: [UFW AUDIT] IN=eth0 OUT= PROTO=TCP"]
    for _ in range(40):
        text.insert(random.randint(0, len(text)), random.choice(junk))
    path = os.path.join(OUT, "complex_firewall.log")
    with open(path, "w", newline="\n") as f:   # same file on Windows and Linux
        f.write("\n".join(text) + "\n")
    return path, len(text)


# ===================================================================== #
#  WEBSITE ACCESS LOG
# ===================================================================== #
UA_BROWSERS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 Chrome/124.0 Mobile Safari/537.36",
]
GOOD_PATHS = ["/", "/index.html", "/about", "/products", "/products/item-%d", "/blog",
              "/blog/post-%d", "/contact", "/cart", "/static/app.css", "/static/app.js",
              "/static/logo.png", "/images/banner-%d.jpg", "/api/products?page=%d",
              "/search?q=laptop", "/search?q=select+a+gift", "/account", "/faq"]
LEGIT_REFERRERS = ["-", "https://www.google.com/", "https://www.bing.com/",
                   "https://shop.example.com/", "https://t.co/abc"]


def web(lines, t, ip, method, url, status, size, ua, ref="-"):
    stamp = f"{t.day:02d}/{t:%b}/{t.year}:{t:%H:%M:%S} +0000"
    url = url.replace(" ", "%20").replace('"', "%22")     # real servers never log raw spaces
    lines.append((t, f'{ip} - - [{stamp}] "{method} {url} HTTP/1.1" {status} {size} "{ref}" "{ua}"'))


def web_background(lines):
    rt = lambda: D + timedelta(hours=9, seconds=random.uniform(0, 3 * 3600))
    visitors = [f"{random.choice([31, 45, 62, 77, 89, 101, 176, 212])}.{random.randint(1, 250)}."
                f"{random.randint(1, 250)}.{random.randint(1, 250)}" for _ in range(160)]
    for _ in range(5200):
        path = random.choice(GOOD_PATHS)
        if "%d" in path:
            path = path % random.randint(1, 60)
        web(lines, rt(), random.choice(visitors), random.choice(["GET"] * 9 + ["POST"]),
            path, random.choices([200, 304, 404, 301, 500], [80, 10, 6, 3, 1])[0],
            random.randint(300, 60000), random.choice(UA_BROWSERS),
            random.choice(LEGIT_REFERRERS))
    for _ in range(140):                       # Googlebot (a polite bot, not flagged)
        web(lines, rt(), "66.249.66.1", "GET", random.choice(GOOD_PATHS).replace("%d", "7"),
            200, random.randint(500, 40000),
            "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)")
    # HARMLESS LOOK-ALIKES
    t = at(10, 5)                              # real customer mistypes password 5 times
    for k in range(5):
        web(lines, t, "89.64.12.200", "POST", "/login", 401, 312, UA_BROWSERS[0],
            "https://shop.example.com/login")
        t += timedelta(seconds=9)
    web(lines, t, "89.64.12.200", "POST", "/login", 302, 0, UA_BROWSERS[0])
    for _ in range(25):                        # uptime monitor using curl (will be
        web(lines, rt(), "10.0.5.5", "GET", "/health", 200, 15, "curl/8.5.0")   # flagged as a bot: a known false positive)
    for _ in range(30):                        # ordinary searches
        web(lines, rt(), random.choice(visitors), "GET",
            "/search?q=how+to+choose+a+laptop", 200, 5400, random.choice(UA_BROWSERS))


def web_attacks(lines):
    SQLMAP = "sqlmap/1.7.11#stable (https://sqlmap.org)"
    # 1. SQL injection: 203.0.113.10 (sqlmap), many techniques, some URL-encoded
    sql = ["/products?id=1' OR '1'='1", "/products?id=1 UNION SELECT username,password FROM users--",
           "/products?id=1;DROP TABLE users", "/search?q=' AND SLEEP(5)--",
           "/api/products?id=1 AND 1=1", "/products?id=(SELECT CONCAT(user,0x3a,password) FROM mysql.user)",
           "/products?id=1 UNION ALL SELECT table_name FROM information_schema.tables",
           "/search?q=1' WAITFOR DELAY '0:0:5'--", "/products?id=1;EXEC xp_cmdshell('whoami')",
           "/products?id=1 AND BENCHMARK(5000000,MD5(1))", "/search?q=" + quote("' OR 'x'='x"),
           "/products?id=" + quote("1 UNION SELECT NULL,NULL,load_file('/etc/passwd')")]
    t = at(9, 20)
    for i in range(48):
        web(lines, t, "203.0.113.10", "GET", sql[i % len(sql)], random.choice([200, 500, 500, 403]),
            random.randint(200, 4000), SQLMAP)
        t += timedelta(seconds=random.uniform(.5, 4))
    # 2. XSS: 198.51.100.30, plain + encoded payloads
    xss = ["/search?q=<script>alert(1)</script>", "/search?q=%3Cscript%3Ealert(document.cookie)%3C/script%3E",
           "/comment?text=<img src=x onerror=alert(1)>", "/profile?name=<svg onload=alert(1)>",
           "/redirect?url=javascript:alert(1)", "/search?q=<iframe src=//evil.example>",
           "/comment?text=\"><script>eval(atob('YWxlcnQoMSk='))</script>",
           "/search?q=" + quote("<body onload=prompt(1)>")]
    t = at(9, 55)
    for i in range(32):
        web(lines, t, "198.51.100.30", "GET", xss[i % len(xss)], random.choice([200, 200, 400]),
            random.randint(500, 5000), UA_BROWSERS[3])
        t += timedelta(seconds=random.uniform(2, 12))
    # 3. Directory traversal: 192.0.2.60
    trav = ["/download?file=../../../../etc/passwd", "/download?file=..%2f..%2f..%2fetc%2fshadow",
            "/static/..%2e/..%2e/windows/win.ini", "/view?page=....//....//etc/passwd",
            "/download?file=%2e%2e/%2e%2e/%2e%2e/proc/self/environ", "/img?f=..\\..\\boot.ini",
            "/download?file=../wp-config.php", "/files/../../.htaccess"]
    t = at(10, 14)
    for i in range(30):
        web(lines, t, "192.0.2.60", "GET", trav[i % len(trav)], random.choice([400, 403, 404, 200]),
            random.randint(150, 3000), "Mozilla/5.0 (X11; Linux x86_64)")
        t += timedelta(seconds=random.uniform(1, 6))
    # 4a. Brute force login, one IP: 203.0.113.77 (WordPress), then it gets in
    t = at(10, 30)
    for _ in range(130):
        web(lines, t, "203.0.113.77", "POST", "/wp-login.php", 200, 4412, UA_BROWSERS[1])
        t += timedelta(seconds=random.uniform(.4, 1.4))
    web(lines, t, "203.0.113.77", "POST", "/wp-login.php", 302, 0, UA_BROWSERS[1])
    web(lines, t + timedelta(seconds=2), "203.0.113.77", "GET", "/wp-admin/", 200, 20500, UA_BROWSERS[1])
    # 4b. DISTRIBUTED brute force: 14 IPs, each stays just under any per-IP limit
    t0 = at(11, 2)
    for k in range(14):
        ip = f"45.{140 + k}.{random.randint(1, 250)}.{random.randint(1, 250)}"
        t = t0 + timedelta(seconds=random.uniform(0, 20))
        for _ in range(10):
            web(lines, t, ip, "POST", "/api/login", 401, 64, "okhttp/4.12.0")
            t += timedelta(seconds=random.uniform(2, 5))
    # 5a. HTTP flood (High): 198.51.100.99, 700 requests in ~9 s
    t = at(11, 20)
    for _ in range(700):
        web(lines, t, "198.51.100.99", "GET", "/search?q=" + str(random.randint(1, 99999)),
            random.choice([200, 503, 503]), random.randint(100, 900), UA_BROWSERS[0])
        t += timedelta(seconds=.013)
    # 5b. HTTP flood (Medium): 192.0.2.150, 360 requests spread over ~55 s
    t = at(11, 41)
    for _ in range(360):
        web(lines, t, "192.0.2.150", "GET", "/api/products?page=1", 200, 8000, UA_BROWSERS[2])
        t += timedelta(seconds=.15)
    # 6. Sensitive files & admin paths: 192.0.2.44
    sens = ["/.env", "/.git/config", "/.git/HEAD", "/backup.sql", "/db_backup.zip",
            "/phpinfo.php", "/server-status", "/phpmyadmin/", "/actuator/env", "/admin/",
            "/wp-config.php.bak", "/.aws/credentials", "/.ssh/id_rsa", "/.htpasswd",
            "/manager/html", "/console/", "/.DS_Store", "/administrator/"]
    t = at(9, 10)
    for p in sens * 2:
        web(lines, t, "192.0.2.44", "GET", p, random.choice([404, 404, 403, 200]),
            random.randint(150, 900), UA_BROWSERS[3])
        t += timedelta(seconds=random.uniform(.3, 2))
    # 7. Scanner / bot user-agents
    for ip, ua, n in (("203.0.113.123", "Nikto/2.5.0", 60), ("198.51.100.77", "python-requests/2.31.0", 45),
                      ("192.0.2.31", "-", 25), ("203.0.113.200", "Go-http-client/1.1", 30),
                      ("198.51.100.5", "Wget/1.21", 12)):
        t = D + timedelta(hours=9, minutes=random.randint(0, 150))
        for _ in range(n):
            web(lines, t, ip, "GET", random.choice(GOOD_PATHS).replace("%d", "3"), 200,
                random.randint(300, 20000), ua)
            t += timedelta(seconds=random.uniform(.5, 5))
    # 8. ONE attacker, EVERY stage (recon -> probing -> injection -> traversal)
    ME = "45.155.205.233"
    t = at(10, 0)
    for _ in range(20):                                    # recon with scanner UA
        web(lines, t, ME, "GET", random.choice(GOOD_PATHS).replace("%d", "9"), 200, 1200, "Mozilla/5.0 zgrab/0.x")
        t += timedelta(seconds=1)
    for p in ("/.env", "/.git/config", "/admin/", "/phpmyadmin/", "/backup.zip"):
        web(lines, t, ME, "GET", p, 404, 200, "Mozilla/5.0 zgrab/0.x"); t += timedelta(seconds=1)
    for p in ("/products?id=1' OR 1=1--", "/products?id=1 UNION SELECT 1,2,3--"):
        web(lines, t, ME, "GET", p, 500, 900, "Mozilla/5.0 zgrab/0.x"); t += timedelta(seconds=2)
    for p in ("/download?file=../../../../etc/passwd", "/search?q=<script>alert(1)</script>"):
        web(lines, t, ME, "GET", p, 403, 300, "Mozilla/5.0 zgrab/0.x"); t += timedelta(seconds=2)


def write_access():
    random.seed(7)
    lines = []
    web_background(lines)
    web_attacks(lines)
    lines.sort(key=lambda x: x[0])
    text = [l for _, l in lines]
    junk = ["", "this is not a log line", '1.2.3.4 - - [bad date] "GET / HTTP/1.1" 200 5',
            '10.0.0.1 - - [14/Nov/2026:10:00:00 +0000] "BROKEN REQUEST',
            "\x00\x01 binary \x02", '203.0.113.5 - - [14/Nov/2026:10:00:00 +0000] "" 400 0',
            "2026-11-14 10:00:00 [error] upstream timed out (110)"]
    for _ in range(40):
        text.insert(random.randint(0, len(text)), random.choice(junk))
    path = os.path.join(OUT, "complex_access.log")
    with open(path, "w", newline="\n") as f:   # same file on Windows and Linux
        f.write("\n".join(text) + "\n")
    return path, len(text)


if __name__ == "__main__":
    os.makedirs(OUT, exist_ok=True)
    for path, n in (write_firewall(), write_access()):
        print(f"{path}: {n} lines, {os.path.getsize(path) / 1e6:.2f} MB")
