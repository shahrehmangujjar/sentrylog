"""
website_detector.py
-------------------
Purpose: take the requests produced by website_log_parser.py and detect common
web attacks. The style matches detector.py: one function per detection, all of
them listed in ALL_DETECTORS, and analyze_requests() runs them one by one so a
broken detector never stops the others.

Detected types
--------------
sql_injection        suspicious SQL syntax in the URL / query
xss                  script tags, event handlers, javascript: URLs
path_traversal       ../ and encoded traversal, /etc/passwd, wp-config.php
brute_force_login    repeated POSTs to a login endpoint
http_flood           a very high request rate from one IP
distributed_http_flood  a sudden spike on one page from MANY IPs (DDoS)
sensitive_path       requests for .env, .git, backups, admin pages
suspicious_user_agent  scanners, bots and empty user agents
command_injection    shell commands in the URL (;cat, | whoami, $( ), ...)
ssrf                 a parameter pointing the server at an internal address
webshell             a script in an upload folder run with ?cmd= (or uploaded, then opened)
crlf_injection       %0d%0a + a header name in the URL (HTTP response splitting)
http_method_abuse    TRACE / TRACK / CONNECT / PUT / DELETE / PATCH outside the API
malformed_request    lines with an IP but a request that can't be read

When one address has a specific finding, its "suspicious user agent" finding
is kept but marked low priority and linked to the main finding (see
analyze_requests), so the generic label never hides the real attack.

Every finding has: type, attack_name, source_ip, endpoint, timestamp,
hit_count, severity, confidence, evidence, explanation, details.
"""
from __future__ import annotations

import re
from collections import Counter, defaultdict
from statistics import median
from urllib.parse import parse_qsl, unquote, urlsplit

from website_log_parser import parse_access_log

# --------------------------------------------------------------------------
# Tuning limits (kept in one place, like thresholds.py for the firewall side)
# --------------------------------------------------------------------------
MAX_EVIDENCE = 5                 # raw log lines kept per finding

# Brute force: POSTs to a login path from ONE address.
BRUTE_FORCE_ATTEMPTS_ANY_SPEED = 8   # >= 8 login POSTs in the window -> High (the original rule)
BRUTE_FORCE_ATTEMPTS = 5         # >= 5 login POSTs inside the window at machine speed -> High
BRUTE_FORCE_WINDOW = 60          # seconds
BRUTE_FORCE_MAX_GAP = 3          # ... at machine speed: median gap between attempts <= 3 s.
                                 # A person retyping a password is slower, so a customer
                                 # who mistypes 5 times is not called an attacker.
                                 # (Set to 60 to switch this condition off.)
TAKEOVER_MIN_FAILS = 3           # >= 3 failed logins, then a success -> "possible account takeover"
LOGIN_FAIL_STATUS = {401, 403}   # failed login (a 200 that is followed by another try also counts)
LOGIN_OK_STATUS = {200, 302}     # successful login (302 = redirect after login)
BRUTE_TOOL_ATTEMPTS = 3          # >= 3 login POSTs with a password-guessing tool's user agent
BRUTE_TOOLS = ("hydra", "medusa", "ncrack", "patator", "thc-")

FLOOD_WINDOW = 10                # short burst window
FLOOD_REQUESTS = 100             # requests in FLOOD_WINDOW -> High
FLOOD_WINDOW_60 = 60             # longer window
FLOOD_REQUESTS_60 = 300          # requests in FLOOD_WINDOW_60 -> Medium
# Small logs: short, sharp bursts from ONE address (both -> High).
FLOOD_SHORT_WINDOW = 5           # seconds
FLOOD_SAME_PATH_5S = 10          # >= 10 requests to the SAME path in 5 s. Same path is
                                 # required: a browser loading one page asks for many
                                 # DIFFERENT files (css, js, images) at once.
FLOOD_ERRORS_5S = 15             # >= 15 requests in 5 s ...
FLOOD_ERROR_SHARE = 0.5          # ... where more than half got a 4xx/5xx answer

# Distributed flood (DDoS): the per-IP rule above misses hundreds of IPs that
# send only 1-2 requests each. So requests are NOT counted per IP: ALL requests
# to one path are counted, and compared with that path's NORMAL rate.
#   normal rate = median number of requests to the path per 10 s window,
#                 over the whole log, ignoring windows with no request to it.
# A path is flagged when a 10 s or a 60 s window gets far more than normal:
DIST_FLOOD_SLOT = 10             # seconds per window used to measure the normal rate
DIST_FLOOD_RATIO = 10            # at least 10x the normal rate ...
DIST_FLOOD_MIN_10S = 30          # ... AND at least 30 requests in 10 s,
DIST_FLOOD_WINDOW_60 = 60        # ... OR (still 10x normal) at least 100 requests in 60 s
DIST_FLOOD_MIN_60S = 100
# If ONE address sent half or more of the burst, it is the ordinary per-IP
# "HTTP flood" above, not a distributed one, so it is not reported twice.
DIST_FLOOD_MAX_ONE_IP_SHARE = 0.5
# 503 "Service Unavailable" answers in the burst are EXTRA evidence (the server
# was struggling); they are reported, but never required.
DIST_FLOOD_503_SHARE = 0.10      # 10%+ answers were 503/504 -> confidence "likely"
# Spoofed-IP floods: many addresses with only one request each.
DIST_FLOOD_MIN_IPS = 20          # >= 20 different IPs on the SAME path within 10 s
                                 # (and >= DIST_FLOOD_RATIO x the path's normal number of IPs,
                                 # so a busy but steady page is not flagged)
DIST_ERROR_MIN = 5               # OR >= 5 answers 503/504 ...
DIST_ERROR_MIN_IPS = 5           # ... to >= 5 different IPs within 10 s (server overloaded)
DIST_PATH_MIN_IPS = 5            # a page is part of the flood if >= 5 IPs hit it in the burst

# --------------------------------------------------------------------------
# Signature lists. Patterns run against the DECODED url, so %3Cscript and
# %27%20OR%20... are seen as their real characters.
# --------------------------------------------------------------------------
SQLI_PATTERNS = [
    (r"union\s+(?:all\s+)?select", "UNION SELECT"),
    (r"\bselect\b.+\bfrom\b", "SELECT ... FROM"),
    (r"\b(?:or|and)\b\s+\d+\s*=\s*\d+", "numeric tautology (OR 1=1)"),
    (r"\b(?:or|and)\b\s+['\"]?\w+['\"]?\s*=\s*['\"]?\w+", "string tautology (OR 'a'='a')"),
    (r"['\"]\s*(?:or|and)\s+['\"]", "quote followed by OR/AND"),
    (r"\bsleep\s*\(", "SLEEP()"),
    (r"\bbenchmark\s*\(", "BENCHMARK()"),
    (r"\bpg_sleep\s*\(", "pg_sleep()"),
    (r"\bwaitfor\s+delay\b", "WAITFOR DELAY"),
    (r"\binformation_schema\b", "information_schema"),
    (r"\bconcat\s*\(", "CONCAT()"),
    (r"\bload_file\s*\(", "LOAD_FILE()"),
    (r"\binto\s+(?:out|in)file\b", "INTO OUTFILE"),
    (r"\bxp_cmdshell\b", "xp_cmdshell"),
    (r"\bdrop\s+table\b", "DROP TABLE"),
]

XSS_PATTERNS = [
    (r"<\s*script", "<script> tag"),
    (r"</\s*script", "</script> tag"),
    (r"javascript\s*:", "javascript: URL"),
    (r"on(?:error|load|click|mouseover|focus|blur|submit|change|input|keydown|keyup)\s*=",
     "inline event handler"),
    (r"<\s*iframe", "<iframe> tag"),
    (r"<\s*svg", "<svg> tag"),
    (r"<\s*img[^>]*\bon\w+\s*=", "img with event handler"),
    (r"document\.(?:cookie|location)", "document.cookie/location"),
    (r"\beval\s*\(", "eval()"),
    (r"\balert\s*\(", "alert()"),
    (r"\bprompt\s*\(", "prompt()"),
    (r"\bconfirm\s*\(", "confirm()"),
    (r"expression\s*\(", "CSS expression()"),
]

# Directory traversal = going UP out of the web folder: "../" or "..\" in any
# form. The URL is decoded TWICE first, so %2e%2e%2f, ..%2f, ..%5c and the
# double-encoded %252e%252e%252f all become "../" or "..\" before matching.
TRAVERSAL_UP = re.compile(r"\.\.[/\\]")
# ... OR a system file given directly as a parameter value: ?file=/etc/passwd
TRAVERSAL_SYSTEM_FILE = re.compile(
    r"(?:^|[?&])[^=&]*=\s*(?:/etc/(?:passwd|shadow)|[^&]*\b(?:win|boot)\.ini)\s*(?:&|$)", re.I)

# Shell commands hidden in a URL (command injection). Checked on the decoded URL.
_SHELL_CMD = r"(?:cat|ls|id|whoami|uname|pwd|wget|curl|nc|ncat|bash|sh|ping|echo)"
CMDI_PATTERNS = [
    (r";\s*" + _SHELL_CMD + r"\b", "; command"),
    (r"\|\|?\s*" + _SHELL_CMD + r"\b", "| command"),
    (r"&&\s*" + _SHELL_CMD + r"\b", "&& command"),
    (r"`[^`]+`", "`backtick` command"),
    (r"\$\([^)]*\)", "$( ) command"),
    (r"/bin/(?:ba)?sh\b", "/bin/sh"),
    (r"\bcmd(?:\.exe)?\s*/c\b|\bcmd\.exe\b", "cmd.exe"),
    (r"\bpowershell(?:\.exe)?\b", "powershell"),
    (r"\bnc(?:at)?\s+(?:-\w+\s+)*-e\b", "nc -e (reverse shell)"),
    (r"\b(?:wget|curl)\b[^|]*\|\s*(?:ba)?sh\b", "download piped to sh"),
]

# SSRF: a parameter that makes the server fetch an INTERNAL address.
SSRF_METADATA = re.compile(r"169\.254\.169\.254|metadata\.google\.internal", re.I)
SSRF_TARGET = re.compile(
    r"^(?:(?:https?|ftp)://)?(?:[^@/]*@)?"               # optional scheme and user@
    r"(?:\[?::1\]?|localhost|127(?:\.\d{1,3}){3}|0\.0\.0\.0|10(?:\.\d{1,3}){3}|"
    r"192\.168(?:\.\d{1,3}){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2}|"
    r"169\.254\.169\.254|metadata\.google\.internal)"
    r"(?:[:/?#]|$)", re.I)
SSRF_SCHEME = re.compile(r"^(?:gopher|file|dict)://", re.I)

# Webshell: a server script inside a folder for uploads / static files.
WEBSHELL_PATH = re.compile(r"/(?:uploads?|files|images|tmp)/(?:[^/]+/)*[^/]+\.(?:php\d?|phtml|jsp|jspx|aspx?)$", re.I)
WEBSHELL_PARAMS = {"cmd", "exec", "c", "shell", "command", "execute"}
WEBSHELL_COMMAND = re.compile(r"^(?:id|whoami|uname|ls|dir|cat|pwd|ipconfig|ifconfig|net\s|wget|curl)\b", re.I)
UPLOAD_DIR = re.compile(r"/(?:uploads?|files|images|tmp)(?:/|$)", re.I)

# CRLF injection: a line break followed by a header name, inside the URL.
CRLF_RE = re.compile(r"(?:%0d%0a|%0a|%0d|\r\n|\r|\n)\s*(?:set-cookie|location|content-type|content-length|refresh)\s*:", re.I)

# HTTP method abuse
RISKY_METHODS = {"TRACE", "TRACK", "CONNECT", "PUT", "DELETE", "PATCH"}
NORMAL_METHODS = {"GET", "POST", "HEAD"}
API_PATH = re.compile(r"^/api(?:/|$)", re.I)

# (regex, label, category, severity)  category: "file" or "admin"
SENSITIVE_PATHS = [
    (r"(^|/)\.env($|[./])", "environment file (.env)", "file", "High"),
    (r"(^|/)\.git(/|$)", ".git directory", "file", "High"),
    (r"(^|/)\.svn(/|$)", ".svn directory", "file", "High"),
    (r"(^|/)\.htpasswd($|[./])", ".htpasswd", "file", "High"),
    (r"(^|/)\.aws(/|$)", ".aws directory", "file", "High"),
    (r"(^|/)\.ssh(/|$)", ".ssh directory", "file", "High"),
    (r"(^|/)id_rsa($|[^a-z0-9])", "SSH private key (id_rsa)", "file", "High"),
    (r"(^|/)\.ds_store", ".DS_Store", "file", "Medium"),
    (r"(^|/)wp-config\.php", "WordPress configuration", "file", "High"),
    (r"(^|/)[^/]*\.(sql|bak|old|orig|save|swp|zip|tar|gz|rar|7z)($|\?)",
     "backup/archive file", "file", "Medium"),
    (r"(^|/)phpinfo\.php", "phpinfo page", "file", "Medium"),
    (r"(^|/)(?:backup|backups|dump|database)(?:/|\.|$)", "backup directory", "file", "Medium"),
    (r"(^|/)server-status", "Apache server-status", "admin", "Medium"),
    (r"(^|/)actuator(/|$)", "framework actuator endpoint", "admin", "Medium"),
    (r"(^|/)(?:admin|administrator|wp-admin|phpmyadmin|pma|console)(?:/|$|\.)",
     "admin path", "admin", "Medium"),
    (r"(^|/)manager/html", "Tomcat manager", "admin", "Medium"),
    (r"(^|/)wp-login\.php", "WordPress login", "admin", "Medium"),
]

SUSPICIOUS_UA_TOKENS = [
    "sqlmap", "nikto", "nmap", "masscan", "zgrab", "dirbuster", "gobuster",
    "wfuzz", "wpscan", "nessus", "acunetix", "netsparker", "burp",
    "python-requests", "python-urllib", "curl", "wget", "libwww-perl",
    "httpclient", "go-http-client", "okhttp", "scrapy",
    "hydra", "medusa", "havij",
]

LOGIN_RE = re.compile(
    r"(^|/)(?:login|signin|sign-in|auth|authenticate|wp-login\.php|"
    r"admin/login|api/login|account/login|administrator)(?:\.|/|$)",
    re.I,
)

SEVERITY_RANK = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}


# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------
def group_by(requests, key_fn):
    """Split requests into groups by some key (for example the source IP)."""
    groups = defaultdict(list)
    for r in requests:
        groups[key_fn(r)].append(r)
    return groups


def _decode_twice(url):
    """Decode a URL two times: %252e -> %2e -> '.' (catches double encoding)."""
    return unquote(unquote(url or ""))


def is_command_injection(r):
    """True if a request carries a shell command (see CMDI_PATTERNS).
    A webshell request (?cmd=id on an uploaded script) is reported as webshell
    instead: the command is just the shell's normal input."""
    if is_webshell_request(r):
        return False
    text = f"{r['decoded_url']} {r['decoded_url_plus']}"
    return any(re.search(pattern, text, re.I) for pattern, _label in CMDI_PATTERNS)


def _param_values(r):
    """The decoded values of the query parameters (?a=1&b=2 -> ["1", "2"])."""
    try:
        return [(k.lower(), v.strip()) for k, v in parse_qsl(r["query"], keep_blank_values=True)]
    except ValueError:
        return []


def is_webshell_request(r):
    """A script in an upload folder, run with a command-like parameter."""
    if not WEBSHELL_PATH.search(r["path"]):
        return False
    return any(k in WEBSHELL_PARAMS or WEBSHELL_COMMAND.search(v) for k, v in _param_values(r))


def ssrf_signature(r):
    """Which internal target a parameter points at, or None.
    Command injection on the same line wins ("host=127.0.0.1;cat ...")."""
    if is_command_injection(r):
        return None
    for _key, value in _param_values(r):
        if SSRF_SCHEME.search(value):
            return value.split(":", 1)[0].lower() + ":// scheme"
        if SSRF_TARGET.search(value):
            return "cloud metadata address" if SSRF_METADATA.search(value) else "internal address"
    return None


def traversal_signature(r):
    """Which kind of traversal a request shows, or None.
    A line that is command injection is never ALSO called traversal:
    "...;cat /etc/passwd" is one attack (the more serious one), not two."""
    if is_command_injection(r):
        return None
    url = _decode_twice(r["url"])
    if TRAVERSAL_UP.search(url):
        return "../ or ..\\ (parent folder)"
    if TRAVERSAL_SYSTEM_FILE.search(url):
        return "system file as a parameter"
    return None


def _sorted(evs):
    return sorted(evs, key=lambda e: e["time"])


def _max_in_window(evs, window_sec):
    """Busiest sliding window: (count, start_index, end_index)."""
    best = (0, 0, 0)
    left = 0
    for right, e in enumerate(evs):
        while (e["time"] - evs[left]["time"]).total_seconds() > window_sec:
            left += 1
        count = right - left + 1
        if count > best[0]:
            best = (count, left, right)
    return best


def _top_path(evs):
    """Most requested path in this group (used as the finding's endpoint)."""
    return Counter(r["path"] for r in evs).most_common(1)[0][0]


def _endpoint_sample(evs, limit=5):
    seen = []
    for r in evs:
        if r["path"] not in seen:
            seen.append(r["path"])
        if len(seen) >= limit:
            break
    return seen


def pick_evidence(evs):
    """Keep the first and last lines (skip the middle) so evidence stays short."""
    lines = [r["raw"] for r in evs]
    if len(lines) <= MAX_EVIDENCE:
        return lines
    return lines[: MAX_EVIDENCE - 2] + lines[-2:]


def make_finding(ftype, attack_name, severity, confidence, evs, source_ip,
                 endpoint, explanation, details=None):
    """Every detection returns the same dictionary shape (ready for JSON)."""
    evs = _sorted(evs)
    return {
        "type": ftype,
        "attack_name": attack_name,
        "severity": severity,          # Low / Medium / High / Critical
        "confidence": confidence,      # likely / possible
        "source_ip": source_ip,
        "endpoint": endpoint,
        "timestamp": evs[0]["time_str"],
        "hit_count": len(evs),
        "first_seen": evs[0]["time_str"],
        "last_seen": evs[-1]["time_str"],
        "first_seen_iso": evs[0]["timestamp"],
        "last_seen_iso": evs[-1]["timestamp"],
        "evidence": pick_evidence(evs),
        "explanation": explanation,
        "details": details or {},
        # Which log lines matched (lets the attacker card count UNIQUE lines).
        "line_nos": sorted({r["line_no"] for r in evs if r.get("line_no")}),
    }


# --------------------------------------------------------------------------
# 1. SQL injection
# --------------------------------------------------------------------------
def detect_sql_injection(requests):
    found = []
    for src, evs in group_by(requests, lambda r: r["source_ip"]).items():
        hits, signatures = [], []
        for r in evs:
            text = f"{r['decoded_url']} {r['decoded_url_plus']}"
            for pattern, label in SQLI_PATTERNS:
                if re.search(pattern, text, re.I):
                    if label not in signatures:
                        signatures.append(label)
                    hits.append(r)
                    break
        if hits:
            found.append(make_finding(
                "sql_injection", "SQL injection attempt", "High", "likely",
                hits, src, _top_path(hits),
                f"{src} sent {len(hits)} request(s) containing SQL syntax "
                f"({', '.join(signatures[:4])}). That is a common attempt to "
                "read or change database contents through a web form or URL. "
                "Check the endpoint's input handling and consider blocking the IP.",
                {"signatures": signatures, "endpoints": _endpoint_sample(hits)},
            ))
    return found


# --------------------------------------------------------------------------
# 2. Cross-site scripting (XSS)
# --------------------------------------------------------------------------
def detect_xss(requests):
    found = []
    for src, evs in group_by(requests, lambda r: r["source_ip"]).items():
        hits, signatures = [], []
        for r in evs:
            text = f"{r['decoded_url']} {r['decoded_url_plus']}"
            for pattern, label in XSS_PATTERNS:
                if re.search(pattern, text, re.I):
                    if label not in signatures:
                        signatures.append(label)
                    hits.append(r)
                    break
        if hits:
            found.append(make_finding(
                "xss", "Cross-site scripting (XSS) attempt", "High", "likely",
                hits, src, _top_path(hits),
                f"{src} sent {len(hits)} request(s) containing script or event "
                f"handler code ({', '.join(signatures[:4])}). If the site echoes "
                "that input into a page, the script can run in another user's "
                "browser. Encode output and add a Content-Security-Policy.",
                {"signatures": signatures, "endpoints": _endpoint_sample(hits)},
            ))
    return found


# --------------------------------------------------------------------------
# 3. Directory traversal
# --------------------------------------------------------------------------
def detect_path_traversal(requests):
    found = []
    for src, evs in group_by(requests, lambda r: r["source_ip"]).items():
        hits, signatures = [], []
        for r in evs:
            label = traversal_signature(r)
            if label:
                if label not in signatures:
                    signatures.append(label)
                hits.append(r)
        if hits:
            found.append(make_finding(
                "path_traversal", "Directory traversal attempt", "High", "likely",
                hits, src, _top_path(hits),
                f"{src} requested {len(hits)} path(s) with parent-directory "
                f"traversal ({', '.join(signatures[:4])}). This tries to read "
                "files outside the web root, such as /etc/passwd. Reject paths "
                "containing .. and serve only from a fixed document root.",
                {"signatures": signatures, "endpoints": _endpoint_sample(hits)},
            ))
    return found


# --------------------------------------------------------------------------
# 4. Brute-force login (repeated POSTs to a login endpoint)
# --------------------------------------------------------------------------
def _is_login_post(r):
    return r["method"] == "POST" and bool(LOGIN_RE.search(r["path"]))


def _machine_speed(evs):
    """True if the attempts come faster than a person types (median gap)."""
    if len(evs) < 2:
        return False
    gaps = [(b["time"] - a["time"]).total_seconds() for a, b in zip(evs, evs[1:])]
    return median(gaps) <= BRUTE_FORCE_MAX_GAP


def _takeover(evs):
    """Failed logins followed by a success: returns (fails, success request) or None.
    A failure is 401/403, or a 200 that is followed by ANOTHER login try (many
    sites answer 200 with "wrong password" on the same form). The success is a
    200/302 that is the LAST try in the run."""
    fails = 0
    for k, r in enumerate(evs):
        last = k == len(evs) - 1
        if r["status"] in LOGIN_FAIL_STATUS or (r["status"] == 200 and not last):
            fails += 1
        elif last and r["status"] in LOGIN_OK_STATUS and fails >= TAKEOVER_MIN_FAILS:
            return fails, r
    return None


def detect_brute_force_login(requests):
    found = []
    posts = [r for r in requests if _is_login_post(r)]
    for src, evs in group_by(posts, lambda r: r["source_ip"]).items():
        evs = _sorted(evs)
        n, i, j = _max_in_window(evs, BRUTE_FORCE_WINDOW)
        win = evs[i:j + 1]
        fast = _machine_speed(win)
        agents = {(r["user_agent"] or "").lower() for r in win}
        tool = next((t for t in BRUTE_TOOLS for a in agents if t in a), None)

        # Four ways to be a brute force (any one is enough):
        many = n >= BRUTE_FORCE_ATTEMPTS_ANY_SPEED                     # 8+ tries, any speed
        many_fast = n >= BRUTE_FORCE_ATTEMPTS and fast                 # 5+ tries at machine speed
        takeover = _takeover(win) if fast else None                   # 3+ fails, then success
        tool_run = tool and len(agents) == 1 and n >= BRUTE_TOOL_ATTEMPTS   # Hydra & co.
        if not (many or many_fast or takeover or tool_run):
            continue

        statuses = Counter(r["status"] for r in win)
        name = "Login brute-force" + (" (possible account takeover)" if takeover else "")
        text = (f"{src} made {n} POST requests to a login page within {BRUTE_FORCE_WINDOW} "
                "seconds. Repeated login posts from one IP are password guessing.")
        if takeover:
            fails, ok = takeover
            text += (f" After {fails} failed tries the login SUCCEEDED (status {ok['status']} at "
                     f"{ok['time_str']}): the account may now be in the attacker's hands. Reset "
                     "that password and end its sessions.")
        if tool:
            text += f" The user agent is the password-guessing tool '{tool}'."
        text += (" Rate-limit the login endpoint, consider multi-factor authentication, "
                 "and block the IP if it continues.")
        # The success is the LAST try in the window, and the evidence always keeps
        # the last lines (pick_evidence), so the success line is in the evidence.
        found.append(make_finding(
            "brute_force_login", name, "High", "likely", win,
            src, _top_path(win), text,
            {"attempts": n, "window_sec": BRUTE_FORCE_WINDOW, "status_codes": dict(statuses),
             "endpoints": _endpoint_sample(win), "account_takeover": bool(takeover),
             "success_line": takeover[1]["raw"] if takeover else "", "tool": tool or ""},
        ))
    return found


# --------------------------------------------------------------------------
# 5. HTTP flood (very high request rate from one IP)
# --------------------------------------------------------------------------
def detect_http_flood(requests):
    found = []
    for src, evs in group_by(requests, lambda r: r["source_ip"]).items():
        evs = _sorted(evs)
        n10, i10, j10 = _max_in_window(evs, FLOOD_WINDOW)
        n60, i60, j60 = _max_in_window(evs, FLOOD_WINDOW_60)
        # Short bursts: login POSTs are left to the brute-force check.
        short = [r for r in evs if not _is_login_post(r)]
        same_path = max((_max_in_window(_sorted(g), FLOOD_SHORT_WINDOW) + (path,)
                         for path, g in group_by(short, lambda r: r["path"]).items()),
                        default=(0, 0, 0, ""))
        n5, i5, j5 = _max_in_window(short, FLOOD_SHORT_WINDOW)
        burst5 = short[i5:j5 + 1]
        errors5 = sum(1 for r in burst5 if (r["status"] or 0) >= 400)

        if n10 >= FLOOD_REQUESTS:
            severity, win = "High", evs[i10:j10 + 1]
            rate = f"{n10} requests in {FLOOD_WINDOW}s"
        elif same_path[0] >= FLOOD_SAME_PATH_5S:
            n, i, j, path = same_path
            page = _sorted([r for r in short if r["path"] == path])
            severity, win = "High", page[i:j + 1]
            rate = f"{n} requests to the same page ({path}) in {FLOOD_SHORT_WINDOW}s"
        elif n5 >= FLOOD_ERRORS_5S and errors5 > FLOOD_ERROR_SHARE * n5:
            severity, win = "High", burst5
            rate = f"{n5} requests in {FLOOD_SHORT_WINDOW}s, {errors5} of them answered with an error"
        elif n60 >= FLOOD_REQUESTS_60:
            severity, win = "Medium", evs[i60:j60 + 1]
            rate = f"{n60} requests in {FLOOD_WINDOW_60}s"
        else:
            continue
        found.append(make_finding(
            "http_flood", "HTTP flood / high request rate", severity, "likely",
            win, src, _top_path(win),
            f"{src} sent {rate}, far above normal browsing. This can be a DoS "
            "attempt, a misbehaving bot, or a scraper. Rate-limit or block the "
            "IP at the edge and check whether the target endpoint is expensive.",
            {"peak_requests": len(win), "endpoints": _endpoint_sample(win),
             "rate": rate},      # which flood rule fired, in words (used by reasons.py)
        ))
    return found


# --------------------------------------------------------------------------
# 5b. Distributed HTTP flood (many IPs, one page, a sudden spike)
# --------------------------------------------------------------------------
def _normal_rate(evs, log_start):
    """Median requests per 10 s window for these requests, ignoring windows
    with no request (so a page used only now and then still has a normal rate)."""
    per_window = Counter(int((r["time"] - log_start).total_seconds() // DIST_FLOOD_SLOT)
                         for r in evs)
    return max(1.0, median(per_window.values()))


def _max_distinct_in_window(evs, window_sec):
    """Window with the most DIFFERENT source IPs: (count, start_index, end_index)."""
    best, left, seen = (0, 0, 0), 0, Counter()
    for right, e in enumerate(evs):
        seen[e["source_ip"]] += 1
        while (e["time"] - evs[left]["time"]).total_seconds() > window_sec:
            seen[evs[left]["source_ip"]] -= 1
            if not seen[evs[left]["source_ip"]]:
                del seen[evs[left]["source_ip"]]
            left += 1
        if len(seen) > best[0]:
            best = (len(seen), left, right)
    return best


def _normal_ips(evs, log_start):
    """Median number of different IPs per 10 s window (empty windows ignored)."""
    per_window = defaultdict(set)
    for r in evs:
        per_window[int((r["time"] - log_start).total_seconds() // DIST_FLOOD_SLOT)].add(r["source_ip"])
    return max(1.0, median(len(v) for v in per_window.values()))


def _bursts(requests, log_start):
    """Every time window that looks like a distributed flood, as
    (start, end, path or None, window seconds, normal rate, reason)."""
    out = []
    for path, evs in group_by(requests, lambda r: r["path"]).items():
        evs = _sorted(evs)
        normal = _normal_rate(evs, log_start)          # requests per 10 s, usually 1
        n10, i10, j10 = _max_in_window(evs, DIST_FLOOD_SLOT)
        n60, i60, j60 = _max_in_window(evs, DIST_FLOOD_WINDOW_60)
        # (1) far more REQUESTS than normal. 60 s compares with 6 normal windows.
        if n60 >= DIST_FLOOD_MIN_60S and n60 >= DIST_FLOOD_RATIO * normal * 6:
            out.append((evs[i60]["time"], evs[j60]["time"], path, DIST_FLOOD_WINDOW_60, normal, "rate"))
        elif n10 >= DIST_FLOOD_MIN_10S and n10 >= DIST_FLOOD_RATIO * normal:
            out.append((evs[i10]["time"], evs[j10]["time"], path, DIST_FLOOD_SLOT, normal, "rate"))
        # (2) far more DIFFERENT IPs than normal (spoofed sources, one request each)
        k, a, b = _max_distinct_in_window(evs, DIST_FLOOD_SLOT)
        if k >= DIST_FLOOD_MIN_IPS and k >= DIST_FLOOD_RATIO * _normal_ips(evs, log_start):
            out.append((evs[a]["time"], evs[b]["time"], path, DIST_FLOOD_SLOT, normal, "many IPs"))
    # (3) the server answers 503/504 to many different IPs at once (any page)
    errors = _sorted([r for r in requests if r["status"] in (503, 504)])
    n, a, b = _max_in_window(errors, DIST_FLOOD_SLOT)
    if n >= DIST_ERROR_MIN and len({r["source_ip"] for r in errors[a:b + 1]}) >= DIST_ERROR_MIN_IPS:
        out.append((errors[a]["time"], errors[b]["time"], None, DIST_FLOOD_SLOT, None, "503/504 burst"))
    return out


def detect_distributed_http_flood(requests):
    """ONE finding per flood (overlapping bursts are merged), never one per IP:
    blocking single addresses does not stop a flood from many (spoofed) IPs."""
    if not requests:
        return []
    log_start = min(r["time"] for r in requests)
    bursts = sorted(_bursts(requests, log_start), key=lambda b: b[0])

    # Merge bursts that overlap or are less than 10 s apart into one period
    # (compared with the LATEST end time so far in the period).
    periods = []
    for b in bursts:
        if periods and (b[0] - max(x[1] for x in periods[-1])).total_seconds() <= DIST_FLOOD_SLOT:
            periods[-1].append(b)
        else:
            periods.append([b])

    found = []
    for period in periods:
        start = min(b[0] for b in period)
        end = max(b[1] for b in period)
        inside = [r for r in requests if start <= r["time"] <= end]
        # The flood = requests in the period to the flagged pages, plus any page
        # that at least DIST_PATH_MIN_IPS different IPs hit during the period.
        flagged = {b[2] for b in period if b[2]}
        ips_per_path = defaultdict(set)
        for r in inside:
            ips_per_path[r["path"]].add(r["source_ip"])
        paths = flagged | {p for p, ips in ips_per_path.items() if len(ips) >= DIST_PATH_MIN_IPS}
        win = _sorted([r for r in inside if r["path"] in paths])
        if not win:
            continue
        ips = Counter(r["source_ip"] for r in win)
        if ips.most_common(1)[0][1] >= DIST_FLOOD_MAX_ONE_IP_SHARE * len(win):
            continue                                   # one address: the per-IP flood rule covers it

        main_path = Counter(r["path"] for r in win).most_common(1)[0][0]
        main = next((b for b in period if b[2] == main_path), period[0])
        seconds = max(b[3] for b in period)
        normal = _normal_rate(_sorted([r for r in requests if r["path"] == main_path]), log_start)
        on_main = sum(1 for r in win if r["path"] == main_path)
        times_higher = on_main / (normal * seconds / DIST_FLOOD_SLOT)
        n = len(win)
        share_503 = sum(1 for r in win if r["status"] == 503) / n
        share_errors = sum(1 for r in win if r["status"] in (503, 504)) / n
        reasons = sorted({b[5] for b in period})
        found.append(make_finding(
            "distributed_http_flood", "Distributed HTTP flood (DDoS)", "High",
            "likely" if share_errors >= DIST_FLOOD_503_SHARE else "possible", win,
            f"many IPs ({len(ips)})", main_path,
            f"{n} requests to {', '.join(sorted(paths))} arrived within {seconds} s from "
            f"{len(ips)} different addresses. Normally {main_path} gets about {normal:g} "
            f"request(s) per 10 s, so this is {times_higher:.0f} times higher than normal."
            + (f" {share_errors:.0%} of these requests were answered with 503/504 (server "
               "overloaded), which supports this." if share_errors else "")
            + " The addresses may be spoofed, so blocking them one by one will not stop "
            "this: use rate limiting and a DDoS-protection service or CDN in front of the site.",
            {"path": main_path, "paths": sorted(paths), "window_sec": seconds,
             "window": f"{win[0]['time_str']} to {win[-1]['time_str']}",
             "requests": n, "normal_per_10s": normal, "times_higher": round(times_higher, 1),
             "distinct_ips": len(ips), "share_503": round(share_503, 2),
             "share_503_504": round(share_errors, 2), "triggers": reasons,
             "top_ips": [ip for ip, _ in ips.most_common(5)]},
        ))
    return found


# --------------------------------------------------------------------------
# 6. Sensitive files and admin paths
# --------------------------------------------------------------------------
def detect_sensitive_path(requests):
    found = []
    for src, evs in group_by(requests, lambda r: r["source_ip"]).items():
        hits, labels, severities, categories = [], [], [], []
        for r in evs:
            if _is_login_post(r):
                continue        # a POST to a login page is a login try: brute force decides
            for pattern, label, category, severity in SENSITIVE_PATHS:
                if re.search(pattern, r["path"], re.I):
                    if label not in labels:
                        labels.append(label)
                        severities.append(severity)
                        categories.append(category)
                    hits.append(r)
                    break
        if not hits:
            continue
        # A real sensitive file is stronger evidence than an admin page hit.
        confidence = "likely" if "file" in categories else "possible"
        severity = "High" if "High" in severities else "Medium"
        found.append(make_finding(
            "sensitive_path", "Sensitive file / admin path probe", severity,
            confidence, hits, src, _top_path(hits),
            f"{src} requested {len(hits)} sensitive path(s): {', '.join(labels[:5])}. "
            "These are common targets for configuration theft and brute force. "
            "Confirm the resources are not publicly reachable and block the IP "
            "if the probing continues.",
            {"matched": labels, "endpoints": _endpoint_sample(hits)},
        ))
    return found


# --------------------------------------------------------------------------
# 7. Suspicious / automated user agents
# --------------------------------------------------------------------------
def detect_suspicious_user_agent(requests):
    found = []
    for src, evs in group_by(requests, lambda r: r["source_ip"]).items():
        hits, tokens = [], []
        for r in evs:
            ua = (r["user_agent"] or "").strip()
            if not ua or ua == "-":
                token = "empty user agent"
            else:
                token = next((t for t in SUSPICIOUS_UA_TOKENS
                              if t in ua.lower()), None)
            if token and token not in tokens:
                tokens.append(token)
            if token:
                hits.append(r)
        if hits:
            found.append(make_finding(
                "suspicious_user_agent", "Suspicious / automated user agent",
                "Medium", "likely", hits, src, _top_path(hits),
                f"{src} used {len(hits)} request(s) with automated-looking "
                f"user agent(s): {', '.join(tokens[:5])}. This is typical of "
                "scanners and bots. Challenge or block the user agent, but "
                "expect some false positives from simple scripts.",
                {"user_agents": tokens, "endpoints": _endpoint_sample(hits)},
            ))
    return found


# --------------------------------------------------------------------------
# 8. Command injection (shell commands in the URL)
# --------------------------------------------------------------------------
def detect_command_injection(requests):
    found = []
    for src, evs in group_by(requests, lambda r: r["source_ip"]).items():
        hits, signatures = [], []
        for r in evs:
            text = f"{r['decoded_url']} {r['decoded_url_plus']}"
            for pattern, label in CMDI_PATTERNS:
                if re.search(pattern, text, re.I):
                    if label not in signatures:
                        signatures.append(label)
                    hits.append(r)
                    break
        if hits:
            found.append(make_finding(
                "command_injection", "Command injection attempt", "High", "likely",
                hits, src, _top_path(hits),
                f"{src} sent {len(hits)} request(s) containing shell commands "
                f"({', '.join(signatures[:4])}). That is an attempt to make the server "
                "run its own commands, for example to read files or open a remote shell. "
                "Check that the endpoint never passes user input to a system shell, "
                "and consider blocking the IP.",
                {"signatures": signatures, "endpoints": _endpoint_sample(hits)},
            ))
    return found


# --------------------------------------------------------------------------
# 10. SSRF (the server is asked to fetch an internal address)
# --------------------------------------------------------------------------
def detect_ssrf(requests):
    found = []
    for src, evs in group_by(requests, lambda r: r["source_ip"]).items():
        hits, signatures = [], []
        for r in evs:
            label = ssrf_signature(r)
            if label:
                if label not in signatures:
                    signatures.append(label)
                hits.append(r)
        if hits:
            metadata = "cloud metadata address" in signatures
            found.append(make_finding(
                "ssrf", "Server-side request forgery (SSRF)", "Critical" if metadata else "High",
                "likely", hits, src, _top_path(hits),
                f"{src} sent {len(hits)} request(s) with a parameter pointing at "
                f"{', '.join(signatures)}. That tries to make YOUR server fetch an internal "
                "address it can reach but the attacker cannot"
                + (" - the cloud metadata address can leak the server's cloud passwords (keys)."
                   if metadata else ".")
                + " Only allow fetching from a fixed list of outside sites and block the IP.",
                {"signatures": signatures, "endpoints": _endpoint_sample(hits)},
            ))
    return found


# --------------------------------------------------------------------------
# 11. Webshell (a script planted in an upload folder, then used)
# --------------------------------------------------------------------------
def detect_webshell(requests):
    found = []
    for src, evs in group_by(requests, lambda r: r["source_ip"]).items():
        evs = _sorted(evs)
        hits, how = [], []
        # (a) a script in an upload folder run with ?cmd= / ?exec= / a command
        for r in evs:
            if is_webshell_request(r):
                hits.append(r)
                if "script in an upload folder run with a command" not in how:
                    how.append("script in an upload folder run with a command")
        # (b) a script uploaded (PUT/POST) and then opened (GET) by the same address
        written = {}
        for r in evs:
            if r["method"] in ("PUT", "POST") and WEBSHELL_PATH.search(r["path"]):
                written.setdefault(r["path"], r)
            elif r["method"] == "GET" and r["path"] in written and r not in hits:
                hits += [written[r["path"]], r]
                if "script uploaded, then opened" not in how:
                    how.append("script uploaded, then opened")
        if hits:
            found.append(make_finding(
                "webshell", "Webshell upload / use", "Critical", "likely",
                list({id(r): r for r in hits}.values()), src, _top_path(hits),
                f"{src}: {', '.join(how)}. A webshell lets the attacker run any command on the "
                "server through the browser. Take the file offline, check how it was uploaded, "
                "never allow scripts to run from upload folders, and block the IP.",
                {"how": how, "endpoints": _endpoint_sample(hits)},
            ))
    return found


# --------------------------------------------------------------------------
# 12. CRLF injection (HTTP response splitting)
# --------------------------------------------------------------------------
def detect_crlf_injection(requests):
    found = []
    for src, evs in group_by(requests, lambda r: r["source_ip"]).items():
        hits = [r for r in evs if CRLF_RE.search(r["url"]) or CRLF_RE.search(r["decoded_url"])]
        if hits:
            found.append(make_finding(
                "crlf_injection", "CRLF injection (response splitting)", "High", "likely",
                hits, src, _top_path(hits),
                f"{src} sent {len(hits)} request(s) with a line break (%0d%0a) followed by a "
                "header name such as Set-Cookie or Location. If the site copies that value into "
                "its answer, the attacker can add their own headers (for example a cookie). "
                "Remove CR/LF characters from anything put into a response header.",
                {"endpoints": _endpoint_sample(hits)},
            ))
    return found


# --------------------------------------------------------------------------
# 13. HTTP method abuse
# --------------------------------------------------------------------------
def _method_abuse(r):
    """Why this request's method is suspicious, or None."""
    m = r["method"].upper()
    if m in RISKY_METHODS and not API_PATH.search(r["path"]):
        return f"{m} on {r['path']}"
    if r.get("protocol") in ("HTTP/0.9", "HTTP/1.0") and m not in NORMAL_METHODS | {"OPTIONS"}:
        return f"{m} with old {r['protocol']}"
    return None


def detect_http_method_abuse(requests):
    found = []
    for src, evs in group_by(requests, lambda r: r["source_ip"]).items():
        hits = [r for r in evs if _method_abuse(r)]
        if not hits:
            continue
        # PUT / DELETE that SUCCEEDED really changed something on the server.
        succeeded = [r for r in hits if r["method"].upper() in ("PUT", "DELETE")
                     and r["status"] in (200, 201, 204)]
        found.append(make_finding(
            "http_method_abuse", "HTTP method abuse", "High" if succeeded else "Medium",
            "likely", hits, src, _top_path(hits),
            f"{src} used unusual HTTP methods: {', '.join(dict.fromkeys(_method_abuse(r) for r in hits))}. "
            "TRACE/TRACK can leak cookies, PUT/DELETE can change files on the server, and "
            "CONNECT can turn the server into a proxy."
            + (f" {len(succeeded)} PUT/DELETE request(s) SUCCEEDED, so check what was changed."
               if succeeded else "")
            + " Allow only GET, POST and HEAD outside your API.",
            {"methods": sorted({r["method"].upper() for r in hits}), "succeeded": len(succeeded),
             "endpoints": _endpoint_sample(hits)},
        ))
    return found


# --------------------------------------------------------------------------
# 9. Malformed / unreadable requests (lines that would otherwise vanish)
# --------------------------------------------------------------------------
def detect_malformed_requests(unreadable):
    """unreadable: lines from website_log_parser.parse_unreadable (they have an
    IP, but the request or date could not be read). One finding for all of them."""
    if not unreadable:
        return []
    ips = Counter(u["source_ip"] for u in unreadable)
    times = sorted(u["time"] for u in unreadable if u["time"] is not None)
    first = times[0].strftime("%d/%b/%Y:%H:%M:%S %z") if times else "unknown time"
    last = times[-1].strftime("%d/%b/%Y:%H:%M:%S %z") if times else "unknown time"
    examples = [u["request"] or "(empty request)" for u in unreadable][:MAX_EVIDENCE]
    return [{
        "type": "malformed_request",
        "attack_name": "Malformed / unreadable requests",
        "severity": "Medium",
        "confidence": "possible",
        # One address -> it is that attacker's finding; several -> its own card.
        "source_ip": next(iter(ips)) if len(ips) == 1 else "",
        "endpoint": "(could not be read)",
        "timestamp": first,
        "hit_count": len(unreadable),
        "first_seen": first,
        "last_seen": last,
        "first_seen_iso": times[0].isoformat() if times else "",
        "last_seen_iso": times[-1].isoformat() if times else "",
        "evidence": [u["raw"] for u in unreadable][:MAX_EVIDENCE],
        "explanation": (
            f"{len(unreadable)} line(s) from {len(ips)} address(es) "
            f"({', '.join(list(ips)[:5])}) had a request SentryLog could not read, "
            f"for example: {', '.join(repr(e) for e in examples[:3])}. Broken or empty "
            "requests are often sent by scanners and exploit tools probing the server."),
        "details": {"ips": dict(ips), "examples": examples},
    }]


# --------------------------------------------------------------------------
# Run everything
# --------------------------------------------------------------------------
ALL_DETECTORS = [
    detect_sql_injection,
    detect_xss,
    detect_path_traversal,
    detect_brute_force_login,
    detect_http_flood,
    detect_distributed_http_flood,
    detect_sensitive_path,
    detect_suspicious_user_agent,
    detect_command_injection,
    detect_ssrf,
    detect_webshell,
    detect_crlf_injection,
    detect_http_method_abuse,
]

# Findings that say WHAT an address did. If an address has one of these, its
# "suspicious user agent" finding is only supporting detail (see below).
GENERIC_TYPES = {"suspicious_user_agent", "malformed_request"}


def _demote_user_agent_findings(results):
    """If an address has a specific finding (SSRF, webshell, brute force, flood,
    SQL injection...), its 'suspicious user agent' finding is kept but marked
    LOW PRIORITY and linked to the main finding, and the main finding's
    explanation names the tool (curl, Nessus, Hydra...)."""
    by_ip = group_by(results, lambda f: f["source_ip"])
    for ip, fs in by_ip.items():
        specific = [f for f in fs if f["type"] not in GENERIC_TYPES]
        agents = [f for f in fs if f["type"] == "suspicious_user_agent"]
        if not ip or not specific or not agents:
            continue
        main = min(specific, key=lambda f: SEVERITY_RANK.get(f["severity"], 9))
        ua = agents[0]
        tools = ", ".join(ua["details"].get("user_agents", []))
        ua["severity"] = "Low"
        ua["low_priority"] = True
        ua["details"]["low_priority"] = True
        ua["details"]["main_finding"] = main["attack_name"]
        ua["explanation"] += (f" Low priority: this address is already reported for "
                              f"{main['attack_name']}, which is the main finding.")
        if tools and tools not in main["explanation"]:
            main["explanation"] += f" The requests came from: {tools} (seen in the user agent)."
        main["details"]["tool"] = main["details"].get("tool") or tools
        ua["_main"] = main                      # replaced by the main finding's id below


def analyze_requests(requests, unreadable=None):
    """Run every detection on requests that have already been parsed.
    unreadable: optional list from parse_access_text(..., unreadable=[...])."""
    results = []
    for fn in ALL_DETECTORS:
        try:
            results += fn(requests)
        except Exception as exc:       # if one detection breaks, the others keep running
            print(f"[warning] {fn.__name__} failed: {exc}")
    results += detect_malformed_requests(unreadable or [])
    _demote_user_agent_findings(results)
    # Worst severity first, then oldest first.
    results.sort(key=lambda f: (SEVERITY_RANK.get(f["severity"], 9),
                                f["first_seen_iso"]))
    for n, f in enumerate(results, 1):
        f["id"] = n
    for f in results:                           # link each low-priority UA finding to its main one
        main = f.pop("_main", None)
        if main is not None:
            f["details"]["main_finding_id"] = main["id"]
    return results


def run_website_detection(path, return_stats=False):
    """Command-line entry point: give a log FILE path, get a list of findings."""
    unreadable = []
    requests, total, skipped = parse_access_log(path, return_stats=True, unreadable=unreadable)
    findings = analyze_requests(requests, unreadable)
    if return_stats:
        return findings, total, skipped
    return findings


if __name__ == "__main__":
    import sys

    if len(sys.argv) < 2:
        print("Usage: python website_detector.py <access_log_file>")
        sys.exit(1)
    findings, total, skipped = run_website_detection(sys.argv[1], return_stats=True)
    print(f"Total lines: {total}, skipped: {skipped}, findings: {len(findings)}")
    for f in findings:
        print(f"  [{f['severity']:8s}] {f['attack_name']:38s} {f['source_ip']:15s} "
              f"{f['endpoint']:20s} hits={f['hit_count']}")
