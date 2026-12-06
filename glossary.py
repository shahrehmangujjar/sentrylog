"""
glossary.py
-----------
Plain-English meanings for the technical words on the result pages.

The pages show these words with a dotted underline. Hovering over one (or
tapping it, or reaching it with the Tab key) shows the meaning.

ATTACKS is keyed by the attack "type" the detectors produce, so every attack
name on a page can be explained automatically. tests/test_v63_features.py
checks that every attack type has an entry here, so a new attack type can't
be added without a plain-English meaning.

TERMS holds the other technical words used on the pages.
"""
from __future__ import annotations

# Attack types, from detector.py (firewall / capture) and website_detector.py.
ATTACKS = {
    # firewall and Wireshark capture
    "brute_force": "Someone guesses a password again and again until one works.",
    "port_scan": "Someone knocks on many doors (ports) of a computer to find one that is open.",
    "dos": "One computer sends so much traffic that the target slows down or stops working.",
    "ddos": "Many computers flood one target at the same time, so blocking one of them does not help.",
    "data_exfiltration": "A large amount of data leaves your network for an outside address. This can be stolen data.",
    "dns_tunneling": "Data is hidden inside DNS lookups to sneak it past the firewall.",
    "lateral_movement": "A computer inside your network tries to reach many of your other computers. "
                        "Attackers do this after breaking into one machine.",
    "c2_beaconing": "Malware on a computer contacts its owner's server at regular times to ask for orders.",
    "credential_compromise": "Many failed logins, then one that worked. The password may have been guessed.",
    "network_anomaly": "Much more traffic than normal in a short time. It can be an attack, a backup or an update.",
    # website access log
    "sql_injection": "Database commands hidden in a web address, to read or change the site's database.",
    "xss": "Cross-site scripting: script code sent to a site so it runs in other visitors' browsers.",
    "path_traversal": "Using ../ in an address to climb out of the website folder and read other files.",
    "brute_force_login": "Many login tries on a website to guess a password.",
    "http_flood": "One address asks for pages so fast that it can slow the website down.",
    "distributed_http_flood": "Many addresses hit the same page at once (a website DDoS).",
    "sensitive_path": "Asking for secret files or admin pages, such as .env, .git or backups.",
    "suspicious_user_agent": "The request says it comes from a hacking or scanning tool instead of a normal browser.",
    "command_injection": "System commands hidden in a web address, to make the server run them.",
    "ssrf": "Server-side request forgery: tricking the server into opening an internal address "
            "that the attacker can't reach.",
    "webshell": "A small script planted on the server that lets the attacker run any command through the browser.",
    "crlf_injection": "Hidden line breaks in an address that let the attacker add their own reply headers, such as a cookie.",
    "http_method_abuse": "Unusual request types (PUT, DELETE, TRACE...) that can change files or leak data.",
    "malformed_request": "Lines that are not a normal request. Scanners and attack tools often send these.",
}

# Other technical words used on the pages.
TERMS = {
    "IP address": "The number that identifies a computer on a network, like 203.0.113.10.",
    "Port": "A numbered door on a computer. Each service uses its own, e.g. 22 for SSH logins, 443 for HTTPS websites.",
    "Event": "One line of the log that SentryLog could read.",
    "Risk": "How dangerous the finding is (High, Medium or Low), with a score out of 100. "
            "It comes from SentryLog's rules, not from the AI.",
    "Severity": "How serious the attack type is, set by SentryLog's rules.",
    "Confidence": "'likely' means the pattern is clear. 'possible' means it could also be normal activity.",
    "Evidence check": "SentryLog compares the AI's explanation with the real numbers. "
                      "If the AI mentions an address, port or count that isn't in the log, its text is not trusted.",
    "Attack replay": "A replay of the suspicious events in time order, like a video of the attack.",
    "Phase": "A burst of activity from one address. A new phase starts after more than 2 minutes of quiet.",
    "ufw": "Uncomplicated Firewall, the simple firewall tool on Ubuntu Linux.",
    "iptables": "The classic Linux firewall tool.",
    "netsh": "The Windows command-line tool that can add firewall rules.",
    "Block command": "A command you can copy into a terminal to block an address. SentryLog never runs it for you.",
    "SYN flood": "A flood of 'hello' packets that never finish the handshake, to tie up the server.",
    "HTTP": "The plain way of loading websites. Anyone on the network can read it.",
    "HTTPS": "The encrypted way of loading websites. Others can see the site name but not the pages.",
    "DNS": "The internet's phone book: it turns a name like google.com into an IP address.",
    "DNS lookup": "Your device asking 'what is the IP address of this name?'",
    "Handshake": "The first few packets of a connection. For HTTPS this part is not encrypted, so the site name can be read.",
    "SNI": "Server Name Indication: the site name sent unencrypted at the start of an HTTPS connection.",
    "QUIC": "The newer, faster way Chrome and others load sites (HTTP/3). It runs over UDP.",
    "JA4": "A fingerprint of how a program starts an HTTPS connection. The same program gives the same fingerprint.",
    "Encrypted Client Hello": "A newer feature that hides even the site name, so SentryLog can only see the IP address.",
    "Tracker": "A company that follows you across websites to show ads or measure what you do.",
    "Blocklisted": "Reported by security researchers as a malware, phishing or botnet server.",
    "Random-looking": "A made-up name like xk3j9q2l.com. Malware creates names like this to find its server.",
    "Unencrypted": "Sent in plain text, so anyone on the same network could read it.",
    "Device": "A computer or phone on your own network that appears in the capture.",
    "Wireshark capture": "A recording of all network packets, saved from the Wireshark program.",
    "Access log": "The file where a web server (Apache or Nginx) writes one line for every request it gets.",
    "Firewall log": "The file where the firewall writes the connections it allowed or blocked.",
    "Status code": "The server's answer number: 200 = OK, 302 = redirect, 401/403 = not allowed, 404 = not found, 500 = error.",
}

_LOWER = {k.lower(): v for k, v in TERMS.items()}


def meaning(word_or_type: str) -> str:
    """Plain-English meaning of an attack type or a term, or "" if unknown."""
    key = str(word_or_type or "").strip()
    return ATTACKS.get(key) or _LOWER.get(key.lower(), "")
