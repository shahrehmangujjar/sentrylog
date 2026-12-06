# SentryLog AI

SentryLog AI reads security logs and network captures, finds attacks, explains them in
plain language (with an AI when one is available) and suggests firewall commands to stop
them. It never changes your firewall itself: every command is shown for a person to review.

It reads three kinds of file:

- **Firewall log** (UFW / iptables): brute force, port scans, DoS, DDoS, data
  exfiltration, DNS tunneling, lateral movement, C2 beaconing, credential compromise and
  unusual traffic spikes.
- **Website access log** (Apache / Nginx): 14 finding types (see "Website detections"
  below), from SQL injection and webshells to distributed floods from many addresses (DDoS).
  Results are shown as one card per attacker.
- **Wireshark capture** (.pcap / .pcapng): the same firewall checks, plus a traffic report
  (websites visited, trackers, passwords sent without encryption, blocklisted servers, a
  world map).

By **Shah Rehman Maqsood**, **Ausaf Haider** and **Ahmad Hassan**.

### On every result page (new in v6.3)

- **Underlined words explain themselves.** Point at a word such as *Port scan*, *ufw* or
  *JA4* (or tap it on a phone, or reach it with the Tab key) to see what it means in plain
  English. The meanings are in `glossary.py`.
- **"Why it was flagged"** under every finding: the real numbers and the limit they
  crossed, e.g. *"10 login tries on port 22 (SSH) within 1 minute. The limit is 8."* No AI
  is used for this line; it comes from the detector's own numbers (`reasons.py`).
- **Save / Export** button (top right): print or save as PDF, a table for Excel (CSV),
  all data (JSON), and the text report (Markdown).
- **Sort and filter:** click a column name to sort a table, and use the
  *All / High / Medium / Low* buttons to show only one risk level.
- **Ask about this result:** a question box at the bottom of every result page. The AI
  answers when it is available, using only this result's findings (marked as untrusted data,
  because attackers write parts of a log). An address in the answer that is not in the
  result gets a warning. Without AI, the question is matched by keywords (small typos
  allowed) to built-in answers in `assistant.py` and `glossary.py`; if nothing matches it
  says so instead of guessing.

## Run it (Windows)

```powershell
py -m pip install -r requirements.txt
py app.py
```

Then open http://127.0.0.1:5000, pick a file type and click one of the **sample** buttons
to see a full analysis without uploading anything.

On Mac / Linux use `python3` instead of `py`.

### Tests and accuracy

```powershell
py -m unittest test_app                  # web app tests
py -m unittest discover -s tests         # all other tests
py test_detector.py                      # firewall detector checks
py evaluate.py                           # precision / recall on the labelled samples
```

Run them from the project folder. The tests never use the internet and never write to
`sentrylog_results.json` or `sample_logs/` (see `tests/support.py`).

### AI (optional)

SentryLog tries **Groq** (fast, free cloud model) first, then **Ollama** (a model on your
own PC), then its **built-in rules**. Everything works without any AI; the explanations
are just more generic.

- Groq: create a free key at console.groq.com, then in the **same PowerShell window** that
  runs the app: `$env:GROQ_API_KEY="gsk_..."` (CMD: `set GROQ_API_KEY=gsk_...`).
  Never put the key in a file. `GROQ_MODEL` changes the model (default `openai/gpt-oss-120b`).
- Ollama: install it from ollama.com and pull the default model: `ollama pull llama3.2`. To
  use another installed model: `$env:OLLAMA_MODEL="dolphin-mistral"`.
- Check what works at http://127.0.0.1:5000/ai-status.

To keep uploads quick, the AI explains the worst finding of each attack type, for at most
45 seconds per file (`AI_TIME_BUDGET` in `ai_analyzer.py`); the other findings get the
instant built-in explanation.

**Privacy:** with a Groq key set, finding text (IP addresses, web addresses with passwords
hidden, a few log lines) is sent to Groq. Use the sample files for demos, not real company logs.

## Security notes (read before deploying)

SentryLog is a **local tool**. It listens on 127.0.0.1, so only your own computer can
reach it. Do **not** put it on the internet as it is:

- **No login and no rate limiting.** Anyone who can reach it can upload files and use up
  your Groq quota.
- **Development server.** `app.run()` is Flask's built-in server, not meant for the internet.
- **Single process only.** Results live in memory and in one JSON file. A lock
  (`RESULTS_LOCK` in `app.py`) makes this safe across threads, but not across processes.
- **No CSRF tokens.** Another website could make your browser submit forms to it.
- **Results are stored on disk, unencrypted.** `sentrylog_results.json` keeps the last 20
  results (results over 2 MB stay in memory only): IP addresses, web addresses and a few
  sample log lines. Passwords are always hidden before anything is stored. The file is
  git-ignored; delete it when you no longer need it.
- **`/ai-status` makes a real test call to Groq** each time it is opened.

Before any public deployment, add login, rate limiting, CSRF protection, a production
server and a database.

## Security choices

- Uploads: 5 MB for text logs (`.log` / `.txt`), 70 MB for captures. The uploaded file is
  read in memory and never saved.
- Uploaded text is only ever parsed as text (`parse_log_text`, `parse_access_text`): it is
  never treated as a file path, so an upload cannot make the server read its own files.
  `parse_log` / `parse_access_log` read a file path and are used only by scripts and tests.
- Passwords: plaintext logins in captures are masked inside `traffic_extract.py`, and a
  password sent inside a web address is replaced with `***` by `privacy.py`
  (`/login?user=bob&password=***`) before it reaches the page, the AI or disk. The page still tells you that a password was exposed.
- Jinja autoescaping on all log-derived text; the JavaScript uses `textContent`, never
  `innerHTML`.
- Strict Content-Security-Policy (no inline scripts or styles), `nosniff`, `no-store`,
  no referrer.
- Block commands are display-only. Every IP is re-checked with `ipaddress` before it is
  put into a command, and `rule_validator.py` rejects unsafe targets (loopback, broadcast,
  multicast...) and flags addresses on your own network for a human to check.
- Attacks that send data OUT of one of your devices (data exfiltration, DNS tunneling, C2
  beaconing) get an **outgoing** block to the outside address (`ufw deny out to`, iptables
  `OUTPUT`, Windows `dir=out`), never a block on your own PC, plus "Scan <device> for
  malware": blocking does not remove the malware. These commands go through the same Rule
  Safety Checker (approved command shapes, safe address, address really in the evidence).

## Website detections

All limits are named constants at the top of `website_detector.py`.

| Type | Finds | Severity |
|---|---|---|
| `sql_injection` | SQL syntax in the URL (UNION SELECT, `' OR '1'='1`, SLEEP()...) | High |
| `xss` | script tags, event handlers, `javascript:` | High |
| `command_injection` | `;`, `\|`, `&&`, backticks or `$( )` followed by a command | High |
| `path_traversal` | `../` or `..\` in any encoding (also double-encoded), or `?file=/etc/passwd` | High |
| `ssrf` | a parameter pointing at 169.254.169.254, metadata.google.internal, localhost, 127.0.0.1, 0.0.0.0, 10.x, 192.168.x, 172.16-31.x, or a `gopher://` / `file://` / `dict://` address | Critical for the cloud metadata address, else High |
| `webshell` | a .php/.jsp/.aspx in `/uploads/`, `/files/`, `/images/` or `/tmp/` run with `?cmd=` / `?exec=` / `?c=` / `?shell=` or a command, or such a script uploaded (PUT/POST) and then opened by the same address | Critical |
| `crlf_injection` | `%0d%0a`, `%0a` or `%0d` followed by `Set-Cookie:`, `Location:` or `Content-Type:` | High |
| `http_method_abuse` | TRACE, TRACK, CONNECT, PUT, DELETE or PATCH outside `/api/`, or an unusual method with HTTP/0.9 or HTTP/1.0 | Medium (High if a PUT/DELETE succeeded) |
| `brute_force_login` | 8+ login POSTs in 60 s; or 5+ at machine speed (median gap 3 s or less); or 3+ failed logins then a success ("possible account takeover"); or 3+ with a password-guessing tool (Hydra, Medusa...) | High |
| `http_flood` | one address: 100+ requests in 10 s, 10+ to the same page in 5 s, 15+ in 5 s that mostly failed (High), or 300+ in 60 s (Medium) | High / Medium |
| `distributed_http_flood` | many addresses: a page gets 10x its normal rate (median per 10 s) and 30+ requests in 10 s or 100+ in 60 s; or 20+ different IPs on one page in 10 s; or 5+ "503/504" answers to 5+ IPs in 10 s. One finding ("many IPs (N)") with the top 5 IPs, never one block rule per IP | High |
| `sensitive_path` | `.env`, `.git`, backups, admin pages (a login POST is left to brute force) | High / Medium |
| `suspicious_user_agent` | scanners and scripts (sqlmap, nikto, curl, Hydra...), empty user agents | Medium; Low when the same address has a more specific finding |
| `malformed_request` | lines with an address but a request that cannot be read | Medium |

Which label wins when one line matches two rules: command injection beats traversal and
SSRF (`/ping?host=127.0.0.1;cat /etc/passwd`), and a webshell beats command injection
(`/uploads/shell.php?cmd=id`). When an address has a specific finding, its "suspicious user
agent" finding is kept but marked low priority and linked to the main finding, whose
explanation names the tool. Each attacker card counts the unique log lines that matched any
check, so a line matching two checks is counted once.

## Known limits

- Access logs do not contain POST bodies, so XXE, and SQL injection or XSS sent inside a
  form, cannot be seen. Use web-application-firewall (WAF) logs or the Wireshark feature
  for those.
- A DDoS from spoofed addresses can only be spotted by its volume and the pages it hits,
  not stopped by blocking addresses one by one.
- Detection is signature-based: new or heavily disguised (obfuscated) attacks can be missed.
- Data exfiltration is guessed from volume only. In a Wireshark capture a device is flagged
  only above 20 MB in 5 minutes, but a large backup or upload can still look the same.

## How risk is decided

Risk comes from the detector's **severity** (Critical/High -> high, Medium -> medium,
Low -> low), not from the AI. The AI's confidence only describes its own explanation. Doubt
lowers the 0-100 score (-5 when the detector says "possible", -10 when the AI's explanation
fails the evidence check) but never the level, so a doubtful explanation can't hide a
Critical attack or stop its block rule. See `pipeline.risk_from` and
`tests/test_pipeline_risk.py`.

DDoS and traffic spikes have no single attacker, so they appear under **Network-wide
findings** on the results page instead of in the per-address table.

## Project layout

| File | Purpose |
|---|---|
| `app.py` | Flask routes: upload pages, results, traffic report, report download, CSV / JSON export, AI status |
| `pipeline.py` | Runs the firewall stages in order: parse -> detect -> AI explanation -> rules -> report |
| `log_parser.py` | UFW / iptables log parser |
| `detector.py` | The 10 firewall detections (one function each) |
| `thresholds.py` | Every detection limit in one place, plus `CAPTURE_THRESHOLDS` for captures |
| `ai_analyzer.py` | Groq -> Ollama -> built-in explanations, website fixes, traffic summary |
| `rule_generator.py` | Turns findings into ufw / iptables / Windows commands |
| `rule_validator.py` | Safety checks on every command and on every AI explanation |
| `block_rules.py` | Copy-ready block commands for one IP (in or out) |
| `report.py` | The Markdown security report |
| `reasons.py` | The "Why it was flagged" sentence for every finding (numbers + the limit crossed) |
| `assistant.py` | The "Ask about this result" box: AI answer with checks, or keyword-matched built-in answers |
| `glossary.py` | Plain-English meanings of attack names and technical words (hover explanations) |
| `attack_replay.py` | The attack replay timeline and phases |
| `website_log_parser.py`, `website_detector.py` | Apache / Nginx parser and the 14 website finding types |
| `capture_parser.py` | Reads .pcap / .pcapng (standard library only) into firewall-style events |
| `traffic_extract.py`, `traffic_report.py` | The traffic report (sites, trackers, logins, threats, map) |
| `privacy.py` | Hides passwords inside web addresses |
| `geoip.py`, `update_lists.py` | Offline IP -> country lookup; downloads fresh tracker / country / threat lists |
| `shared_schema.py`, `mock_data.py` | Data classes shared by the modules; test inputs |
| `stubs/` | Simple fallback versions of the pipeline stages (used only if a module is missing) |
| `scripts/` | Helper scripts: sample builders, log generators, the command-line detector (`main.py`) |
| `evaluate.py` | Precision / recall of the detectors on the labelled samples |
| `templates/_macros.html` | Shared page parts: hover words, the Save / Export menu, the risk filter |
| `static/terms.js`, `static/menu.js`, `static/table.js`, `static/ask.js` | Hover explanations; export menu and printing; sorting and filtering; the question box |
| `tests/`, `test_app.py`, `test_detector.py` | Automated tests |

## Sample files

Everything in `sample_logs/` is **fake**, made by the scripts in `scripts/`. The IP
addresses were picked to look realistic and are not claims about anyone.
`malware-c2.example` / `203.0.113.66` are demo entries on reserved names. Keep your own
captures in `my_captures/` (git-ignored).

| File | Made by | Contents |
|---|---|---|
| `sample_ufw.log` + `.labels.json` | `py scripts/make_sample_log.py` | 4 planted attackers and 1 harmless near-miss |
| `sample_access.log` | (included) | normal traffic and one example of every website attack |
| `sample_capture.pcap(ng)` | `py scripts/make_sample_pcap.py` | port scan, SSH brute force, SYN flood, DNS tunneling, data exfiltration, harmless look-alikes |
| `sample_browsing.pcap` | `py scripts/make_sample_browsing_pcap.py` | 10 minutes of home browsing: trackers, an HTTP login, an FTP login, malware-like lookups |
| `complex_firewall.log`, `complex_access.log` | `py scripts/generate_complex_logs.py` | big demo logs (about 4,000 and 7,000 lines); the website one covers the original 7 web attack types |
| `normal.log`, `attacks.log` | `py scripts/generate_logs.py` | the 10-step attack story used by `test_detector.py` |

## Wireshark captures

Choose **Wireshark capture** on the home page. The capture is checked with the same
firewall detectors, and a **traffic report** is built from the parts that are not encrypted.

- **"This capture is from my PC"**: treats the capture's own private addresses as local,
  so your own browsing is never reported as an attack on you (DoS, port scan).
- **Allowed or blocked is a guess.** A capture is not a firewall: a connection attempt with
  no reply counts as blocked, one with a reply as allowed.
- **Repeated packets are merged** (same addresses, ports and flags within 1 second), so
  retransmissions don't inflate the counts.
- **DoS on captures** needs a flood signature (mostly bare SYNs, no replies, tiny uniform
  packets), so normal busy HTTPS traffic is not flagged.
- **HTTP/3 (QUIC):** site names inside QUIC are read with the `cryptography` package;
  without it, QUIC sites are still named from DNS when possible.
- **What it can't see:** pages, messages or files inside HTTPS. Sites using Encrypted
  Client Hello show as "Unnamed server".
- **Limits:** up to 70 MB and 100,000 events. Damaged or cut-off files are read as far as
  possible and the results page says so.

**Keeping the lists fresh:** `py update_lists.py` downloads the latest tracker list, country
table and abuse.ch threat feeds. Until you run it, only `data/my_blocklist.txt` is checked.

**Ethics:** only analyze your own traffic or traffic you have permission to inspect.

## Future work (deliberately not built)

Live traffic capture, a fix-status workflow with a database, and finding website attacks
inside capture payloads.

## Licences

SentryLog's code is MIT (see `LICENSE`). The tracker list (`data/trackers.json`,
Disconnect) is **CC BY-NC-SA 4.0**: non-commercial use only (fine for coursework). If this
project is ever used commercially, that list must be replaced. Other data: ip-location-db
CC0 (source data CC BY 4.0 by the NRO); world-atlas ISC; JA4 (TLS client) BSD-3 by FoxIO.
