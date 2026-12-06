"""
app.py  (Member 3): lightweight Flask interface for SentryLog AI.

Run:  py app.py   then open http://127.0.0.1:5000
"""
from __future__ import annotations

import csv
import io
import ipaddress
import json
import os
import secrets
import threading
import time
from collections import OrderedDict
from datetime import datetime
from pathlib import Path
from urllib.parse import unquote

from flask import Flask, Response, abort, jsonify, redirect, render_template, request, url_for
from werkzeug.utils import secure_filename

import assistant
import capture_parser
import reasons
import traffic_report
import website_detector
import website_log_parser
from ai_analyzer import AI_TIME_BUDGET, ai_status, remediate_website
from block_rules import block_commands
from glossary import meaning
from pipeline import run_pipeline
from privacy import has_secret, mask_all, mask_secrets

BASE = Path(__file__).resolve().parent
SAMPLE_LOG = BASE / "sample_logs" / "sample_ufw.log"
ALLOWED_EXT = {".log", ".txt"}
CAPTURE_EXT = {".pcap", ".pcapng", ".cap"}
MAX_UPLOAD_MB = 5          # text logs (unchanged)
MAX_CAPTURE_MB = 70        # Wireshark captures are bigger
MAX_KEPT_RESULTS = 20
# A result bigger than this (a very large capture) is kept in memory only, so
# sentrylog_results.json stays small and fast to rewrite.
MAX_SAVED_RESULT_MB = 2

APP_VERSION = "v6.3"   # shown in the page footer

app = Flask(__name__)
# Reload edited templates without a restart only while developing:
#   PowerShell:  $env:SENTRYLOG_DEV="1"; py app.py
app.config["TEMPLATES_AUTO_RELOAD"] = os.environ.get("SENTRYLOG_DEV") == "1"


@app.context_processor
def _inject_version():
    return {"app_version": APP_VERSION}
app.config["MAX_CONTENT_LENGTH"] = MAX_CAPTURE_MB * 1024 * 1024   # the biggest upload allowed anywhere


@app.before_request
def _limit_text_uploads():
    """Only /capture may be larger than MAX_UPLOAD_MB; every other upload keeps
    the original 5 MB limit."""
    if (request.method == "POST" and request.path != "/capture"
            and request.content_length and request.content_length > MAX_UPLOAD_MB * 1024 * 1024):
        abort(413)

# Results are kept in memory (last 20) and mirrored to a small JSON file in the
# project folder so they survive a restart. Stdlib only, no new dependencies.
RESULTS_FILE = BASE / "sentrylog_results.json"


def _load_results() -> "OrderedDict[str, dict]":
    """Load persisted results from the JSON file. Never crashes on a missing or
    damaged file: an empty result set is the safe default."""
    try:
        with open(RESULTS_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            return OrderedDict(data)
    except (OSError, ValueError, TypeError):
        pass
    return OrderedDict()


def _strip_private(obj):
    """Drop keys the UI doesn't need to persist (DetectedThreat objects, sets,
    anything starting with '_') so everything left is JSON-serialisable."""
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if isinstance(k, str) and k.startswith("_"):
                continue
            out[k] = _strip_private(v)
        return out
    if isinstance(obj, list):
        return [_strip_private(v) for v in obj]
    return obj


# The web server handles each request in its own thread, so two uploads can
# finish at the same moment. Without this lock, one thread could change
# RESULTS while another is saving it ("OrderedDict mutated during iteration").
# One lock covers every change to RESULTS and every save of the file.
# This protects threads inside ONE process. Run SentryLog as a single process:
# several processes (e.g. gunicorn -w 4) would each have their own RESULTS.
RESULTS_LOCK = threading.RLock()


def _persist():
    """Best-effort atomic write of RESULTS to the JSON file. Results bigger
    than MAX_SAVED_RESULT_MB are left out (they stay in memory until restart)."""
    with RESULTS_LOCK:
        try:
            saved = {}
            for rid, result in RESULTS.items():
                text = json.dumps(_strip_private(result))
                if len(text) <= MAX_SAVED_RESULT_MB * 1024 * 1024:
                    saved[rid] = text
            tmp = RESULTS_FILE.with_suffix(".json.tmp")
            with open(tmp, "w", encoding="utf-8") as f:
                f.write("{" + ",".join(f"{json.dumps(rid)}:{text}" for rid, text in saved.items()) + "}")
            tmp.replace(RESULTS_FILE)
        except (OSError, TypeError, ValueError):
            pass  # persistence must never break the app


# Results live in memory (last 20) and are mirrored to RESULTS_FILE.
RESULTS: "OrderedDict[str, dict]" = _load_results()


@app.after_request
def security_headers(resp):
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data:; object-src 'none'; "
        "base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    )
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Cache-Control"] = "no-store"
    return resp


def _save(result: dict) -> str:
    """Keep a result in memory under a random id; drop the oldest beyond the
    limit, and mirror to disk so results survive a restart."""
    rid = secrets.token_urlsafe(8)
    with RESULTS_LOCK:
        RESULTS[rid] = {**result, "id": rid}
        while len(RESULTS) > MAX_KEPT_RESULTS:
            RESULTS.popitem(last=False)
        _persist()
    return rid


def _lookup(rid):
    with RESULTS_LOCK:
        return RESULTS.get(rid) if rid else None


def _home(error: str | None = None, status: int = 200, kind: str | None = None):
    """kind = which button the user picked: firewall / website / capture / None."""
    return render_template("index.html", error=error, kind=kind), status


def _store(text: str, name: str):
    result = run_pipeline(text, name)
    if result["summary"]["total_events"] == 0:
        return None
    return _save(result)


def _fix_label(source: str) -> str:
    """Turn 'groq:openai/gpt-oss-120b' into words a person can read."""
    source = str(source or "")
    if source.startswith("groq:"):
        return f"Groq AI ({source[5:]})"
    if source.startswith("ollama:"):
        return f"local Llama ({source[7:]})"
    return "SentryLog's built-in rules"


app.add_template_filter(_fix_label, "ai_name")
# Plain-English meaning of a word, for the hover explanations (templates/_macros.html).
app.add_template_global(meaning, "meaning")


def _ip_sort_key(ip) -> str:
    """'9.1.2.3' -> '009.001.002.003', so IP columns sort in number order, not text order."""
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return str(ip)
    if addr.version == 4:
        return ".".join(f"{int(p):03d}" for p in str(addr).split("."))
    return addr.exploded


app.add_template_filter(_ip_sort_key, "ipkey")


def _duration_text(first_iso: str, last_iso: str) -> str:
    try:
        secs = int((datetime.fromisoformat(last_iso) - datetime.fromisoformat(first_iso)).total_seconds())
    except (TypeError, ValueError):
        return ""
    if secs < 1:
        return "under 1 second"
    mins, sec = divmod(secs, 60)
    hrs, mins = divmod(mins, 60)
    parts = [f"{hrs} h" if hrs else "", f"{mins} min" if mins else "", f"{sec} s" if sec and not hrs else ""]
    return " ".join(p for p in parts if p)


def _later_text(seconds: int | None) -> str:
    """0 -> 'right after', 53 -> '53 seconds later', 240 -> '4 minutes later'."""
    if seconds is None:
        return "later"
    if seconds < 1:
        return "right after"
    for size, unit in ((86400, "day"), (3600, "hour"), (60, "minute"), (1, "second")):
        if seconds >= size:
            n = seconds // size
            return f"{n} {unit}{'' if n == 1 else 's'} later"
    return "later"


def _prepare_for_display(finding: dict) -> None:
    """Add the fields the timeline on the results page uses: a readable start
    time, how long the activity lasted, one timeline step per evidence
    request ('4 minutes later' style) and a 'fix written by' label."""
    first_iso = finding.get("first_seen_iso")
    try:
        first_dt = datetime.fromisoformat(first_iso)
        finding["when"] = f"{first_dt:%Y-%m-%d %H:%M:%S %z}"
    except (TypeError, ValueError):
        first_dt = None
        finding["when"] = finding.get("first_seen", "")

    steps = []
    for raw in finding.get("evidence", []):
        req = website_log_parser.parse_line(raw)
        if not req:
            steps.append({"label": "log line", "time": "", "request": raw,
                          "status": "", "agent": ""})
            continue
        offset = None
        if first_dt is not None and req.get("time") is not None:
            try:
                offset = int((req["time"] - first_dt).total_seconds())
            except TypeError:                      # naive vs aware datetimes
                offset = None
        steps.append({"label": _later_text(offset),
                      "time": f"{req['time']:%Y-%m-%d %H:%M:%S %z}" if req.get("time") else req["time_str"],
                      # decoded so a person can read it (%27%20OR -> ' OR), then
                      # masked again in case the decoding revealed a password
                      "request": mask_secrets(f"{req['method']} {unquote(req['url'])}"),
                      "status": req["status"],
                      "agent": req["user_agent"] or "-"})
    finding["timeline"] = steps
    finding["not_shown"] = max(finding.get("hit_count", 0) - len(steps), 0)
    finding["duration"] = _duration_text(finding.get("first_seen_iso"), finding.get("last_seen_iso"))
    if finding.get("remediation_source"):
        finding["fix_by"] = _fix_label(finding["remediation_source"])


SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}


def _unique_hits(findings: list) -> int:
    """How many DIFFERENT log lines these findings matched.

    One line can match several checks (a brute-force POST sent by a script is
    also an "automated user agent"), so adding up hit_count would count it
    twice. Each finding lists the line numbers it matched ("line_nos"), so
    the union of those sets counts every line once. Findings without line
    numbers (malformed lines, results saved by an older version) add their
    own count.
    """
    lines, extra = set(), 0
    for f in findings:
        if f.get("line_nos"):
            lines.update(f["line_nos"])
        else:
            extra += f.get("hit_count", 0)
    return len(lines) + extra


def _group_by_attacker(findings: list) -> list:
    """One card per attacker IP for the website results page.

    Each group: the IP, its worst severity, the list of attacks it made, how
    many UNIQUE log lines it sent that matched any check, the ids of its
    findings (each keeps its own count and fix) and ONE set of block commands.
    Findings with no single IP (a distributed flood, malformed requests from
    several addresses) each get their own card with ip "".
    """
    groups, by_ip = [], {}
    for f in findings:                         # already sorted worst first
        ip = f.get("source_ip") or ""
        if not ip:
            groups.append({"ip": "", "findings": [f]})
            continue
        if ip not in by_ip:
            by_ip[ip] = {"ip": ip, "findings": []}
            groups.append(by_ip[ip])
        by_ip[ip]["findings"].append(f)

    for g in groups:
        fs = g["findings"]
        g["worst"] = min((f["severity"] for f in fs), key=lambda sv: SEVERITY_ORDER.get(sv, 9))
        g["attacks"] = [f["attack_name"] for f in fs]
        g["hits"] = _unique_hits(fs)
        g["endpoints"] = list(dict.fromkeys(f.get("endpoint", "") for f in fs))
        # Block commands are shown ONCE per attacker (every finding of this IP
        # would give the same commands). Low-only attackers get a caution.
        caution = ("Low severity: tools like curl or python-requests are often harmless, "
                   "so only block this address if the activity continues."
                   if g["worst"] == "Low" else "")
        g["block"] = block_commands(g["ip"], "in", caution) if g["ip"] else None
        # Keep only the ids: the findings themselves are saved once, in "findings".
        g["finding_ids"] = [f["id"] for f in g.pop("findings")]
    groups.sort(key=lambda g: SEVERITY_ORDER.get(g["worst"], 9))   # stable: keeps time order
    return groups


def _store_website(text: str, name: str):
    """Parse + analyze a website access log. Returns a result id, or None if
    no access-log lines were recognised."""
    unreadable = []          # lines with an IP but an unreadable request (reported, not dropped)
    requests_parsed, total, skipped = website_log_parser.parse_access_text(
        text, return_stats=True, unreadable=unreadable)
    if not requests_parsed:
        return None
    findings = website_detector.analyze_requests(requests_parsed, unreadable)
    # Passwords sent in a web address (GET /login?password=...) are hidden in
    # every finding BEFORE anything is shown, saved or sent to an AI.
    findings = [mask_all(f) for f in findings]
    password_requests = [r for r in requests_parsed if has_secret(r.get("url", ""))]
    password_examples = []
    for r in password_requests:
        example = {"ip": r.get("source_ip", ""), "request": mask_secrets(f"{r['method']} {unquote(r['url'])}")}
        if example not in password_examples:
            password_examples.append(example)

    # Every finding gets a fix. The AI is asked ONCE per attack type (at most
    # one call per type), using the worst finding of that type; the other findings of
    # the same type reuse that fix. Same model order as the firewall path:
    # Groq -> Ollama -> built-in rules. After AI_TIME_BUDGET seconds the
    # remaining types get the built-in fix straight away.
    fixes_by_type = {}
    deadline = time.monotonic() + AI_TIME_BUDGET
    for finding in findings:                   # already sorted worst first
        kind = finding.get("type")
        if kind not in fixes_by_type:
            try:
                fixes_by_type[kind] = remediate_website(finding, use_ai=time.monotonic() < deadline)
            except Exception:                  # never break the page
                fixes_by_type[kind] = remediate_website(finding, use_ai=False)
        fix = fixes_by_type[kind]
        finding["recommendation"] = fix["recommendation"]
        finding["remediation_source"] = fix["source"]
        finding["verification"] = fix["verification"]
        # A copy-ready command to block the attacker (shown, never run).
        caution = ("Low severity: tools like curl or python-requests are often harmless, "
                   "so only block this address if the activity continues."
                   if finding.get("severity") == "Low" else "")
        finding["block"] = block_commands(finding.get("source_ip", ""), "in", caution)

    for finding in findings:                   # tidy data for the results page
        _prepare_for_display(finding)
        finding["why"] = reasons.website(finding)   # "Why flagged": numbers + the limit crossed

    return _save({
        "kind": "website",
        "source_name": name,
        "total_requests": len(requests_parsed),
        "total_lines": total,
        "skipped": skipped,
        "high": sum(1 for f in findings if f["severity"] == "High"),
        "findings": findings,
        "groups": _group_by_attacker(findings),
        "password_requests": len(password_requests),
        "password_examples": password_examples[:5],
    })


def _wrong_type_hint(text: str, expected: str, raw: bytes = b"") -> str:
    """Only used to word an ERROR message. It never changes where a file goes:
    the user chooses the log type with the buttons on the home page."""
    if expected != "capture" and capture_parser.looks_like_capture(raw):
        return " This file looks like a WIRESHARK capture. Go back and choose 'Wireshark capture'."
    sample = text.splitlines()[:200]
    web = any(website_log_parser.parse_line(l) for l in sample)
    fw = any("SRC=" in l and ("DPT=" in l or "PROTO=" in l) for l in sample)
    if expected == "firewall" and web:
        return " This file looks like a WEBSITE access log. Go back and choose 'Website access log'."
    if expected in ("website", "capture") and fw:
        return " This file looks like a FIREWALL log. Go back and choose 'Firewall log'."
    if expected == "capture" and web:
        return " This file looks like a WEBSITE access log. Go back and choose 'Website access log'."
    return ""



NO_EVENTS = ("No firewall events found. SentryLog reads UFW and iptables lines "
             "that include SRC= and DPT= fields.")


@app.get("/ai-status")
def ai_status_page():
    """Tests Groq and local Llama and says what to fix if either is down."""
    return render_template("ai_status.html", st=ai_status())


@app.get("/favicon.ico")
def favicon():
    return "", 204


@app.get("/")
def index():
    kind = request.args.get("type")
    return _home(kind=kind if kind in ("firewall", "website", "capture") else None)


@app.post("/analyze")
def analyze():
    f = request.files.get("logfile")
    if f is None or not f.filename:
        return _home("Choose a log file to upload.", 400, "firewall")
    name = secure_filename(f.filename) or "upload.log"
    if Path(name).suffix.lower() not in ALLOWED_EXT:
        return _home("Upload a .log or .txt file.", 400, "firewall")
    raw = f.read()
    text = raw.decode("utf-8", errors="replace")
    rid = _store(text, name)
    if rid is None:
        return _home(NO_EVENTS + _wrong_type_hint(text, "firewall", raw), 422, "firewall")
    return redirect(url_for("results", rid=rid), code=303)


@app.post("/sample")
def use_sample():
    if not SAMPLE_LOG.exists():
        return _home("The sample log is missing. Run scripts/make_sample_log.py to create it.", 500)
    rid = _store(SAMPLE_LOG.read_text(encoding="utf-8"), SAMPLE_LOG.name)
    if rid is None:
        return _home("The sample log has no firewall events. Run scripts/make_sample_log.py to rebuild it.",
                     500, "firewall")
    return redirect(url_for("results", rid=rid), code=303)


def _store_capture(raw: bytes, name: str, protect_own_ips: bool = False):
    """Read a Wireshark capture, run the SAME firewall pipeline on it and keep
    the result. Returns (result id, None) or (None, error message).

    protect_own_ips: the user ticked "this capture is from my PC", so the
    capture's own private/loopback IPs are treated as local and never reported
    as the source of inbound attacks (DoS, port scan).
    """
    try:
        text, stats = capture_parser.parse_capture(raw)
    except capture_parser.CaptureError as exc:
        return None, str(exc)
    result = run_pipeline(text, name, is_capture=True,
                          protect_own_ips=protect_own_ips)
    result["capture"] = stats          # lets the results page say "built from a capture"
    # The traffic report (websites, trackers, map...) is extra: if it fails,
    # the attack analysis above is still shown.
    try:
        result["traffic"] = traffic_report.build_report(raw)
    except Exception as exc:
        result["traffic_error"] = f"{type(exc).__name__}: {str(exc)[:200]}"
    return _save(result), None


@app.post("/capture")
def capture_analyze():
    f = request.files.get("capturefile")
    if f is None or not f.filename:
        return _home("Choose a capture file to upload.", 400, "capture")
    name = secure_filename(f.filename) or "upload.pcapng"
    if Path(name).suffix.lower() not in CAPTURE_EXT:
        return _home("Upload a .pcap or .pcapng file (save it from Wireshark with File > Save As).",
                     400, "capture")
    raw = f.read()
    protect_own_ips = request.form.get("from_my_pc") == "on"
    rid, error = _store_capture(raw, name, protect_own_ips=protect_own_ips)
    if rid is None:
        text = raw[:20000].decode("utf-8", errors="replace")      # only to word the error hint
        return _home(error + _wrong_type_hint(text, "capture", raw), 422, "capture")
    return redirect(url_for("results", rid=rid), code=303)


@app.post("/sample/capture")
def use_sample_capture():
    path = BASE / "sample_logs" / "sample_capture.pcapng"
    if not path.exists():
        return _home("The sample capture is missing. Run scripts/make_sample_pcap.py to create it.", 500, "capture")
    rid, error = _store_capture(path.read_bytes(), path.name)
    if rid is None:
        return _home(error, 500, "capture")
    return redirect(url_for("results", rid=rid), code=303)


@app.post("/sample/browsing")
def use_sample_browsing():
    path = BASE / "sample_logs" / "sample_browsing.pcap"
    if not path.exists():
        return _home("The sample browsing capture is missing. Run scripts/make_sample_browsing_pcap.py to create it.",
                     500, "capture")
    rid, error = _store_capture(path.read_bytes(), path.name, protect_own_ips=True)
    if rid is None:
        return _home(error, 500, "capture")
    return redirect(url_for("traffic_page", rid=rid), code=303)


@app.post("/sample/website")
def use_sample_website():
    path = BASE / "sample_logs" / "sample_access.log"
    if not path.exists():
        return _home("The sample website log is missing.", 500, "website")
    rid = _store_website(path.read_text(encoding="utf-8"), path.name)
    if rid is None:
        return _home("The sample website log has no readable lines.", 500, "website")
    return redirect(url_for("website_index", rid=rid), code=303)


# --------------------------------------------------------------------------- #
# Website attack log (website_log_parser + website_detector)
# --------------------------------------------------------------------------- #
@app.get("/website")
def website_index():
    rid = request.args.get("rid")
    result = _lookup(rid)
    if result and "groups" not in result:      # saved by an older version
        result = {**result, "groups": _group_by_attacker(result.get("findings", []))}
    return render_template("website_attacks.html", result=result)


@app.post("/website")
def website_analyze():
    f = request.files.get("accesslog")
    if f is None or not f.filename:
        return render_template("website_attacks.html",
                                error="Choose an access log to upload."), 400
    name = secure_filename(f.filename) or "access.log"
    if Path(name).suffix.lower() not in ALLOWED_EXT:
        return render_template("website_attacks.html",
                                error="Upload a .log or .txt file."), 400

    raw = f.read()
    text = raw.decode("utf-8", errors="replace")
    rid = _store_website(text, name)
    if rid is None:
        return render_template(
            "website_attacks.html",
            error=("No Apache/Nginx access log lines were recognised. Expected "
                   "lines like: 1.2.3.4 - - [14/Nov/2026:10:00:00 +0000] "
                   "\"GET / HTTP/1.1\" 200 123." + _wrong_type_hint(text, "website", raw))), 422
    return redirect(url_for("website_index", rid=rid), code=303)



def _get(rid: str) -> dict:
    """Firewall/capture results only; website results have their own page."""
    result = _lookup(rid)
    if result is None or result.get("kind") == "website":
        abort(404)
    return result


@app.get("/results/<rid>")
def results(rid):
    return render_template("results.html", r=_get(rid))


@app.get("/traffic/<rid>")
def traffic_page(rid):
    r = _get(rid)
    if "traffic" not in r:
        abort(404)
    return render_template("traffic_report.html", r=r)


@app.get("/api/replay/<rid>")
def api_replay(rid):
    return jsonify(_get(rid)["replay"])


@app.get("/report/<rid>.md")
def report_download(rid):
    r = _get(rid)
    return Response(
        r["report_md"],
        mimetype="text/markdown",
        headers={"Content-Disposition": f'attachment; filename="sentrylog-report-{rid}.md"'},
    )


# --------------------------------------------------------------------------- #
# Export menu: CSV (opens in Excel) and JSON downloads. Printing is done by
# the browser (static/menu.js), the Markdown report by /report/<rid>.md.
# --------------------------------------------------------------------------- #
# A cell starting with one of these is treated as a FORMULA by Excel. Log
# lines come from the attacker (user agents, web addresses), so a value like
# =HYPERLINK(...) must stay text: it gets a leading apostrophe.
_FORMULA_START = ("=", "+", "-", "@", "\t", "\r")


def _csv_cell(value):
    if value is None:
        return ""
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, (int, float)):
        return value
    if isinstance(value, (list, tuple, set)):
        value = ", ".join(str(v) for v in value)
    text = str(value)
    if text.startswith(_FORMULA_START) and text not in ("-", "--"):
        try:
            float(text)            # a plain negative number is safe
        except ValueError:
            text = "'" + text
    return text


def _csv_download(header, rows, filename):
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(header)
    for row in rows:
        writer.writerow([_csv_cell(v) for v in row])
    # The BOM (\ufeff) tells Excel the file is UTF-8, so names and symbols show correctly.
    return Response("\ufeff" + buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


def _ports_cell(ports):
    ports = list(ports or [])
    return ", ".join(map(str, ports[:10])) + (f" ... ({len(ports)} ports)" if len(ports) > 10 else "")


@app.get("/export/<rid>.csv")
def export_csv(rid):
    """The main findings table of a result, as a CSV file."""
    r = _lookup(rid)
    if r is None:
        abort(404)
    if r.get("kind") == "website":
        header = ["Source IP", "Attack", "Severity", "Confidence", "Page", "Requests",
                  "First seen", "Last seen", "Why flagged", "What happened",
                  "Recommended fix", "Fix written by"]
        rows = [[f.get("source_ip"), f.get("attack_name"), f.get("severity"), f.get("confidence"),
                 f.get("endpoint"), f.get("hit_count"), f.get("first_seen"), f.get("last_seen"),
                 f.get("why"), f.get("explanation"), f.get("recommendation"), f.get("fix_by")]
                for f in r.get("findings", [])]
        return _csv_download(header, rows, f"sentrylog-website-{rid}.csv")

    header = ["Source IP", "Attack", "Risk level", "Risk score", "Severity", "Confidence",
              "Events", "Ports", "First seen", "Last seen", "Why flagged", "Explanation"]
    rows = [[f.get("ip"), f.get("attack_label"), str(f.get("risk_level", "")).capitalize(),
             f.get("risk_score"), f.get("severity"), f.get("detector_confidence"),
             f.get("hit_count"), _ports_cell(f.get("ports")), f.get("first_seen"),
             f.get("last_seen"), f.get("why"), f.get("explanation")]
            for f in r.get("flagged", [])]
    rows += [["many addresses", n.get("label"), str(n.get("severity", "")).capitalize(), "",
              n.get("severity"), n.get("confidence"), n.get("events"), "", n.get("first_seen"),
              n.get("last_seen"), n.get("why"), n.get("text")]
             for n in r.get("network", [])]
    return _csv_download(header, rows, f"sentrylog-findings-{rid}.csv")


@app.get("/export/<rid>/traffic.csv")
def export_traffic_csv(rid):
    """Every website in a capture's traffic report, as a CSV file."""
    r = _get(rid)
    if "traffic" not in r:
        abort(404)
    header = ["First seen", "Site", "What it is", "Exact names", "How we know the name",
              "Countries", "Connections", "Data", "Bytes"]
    rows = [[s.get("time"), s.get("label"), s.get("kind"), s.get("names"), s.get("how"),
             s.get("countries"), s.get("connections"), s.get("data"), s.get("bytes")]
            for s in r["traffic"].get("sites", [])]
    return _csv_download(header, rows, f"sentrylog-websites-{rid}.csv")


@app.get("/export/<rid>.json")
def export_json(rid):
    """Everything SentryLog found for this result (passwords are already hidden)."""
    r = _lookup(rid)
    if r is None:
        abort(404)
    text = json.dumps(_strip_private(r), indent=2, default=str, ensure_ascii=False)
    return Response(text, mimetype="application/json",
                    headers={"Content-Disposition": f'attachment; filename="sentrylog-{rid}.json"'})


# --------------------------------------------------------------------------- #
# "Ask about this result" box (assistant.py, static/ask.js)
# --------------------------------------------------------------------------- #
@app.post("/ask/<rid>")
def ask(rid):
    """Answer one question about a result. JSON in, JSON out. Requiring JSON
    also means another website can't submit questions from a plain form."""
    result = _lookup(rid)
    if result is None:
        abort(404)
    data = request.get_json(silent=True) if request.is_json else None
    question = str((data or {}).get("question", "")).strip()
    if not question:
        return jsonify({"error": "Type a question first."}), 400
    if len(question) > assistant.MAX_QUESTION:
        return jsonify({"error": f"Keep the question under {assistant.MAX_QUESTION} characters."}), 400
    reply = assistant.ask(question, result)
    reply["source_label"] = {"built-in": "Built-in answer (no AI)", "none": "No answer found"}.get(
        reply["source"]) or f"AI answer from {_fix_label(reply['source'])}. Check it against the findings on this page."
    return jsonify(reply)


@app.errorhandler(404)
def not_found(_e):
    return _home("That analysis is not available. Recent results are kept in memory "
                 "and mirrored to sentrylog_results.json, but older ones drop off the "
                 "cap of 20, so upload the log again if it is gone.", 404)


@app.errorhandler(413)
def too_large(_e):
    if request.path == "/capture":
        return _home(f"That capture is larger than {MAX_CAPTURE_MB} MB. Save a shorter capture "
                     "from Wireshark (File > Export Specified Packets).", 413, "capture")
    return _home(f"That file is larger than {MAX_UPLOAD_MB} MB. Upload a smaller export.", 413)


if __name__ == "__main__":
    print(f"SentryLog AI {APP_VERSION} - running from {BASE}")
    app.run(host="127.0.0.1", port=5000, debug=False)
