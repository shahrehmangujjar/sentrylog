"""
evaluate.py
-----------
Measures how accurate the detectors are on logs where the right answer is
known, and prints precision and recall (no AI is used, nothing is saved).

  1. sample_logs/sample_ufw.log  + sample_ufw.labels.json (4 attackers, 1 harmless near-miss)
  2. a generated normal log      (must give 0 findings)
  3. a generated attack log      (the 10-step attack story from scripts/generate_logs.py)
  4. sample_logs/sample_access.log (one example of each of the original 7 website attacks)

  precision = of everything SentryLog flagged, how much was a real attack
  recall    = of every real attack, how much SentryLog found

How to run:  py evaluate.py
"""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "scripts"))

import generate_logs as gl  # noqa: E402
import website_detector  # noqa: E402
from detector import analyze_events, run_detection  # noqa: E402
from log_parser import parse_log  # noqa: E402

SAMPLES = ROOT / "sample_logs"
NETWORK_WIDE = {"ddos", "network_anomaly"}      # no single attacker IP


def score(name: str, expected: set, found: set) -> tuple[int, int, int]:
    false_alarms, missed = found - expected, expected - found
    tp, fp, fn = len(found & expected), len(false_alarms), len(missed)
    precision = tp / (tp + fp) if tp + fp else 1.0
    recall = tp / (tp + fn) if tp + fn else 1.0
    print(f"{name:<34} {tp:>3} {fp:>3} {fn:>3}   {precision:>6.0%}   {recall:>6.0%}")
    for kind, ip in sorted(false_alarms):
        print(f"{'':<4}false alarm: {kind} from {ip}")
    for kind, ip in sorted(missed):
        print(f"{'':<4}missed:      {kind} from {ip}")
    return tp, fp, fn


def firewall_sample():
    labels = json.loads((SAMPLES / "sample_ufw.labels.json").read_text(encoding="utf-8"))
    expected = {(kind, ip) for ip, kind in labels["attackers"].items()}
    findings = analyze_events(parse_log(str(SAMPLES / "sample_ufw.log"), 2026))
    # The label file lists attackers only; network-wide findings (a traffic
    # spike caused by those same attacks) are shown but not scored.
    for f in findings:
        if f["type"] in NETWORK_WIDE:
            print(f"    (not scored) network-wide finding: {f['type']} at {f['first_seen']}")
    found = {(f["type"], f["src_ip"]) for f in findings if f["type"] not in NETWORK_WIDE}
    near_miss = set(labels.get("benign_near_miss", []))
    for kind, ip in list(found):
        if ip in near_miss:
            print(f"    harmless near-miss {ip} was flagged as {kind}")
    return score("Firewall sample (labelled)", expected, found)


def generated_logs(tmp: str):
    normal, attacks = os.path.join(tmp, "normal.log"), os.path.join(tmp, "attacks.log")
    gl.generate(normal, attacks=False)
    gl.generate(attacks, attacks=True)

    found_normal = {(f["type"], f["src_ip"] or f["dst_ip"]) for f in run_detection(normal, 2026)}
    totals = [score("Generated normal log", set(), found_normal)]

    expected = {("port_scan", gl.SCANNER), ("brute_force", gl.BRUTE_IP),
                ("credential_compromise", gl.BRUTE_IP), ("lateral_movement", gl.SERVER),
                ("c2_beaconing", gl.SERVER), ("data_exfiltration", gl.SERVER),
                ("dns_tunneling", gl.TUNNEL_HOST), ("dos", gl.DOS_IP),
                ("ddos", gl.SERVER), ("network_anomaly", "-")}
    found = set()
    for f in run_detection(attacks, 2026):
        if f["type"] == "ddos":
            found.add(("ddos", f["dst_ip"]))
        elif f["type"] == "network_anomaly":
            found.add(("network_anomaly", "-"))
        else:
            found.add((f["type"], f["src_ip"]))
    totals.append(score("Generated attack story (10 types)", expected, found))
    return totals


def website_sample():
    expected_types = {"sql_injection", "xss", "path_traversal", "brute_force_login",
                      "http_flood", "sensitive_path", "suspicious_user_agent"}
    findings = website_detector.run_website_detection(str(SAMPLES / "sample_access.log"))
    # "Malformed / unreadable requests" is a report about broken log lines, not
    # an attack type, so it is shown but not scored. The sample has no
    # command-injection line, so that type is not expected here either.
    for f in findings:
        if f["type"] == "malformed_request":
            print(f"    (not scored) {f['attack_name']}: {f['hit_count']} line(s)")
    found_types = {f["type"] for f in findings if f["type"] != "malformed_request"}
    # Scored by attack TYPE: the sample has no per-IP label file.
    return score("Website sample (by attack type)", {(t, "*") for t in expected_types},
                 {(t, "*") for t in found_types})


def main() -> int:
    print(f"{'Test set':<34} {'TP':>3} {'FP':>3} {'FN':>3}   {'Prec.':>6}   {'Recall':>6}")
    print("-" * 70)
    tmp = tempfile.mkdtemp(prefix="sentrylog-eval-")
    try:
        rows = [firewall_sample(), *generated_logs(tmp), website_sample()]
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    tp, fp, fn = (sum(r[i] for r in rows) for i in range(3))
    print("-" * 70)
    print(f"{'Overall':<34} {tp:>3} {fp:>3} {fn:>3}   "
          f"{tp / (tp + fp) if tp + fp else 1:>6.0%}   {tp / (tp + fn) if tp + fn else 1:>6.0%}")
    print("\nTP = real attack found, FP = false alarm, FN = real attack missed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
