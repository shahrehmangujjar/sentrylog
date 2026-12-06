"""
test_detector.py
----------------
Purpose: automatic testing. It checks that
  1) the normal log produces no false alarms
  2) all 10 attacks in the attack log are detected with the correct IP
  3) empty or broken files do not crash the program

How to run:  py test_detector.py

The test logs are generated in a temporary folder, so running the tests never
changes the files in sample_logs/.
"""

import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "scripts"))
import generate_logs as gl  # noqa: E402
from detector import run_detection
from log_parser import parse_log

PASSED, FAILED = 0, 0


def check(name, condition, extra=""):
    global PASSED, FAILED
    if condition:
        PASSED += 1
        print(f"  [PASS] {name}")
    else:
        FAILED += 1
        print(f"  [FAIL] {name} {extra}")


def find(results, ftype):
    return [f for f in results if f["type"] == ftype]


def main():
    tmp = tempfile.mkdtemp(prefix="sentrylog-test-")
    try:
        run_checks(tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print(f"\nResult: {PASSED} passed, {FAILED} failed")
    raise SystemExit(1 if FAILED else 0)


def run_checks(tmp):
    def path(name):
        return os.path.join(tmp, name)

    gl.generate(path("normal.log"), attacks=False)
    gl.generate(path("attacks.log"), attacks=True)

    print("\nTest 1: normal log (there must be no false alarms)")
    normal = run_detection(path("normal.log"), 2026)
    check("normal log produces 0 threats", len(normal) == 0,
          f"-> {[(f['type'], f['src_ip']) for f in normal]}")

    print("\nTest 2: attack log (every attack must be detected)")
    res = run_detection(path("attacks.log"), 2026)

    expectations = {
        "port_scan": gl.SCANNER,
        "brute_force": gl.BRUTE_IP,
        "credential_compromise": gl.BRUTE_IP,
        "lateral_movement": gl.SERVER,
        "c2_beaconing": gl.SERVER,
        "data_exfiltration": gl.SERVER,
        "dns_tunneling": gl.TUNNEL_HOST,
        "dos": gl.DOS_IP,
    }
    for ftype, ip in expectations.items():
        hits = find(res, ftype)
        check(f"{ftype} detected ({ip})", any(f["src_ip"] == ip for f in hits),
              f"-> found: {[f['src_ip'] for f in hits]}")

    ddos = find(res, "ddos")
    check("ddos detected (target server)", any(f["dst_ip"] == gl.SERVER for f in ddos))
    check("network_anomaly detected", len(find(res, "network_anomaly")) >= 1)

    print("\nTest 3: extra checks")
    check("beaconing target is the C2 IP", any(f["dst_ip"] == gl.C2_IP for f in find(res, "c2_beaconing")))
    check("exfiltration target is the correct IP", any(f["dst_ip"] == gl.EXFIL_IP for f in find(res, "data_exfiltration")))
    check("every finding has evidence", all(len(f["evidence"]) > 0 for f in res))
    check("findings are sorted by time",
          [f["first_seen_iso"] for f in res] == sorted(f["first_seen_iso"] for f in res))
    scanner_bf = [f for f in find(res, "brute_force") if f["src_ip"] == gl.SCANNER]
    check("port scanner is not mistaken for brute force", not scanner_bf)
    with open(path("attacks.log")) as fh:
        stamps = [ln[:15] for ln in fh if ln.strip()]
    check("generated log file is in chronological order", stamps == sorted(stamps))

    print("\nTest 4: bad input must not crash the program")
    with open(path("_empty.log"), "w") as f:
        f.write("")
    with open(path("_garbage.log"), "w") as f:
        f.write("this is not a log\n\nNov 40 99:99:99 abc SRC=x DST=y\nrandom text SRC=1.1.1.1\n")
    check("empty file -> 0 threats", run_detection(path("_empty.log"), 2026) == [])
    check("broken lines -> 0 threats", run_detection(path("_garbage.log"), 2026) == [])
    _, total, skipped = parse_log(path("_garbage.log"), 2026, return_stats=True)
    check("broken lines are skipped", skipped == total, f"(total={total}, skipped={skipped})")


if __name__ == "__main__":
    main()
