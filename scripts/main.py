"""
main.py
-------
Purpose: run the full detection on a log file, print a summary table and save
the result to output/detections.json (this is the file that goes to Member 2).

How to run:
    py scripts/main.py sample_logs/attacks.log
    py scripts/main.py /var/log/ufw.log --year 2026
    py scripts/main.py sample_logs/attacks.log --out output/result.json
"""

import sys as _sys
from pathlib import Path as _Path
ROOT = _Path(__file__).resolve().parent.parent      # the project folder
_sys.path.insert(0, str(ROOT))
import argparse
import json
import os
import sys
from collections import Counter

from detector import run_detection


def main():
    ap = argparse.ArgumentParser(description="SentryLog AI - Member 1: log parser + threat detector")
    ap.add_argument("log_file", help="path to the UFW/iptables log file")
    ap.add_argument("--year", type=int, default=None, help="year of the log (defaults to the current year)")
    ap.add_argument("--out", default="output/detections.json", help="where to save the JSON output")
    args = ap.parse_args()

    if not os.path.isfile(args.log_file):
        print(f"Error: file not found: {args.log_file}")
        sys.exit(1)

    results = run_detection(args.log_file, args.year)

    # Summary table
    print(f"\n{len(results)} threats found in {args.log_file}\n")
    print(f"{'ID':<3} {'Time':<15} {'Type':<22} {'Severity':<9} {'Confidence':<10} Source -> Target")
    print("-" * 95)
    for f in results:
        src = f["src_ip"] or "(multiple)"
        dst = f["dst_ip"] or "-"
        print(f"{f['id']:<3} {f['first_seen']:<15} {f['type']:<22} {f['severity']:<9} "
              f"{f['confidence']:<10} {src} -> {dst}")

    print("\nBy type:", dict(Counter(f["type"] for f in results)))

    # Save JSON
    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(results, fh, indent=2)
    print(f"JSON saved: {args.out}")


if __name__ == "__main__":
    main()
