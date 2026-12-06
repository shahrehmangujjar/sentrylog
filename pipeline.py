"""
pipeline.py  (Member 3)

The only place the web interface touches the other members' modules.

Each stage is looked up as a real top-level module first (log_parser, detector,
ai_analyzer, rule_generator, report). If that module is missing, the stand-in
of the same name in stubs/ is used instead, and the interface says so.

Expected functions
------------------
log_parser.parse_log_text(text)             -> list[dict]  (timestamp, src_ip, dst_port, action)
detector.detect(events)                     -> list[dict]  (ip, attack_type, hit_count, ports, ...)
ai_analyzer.analyze(flagged)                -> list[dict]  (ip, risk_score, risk_level, explanation)
rule_generator.generate_rules(analyzed)     -> list[dict]  (ip, ufw, iptables, caution)
report.build_markdown(summary, analyzed, rules) -> str
"""
from __future__ import annotations

import importlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from attack_replay import build_replay, label_for  # noqa: E402
from reasons import firewall as why_flagged  # noqa: E402

STAGES = {
    "parse": ("log_parser", "parse_log_text"),   # text only, never a file path
    "detect": ("detector", "detect"),
    "analyze": ("ai_analyzer", "analyze"),
    "rules": ("rule_generator", "generate_rules"),
    "report": ("report", "build_markdown"),
}


def _resolve(module: str, func: str):
    """Return (callable, is_stand_in)."""
    try:
        mod = importlib.import_module(module)
        return getattr(mod, func), False
    except ModuleNotFoundError as exc:
        if exc.name != module:  # the team module exists but one of its imports is missing
            raise
    except AttributeError:
        pass
    mod = importlib.import_module(f"stubs.{module}")
    return getattr(mod, func), True


def human_duration(seconds: int) -> str:
    seconds = int(seconds)
    if seconds < 60:
        return f"{seconds}s"
    minutes, sec = divmod(seconds, 60)
    if minutes < 60:
        return f"{minutes}m {sec:02d}s"
    hours, minutes = divmod(minutes, 60)
    return f"{hours}h {minutes:02d}m"


# Risk comes from the DETECTOR's severity (how dangerous this kind of attack is),
# not from the AI's confidence (how sure the AI is about its own wording).
SEVERITY_SCORE = {"critical": 95, "high": 80, "medium": 55, "low": 30}
SEVERITY_LEVEL = {"critical": "high", "high": "high", "medium": "medium", "low": "low"}
POSSIBLE_PENALTY = 5        # detector says "possible" instead of "likely"
UNVERIFIED_PENALTY = 10     # the AI's explanation failed the evidence check


def risk_from(severity: str, detector_confidence: str = "likely",
              ai_verified: bool = True) -> tuple[int, str]:
    """Return (risk_score 0-100, risk_level). Doubt lowers the score, but never
    the level: a doubtful AI explanation must not hide a Critical attack or
    stop its block rule from being suggested."""
    sev = str(severity).lower()
    score = SEVERITY_SCORE.get(sev, 30)
    if str(detector_confidence).lower() == "possible":
        score -= POSSIBLE_PENALTY
    if not ai_verified:
        score -= UNVERIFIED_PENALTY
    return max(0, score), SEVERITY_LEVEL.get(sev, "low")


def run_pipeline(text: str, source_name: str, is_capture: bool = False,
                 protect_own_ips: bool = False) -> dict:
    fns, stand_ins = {}, []
    for stage, (module, func) in STAGES.items():
        fns[stage], is_stub = _resolve(module, func)
        if is_stub:
            stand_ins.append(module)

    events = fns["parse"](text)
    network = []        # DDoS / traffic spikes: no single attacker IP
    try:
        flagged = fns["detect"](events, is_capture=is_capture,
                                protect_own_ips=protect_own_ips, network_out=network)
    except TypeError:   # a detector that does not support network_out
        flagged = fns["detect"](events, is_capture=is_capture,
                                protect_own_ips=protect_own_ips)
    for n in network:
        n["label"] = label_for(n["type"])
        n["why"] = why_flagged(n["type"], n.get("details"), is_capture)

    # Key by (ip, attack_type), not ip alone: one IP can trigger several attacks
    # (e.g. lateral movement + C2 beaconing + exfiltration from one host), and
    # keying by ip made the last analysis overwrite the others.
    #
    # Matched by the finding's own id first: one IP can also have SEVERAL
    # findings of the same type (one per target), and with (ip, attack_type)
    # alone every one of them got the last finding's explanation.
    analyses = {}
    for a in fns["analyze"](flagged):
        analyses[a.get("threat_id") or (a["ip"], a.get("attack_type"))] = a
    analyzed = []
    for f in flagged:
        merged = {"risk_score": 0, "risk_level": "low", "explanation": ""}
        merged.update(f)
        tid = getattr(f.get("_threat_obj"), "threat_id", None)
        a = analyses.get(tid) or analyses.get((f["ip"], f["attack_type"]), {})
        # The detector owns the facts: an analysis may add text, never relabel.
        merged.update({k: v for k, v in a.items() if k not in ("ip", "attack_type", "threat_id")})
        if f.get("severity"):
            merged["risk_score"], merged["risk_level"] = risk_from(
                f["severity"], f.get("detector_confidence", "likely"),
                merged.get("ai_verified", True))
        merged["risk_level"] = str(merged["risk_level"]).lower()
        merged["attack_label"] = label_for(merged["attack_type"])
        # One plain sentence: the detector's numbers and the limit they crossed.
        merged["why"] = why_flagged(merged["attack_type"], f.get("details"), is_capture)
        analyzed.append(merged)
    analyzed.sort(key=lambda a: a["risk_score"], reverse=True)

    rules = fns["rules"](analyzed)
    for r in rules:
        r.setdefault("attack_label", label_for(r["attack_type"]) if r.get("attack_type") else "")
        r.setdefault("caution", "")

    replay = build_replay(events, analyzed)
    s = replay["summary"]
    summary = {
        "source_name": source_name,
        "lines": len(text.splitlines()),
        "total_events": len(events),
        "flagged": len(analyzed),
        "high_risk": sum(1 for a in analyzed if a["risk_level"] == "high"),
        "network_findings": len(network),
        "suspicious_events": s["suspicious_events"],
        "span_text": human_duration(s["duration_s"]) if s["suspicious_events"] else "none",
        "first_seen": s["first_seen"],
        "last_seen": s["last_seen"],
    }
    try:
        report_md = fns["report"](summary, analyzed, rules, network)
    except TypeError:   # a report builder without the network-wide section
        report_md = fns["report"](summary, analyzed, rules)

    return {
        "summary": summary,
        "flagged": analyzed,
        "network": network,
        "rules": rules,
        "replay": replay,
        "report_md": report_md,
        "stand_ins": stand_ins,
    }
